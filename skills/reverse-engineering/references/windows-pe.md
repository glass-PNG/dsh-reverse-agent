# Windows PE / 二进制深挖

加载时机：`$RK info` 判定 format=pe，或需要分析 EXE/DLL/SYS/shellcode、加壳、IAT、.NET/Go/Rust 载荷。缺工具时以 rekit + Python 为准，动态步骤交用户在隔离 VM 执行。

## 1. 结构速查

- DOS 头：`e_magic=MZ`，`e_lfanew`（偏移 0x3C）→ NT 头。
- NT 头：`PE\0\0` + FileHeader（20B：Machine、NumberOfSections、TimeDateStamp、SizeOfOptionalHeader、Characteristics）+ OptionalHeader。
- PE32 与 PE32+ 差异：ImageBase 4/8 字节；PE32 有 BaseOfData；数据目录均为 16 项 × 8B。
- 关键可选头偏移（PE32+ / PE32）：AddressOfEntryPoint `+0x10`/`+0x10`（RVA）；ImageBase `+0x18`/`+0x1C`；SectionAlignment `+0x20`；FileAlignment `+0x24`；SizeOfImage `+0x38`；SizeOfHeaders `+0x3C`；Checksum `+0x40`；Subsystem `+0x44`；DllCharacteristics `+0x46`；NumberOfRvaAndSizes `+0x6C`/`+0x5C`；DataDirectory `+0x70`/`+0x60`。
- 数据目录：0 Export / 1 Import / 2 Resource / 3 Exception / 4 Security（**文件偏移**，非 RVA）/ 5 Relocation / 6 Debug / 9 TLS / 10 LoadConfig / 12 IAT / 13 DelayImport / 14 CLR。
- 节表：每项 40B；特征位 `0x20000000` 可执行、`0x80000000` 可写、`0x40000000` 初始化数据、`0x02000000` 可丢弃。
- **RVA↔文件偏移**：`file_off = RVA - sec.VirtualAddress + sec.PointerToRawData`（仅当 `VirtualAddress <= RVA < VirtualAddress + max(VirtualSize, SizeOfRawData)`）；反算 `RVA = off - PointerToRawData + VirtualAddress`；`VA = ImageBase + RVA`。
- 命令行：`python $RK pe <path>` 给出 sections（rva/vsize/raw_offset/raw_size/entropy/flags）与 headers；`python $RK hexdump <path> --offset <十进制> --length 64` 验证换算结果（`--offset` 传十进制，十六进制自行换算）。

## 2. 目录用途与攻击面

| 目录 | 看什么 | 典型价值 |
|---|---|---|
| Import | DLL/函数名/序号（`pe` 的 imports、imports_summary） | API 画像；`#ordinal N` 说明仅序号导入，可能手工解析 |
| 延迟导入（DelayImport） | delay_imports | 隐藏敏感 API，加载时才解析 |
| Export | exports（name/ordinal/rva/va） | DLL 服务、恶意导出函数 |
| Resource | resources.types、has_manifest | RT_RCDATA/自定义资源藏配置、加密载荷；`extract --section .rsrc --out rsrc.bin` 后 `scan` |
| TLS | tls.callbacks_rva/va | 入口**之前**执行，反调试/早期注入高发点 |
| Debug | debug.pdb_path/timestamp | PDB 暴露构建机用户/项目名；与 TimeDateStamp 不一致=可能改过时间戳 |
| Security | signature.has_security_dir/cert_size | Authenticode；文件尾被追加 overlay 是常见篡改 |
| Overlay | overlay.offset/size | 安装包、自解压、捆绑载荷；`extract --offset N --length L` 取出后 `scan` |

## 3. 加壳识别矩阵

| 壳 | 特征 | 处理策略 |
|---|---|---|
| UPX | 节名 `UPX0`/`UPX1`/`UPX2`，UPX0 raw_size=0，导入极少 | 隔离 VM 用 `upx -d`（本机未装）；本机可静态解 UPX 头/写解压脚本，不执行样本 |
| ASPack | 节 `.aspack`/`.adata`，入口在最后节，stub 大量 push/pop | VM 内 x64dbg + Scylla 脱壳 |
| FSG | 节 `.fsg` 或极小节、stub 短 | 同 ASPack；样本较老，可找现成脱壳脚本（VM） |
| PECompact | 节 `.pec`/`.pec1`/`.pec2` | 同 ASPack，注意 IAT 加密 |
| Themida | 节 `.themida`/`.winlice`，熵≈8，导入常被抹 | 硬壳，静态收益低；优先取字符串/资源/配置，核心逻辑需 VM 动态或明确告知无法脱壳 |
| VMProtect | 节 `.vmp0`/`.vmp1`，大段虚拟化代码 | 静态取配置/网络 IOC；核心算法需 VM trace 或放弃 |
| Enigma | 节 `.enigma1`/`.enigma2`，入口附近大量校验 | 先看 License/注册逻辑；脱壳成本高 |

量化判据：`info.entropy.max_block > 7.9` 且 `import_function_count < 10` → 加壳概率高；节数 ≤3 且最后一节 raw_size 远大于 vsize → 典型壳；`info.indicators` 同时出现「高熵节 + 无导入 + 入口不在节内」→ 按壳处理。注意 `packer_hints` 只是启发式，**脱壳后用 `pe` 复核 imports 正常才算成功**。

## 4. 脱壳流程（用户在隔离 VM 执行，本机只做静态判断）

1. 记录：`info` 的三哈希、OEP RVA、节表（作为 dump 后的对照基线）。
2. VM 内 x64dbg 打开样本；入口是壳 stub：单步到 `pushad`/`pushad` 对应的 `popad`（x64 常见 `pushfq`+`push` 序列）。
3. ESP 定律：`popad` 之后 `hr esp`（硬件访问断点）→ F9；命中时已接近 OEP → F7 跟到真正入口，记录 VA。
4. dump：Scylla 插件（或 OllyDumpEx）dump 当前进程镜像；`IAT Autosearch` → `Get Imports` → 删除无效项 → `Fix Dump`。
5. 验证（本机）：`python $RK pe dump.exe` → imports 出现正常 API（KERNEL32/ADVAPI32/USER32）、OEP 落在 .text、节熵显著下降；否则回第 3 步。
6. 记录产物输入/输出哈希，写进分析记录。
7. 无现成壳工具时的替代：写 Python 静态解析壳头/解压算法（UPX 有公开格式），或让用户在 VM 用 `upx -d`；**禁止本机运行样本做脱壳**。

## 5. 驱动分析（.sys）

- 入口即 DriverEntry（`DriverObject` 在 rcx，`RegistryPath` 在 rdx；x86 为栈传参）。导出表为空是常态，不要因此判定「没有入口」。
- MajorFunction 表：x64 从 `DriverObject+0x70` 开始每项 8B，IRP_MJ_CREATE=0x70、CLOSE=+0x80、READ=+0x88、WRITE=+0x90、DEVICE_CONTROL=+0xE0；x86 从 `+0x38` 起每项 4B，DEVICE_CONTROL=+0x70。反汇编搜 `mov qword ptr [rXX+0xE0], offset ...` 即可定位 IOCTL 分发。
- DEVICE_OBJECT 与符号路径：`IoCreateDevice`/`IoCreateDeviceSecure` 返回 `DEVICE_OBJECT*`（含 DeviceType/Flags/DeviceExtension/DriverObject），内核路径 `\Device\xxx`；`IoCreateSymbolicLink` 建符号路径 `\??\xxx`（即 `\DosDevices\xxx`），用户态用 `CreateFile("\\.\xxx")` 打开。strings 搜 `\Device\`、`\DosDevices\`、`\??\`。
- IRP 处理：`IoGetCurrentIrpStackLocation` → `Parameters.DeviceIoControl.IoControlCode`、`InputBufferLength`、`OutputBufferLength`、`SystemBuffer`（具体结构偏移以 headers/调试器为准）。
- 漏洞判据：IOCTL 用 METHOD_NEITHER 且直接信任用户指针、未 `ProbeForRead/ProbeForWrite`、长度未校验 → 任意读写候选；只在授权目标上验证。
- 本机替代：`python $RK pe` 看导入（IoCreateDevice/IoCreateSymbolicLink/IoGetCurrentIrpStackLocation）、`python $RK strings --min 6` 找设备名、`python $RK disasm --arch x64 --offset <off> --count 64` 读 MajorFunction 赋值表；完整调用图交用户在 VM 用 WinDbg（`lm`、`!drvobj \Driver\xxx 2`）或 Ghidra。

## 6. Shellcode

- 特征：无 PE 头（`scan` 找不到 MZ）、位置无关（`call $+5; pop reg`）、入口字节常为 `55 8B EC`、`48 83 EC`、`E8 00 00 00 00`、`FC`；乱码入口多为解码器。
- 常见结构：stager（GetModuleHandle/GetProcAddress + LoadLibrary + 下载/映射）、API hashing（ROR13 遍历 PEB→Ldr→InMemoryOrderModuleList，x86 `fs:[0x30]` / x64 `gs:[0x60]`）、解码循环（xor/add/sub + 回写 + 短跳转）、内存 PE loader（解析节、修导入）。
- 起步：`python $RK disasm <shellcode> --arch x64 --count 64`；按跳转目标分段反汇编。
- 解码验证：写 Python 逐字节模拟解码（不执行），比对输出是否出现 `MZ`/明文 API 名/URL；`xor-brute` 辅助找单字节 key。
- 产出：C2 地址、下载 URL、加密 key、注入目标、API 哈希表。

## 7. 运行时/语言识别

- .NET：数据目录 14（CLR）非空；字符串多为 UTF-16；本机未装 ILSpy/dnSpy → VM 用 dnSpyEx，或 `python -m pip install dnfile` 解析 metadata（慢，够做类名/方法名提取）。
- Go：`elf.notes.go_buildid` 为真；strings 含 `runtime.`/`go.`/`GOROOT`；符号通常保留。
- Rust：strings 含 `core::panicking`/`rustc`/`.rs` 路径；`elf.notes.rustc` 为真。
- PyInstaller/Nuitka/Electron：overlay 大、strings 含 `PyInstaller`/`nuitka`/`electron`/`pyi-`；解包用 pyinstxtractor 类脚本（纯 Python，可在本机对文件解包，不执行）。

## 8. 反调试 / 反 VM 快速检查

- `pe` 导入里出现 IsDebuggerPresent/CheckRemoteDebuggerPresent/NtQueryInformationProcess/NtSetInformationThread/OutputDebugString → 有反调试分支；TLS 回调非空 → 入口前检测。
- strings 搜 `VMware`/`VBox`/`SbieDll`/`wine_get_unix_file_name`/`sandbox`/`x64dbg`/`ollydbg`。
- 完整技术与绕过见 `references/anti-analysis.md`；绕过只在用户隔离 VM 内做。

## 9. 动态工具与替代

| 需求 | 标准工具（本机未装，用户 VM 安装） | 本机替代 |
|---|---|---|
| 调试 | x64dbg / WinDbg | `python $RK disasm` + 静态推演；动态步骤写成清单交用户 |
| dump/脱壳 | x64dbg + Scylla | 无；只给步骤与验证命令 |
| 文件/注册表/进程监控 | Procmon、API Monitor | 导入表 + strings 推断，结论标「推测」 |
| 网络 | Wireshark/tcpdump | strings 提取 URL/IP，标「静态提取」 |
| 内存取证/注入检测 | PE-sieve、hollows_hunter | `info.indicators` + 节熵异常，标「静态怀疑」 |

红线：所有动态结论必须注明「隔离 VM 中由用户执行」，并附可复现命令；本机只写静态结论。
