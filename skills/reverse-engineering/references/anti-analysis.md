# 反分析对抗手册

加载时机：分析中遇到反调试、反 VM、反沙箱、花指令、IAT 加密、hook 检测；或 `$RK info` 的 `indicators` 出现加壳/异常。所有绕过与动态验证只在用户隔离 VM 内做；本机只做静态识别。

## 0. 分析 OPSEC（先做）

- 专用分析 VM（Windows 10/11 + 分析工具），宿主机不放样本、不跑样本；VM 网络 host-only/断网，禁止桥接公网。
- 流程：开机前快照 → 拷入样本 → 记录时间线 → 运行 → 收集（进程/文件/注册表/网络）→ 回滚快照；每次运行前重新快照。
- 存储：样本压缩加密（密码 `infected`），文件名带 sha256 前 8 位；不放共享目录/网盘。
- 安全：样本不上传未知在线沙箱（除非用户同意）；凭据、个人信息脱敏。
- 本机（工作机）只做静态分析：`rekit` + Python 复现，不装调试器跑样本。

## 1. 反调试技术与绕过

| 技术 | 特征/位置 | 绕过（VM/授权） |
|---|---|---|
| IsDebuggerPresent | 导入调用；读 PEB.BeingDebugged（PEB+0x02，x86/x64 同） | patch 返回 0 / 改 PEB 标志 / ScyllaHide |
| CheckRemoteDebuggerPresent | 导入调用，句柄 -1 | 同上 |
| NtQueryInformationProcess | ProcessDebugPort(7)、ProcessDebugFlags(0x1F)、ProcessDebugObjectHandle(0x1E) | hook 返回 0 或改输出参数 |
| NtGlobalFlag | PEB+0x68(x86)/+0xBC(x64)，调试时含 0x70 位 | 清零字段 |
| 堆标志 | ProcessHeap→Flags/ForceFlags（x86 +0x0C/+0x10，x64 +0x70/+0x74，随版本变化先调试器确认） | 清零 |
| int3/异常检测 | 搜 `CC` 补丁、SEH/VEH/`int 2Dh` 处理 | 改 NOP / 跳过异常分支 |
| 计时检测 | `rdtsc`、QueryPerformanceCounter、GetTickCount、NtQuerySystemTime 差值 | patch 比较 / hook 时间函数 |
| 父进程检测 | NtQueryInformationProcess 查父进程（explorer.exe vs 调试器） | 由 explorer 启动或改返回值 |
| 线程隐藏 | NtSetInformationThread(ThreadHideFromDebugger=0x11) | 只影响调试器，可忽略 |
| 调试器名/窗口 | strings 搜 `x64dbg`/`ollydbg`/`windbg`/`ScyllaHide`/`Process Hacker` | 改进程名/窗口名/文件路径 |
| `debugger` 断点循环（JS） | 见 `references/web-js.md` §6 | Never pause here |

- 定位：`python $RK pe <file>` 看导入是否有上述 API；`strings --min 6` 搜调试器名；`disasm --offset <调用点> --count 32` 看分支条件；字符串/API 出现即列入报告「反分析技术」。
- 通用手段：VM 内 x64dbg + ScyllaHide（需装）或 patch 条件跳转；每处绕过记录地址与原指令。

## 2. 反 VM 检测

- CPUID：leaf 1 → ECX[31] hypervisor 位；leaf `0x40000000` → 厂商串 `VMwareVMware`/`Microsoft Hv`/`KVMKVMKVM`/`VBoxVBoxVBox`。
- 注册表：`HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum` 含 `VMware`/`Virtual`；`HKLM\HARDWARE\DESCRIPTION\System\BIOS` 的 SystemManufacturer；`HKLM\SOFTWARE\VMware, Inc.\VMware Tools`。
- 设备/驱动：`\\.\VBoxGuest`、`\\.\VMwareService`；文件 `C:\Windows\System32\drivers\vmmouse.sys`/`VBoxGuest.sys`/`vmhgfs.sys`；进程 `vmtoolsd.exe`/`VBoxService.exe`/`VBoxTray.exe`。
- 硬件指纹：MAC OUI —— VMware `00:0C:29`/`00:50:56`、VBox `08:00:27`、Hyper-V `00:15:5D`；磁盘型号/容量、CPU 核心数、BIOS 日期。
- 固件字符串：`strings` 搜 `VMware`/`VirtualBox`/`QEMU`/`SeaBIOS`/`Bochs`。
- 绕过：改 VM 配置隐藏 hypervisor（VMware `hypervisor.cpuid.v0 = "FALSE"`；VBox 改 DMI/设备名）；patch 检测分支。结论注明「VM 中行为可能不同」。

## 3. 反沙箱检测

- Sleep 跳过：大 Sleep（分钟级）后才执行恶意行为；检测 `NtDelayExecution`/`Sleep` 调用与后续行为。
- 交互检测：`GetCursorPos`、`GetAsyncKeyState`、`GetForegroundWindow`、鼠标点击计数、`GetSystemMetrics`。
- 环境指纹：用户名（`sandbox`/`virus`/`malware`/`test`）、计算机名、语言（`GetUserDefaultUILanguage` 期望 0x409/0x804）、时区、区域设置。
- 资源：磁盘可用空间 <60GB、内存 <2~4GB、CPU 核心 <2、屏幕分辨率、开机时长（GetTickCount <10 分钟）。
- 进程/模块：`vmtoolsd.exe`、`wireshark.exe`、`procmon.exe`、`idaq.exe`、`x64dbg.exe`、`python.exe`；分析工具目录名。
- 路径：`C:\agent\`、`C:\sandbox\`、`C:\analysis\`、文件名含 `sample`/`malware`/`test`。
- 绕过：给足资源、改用户名/语言/时区、真实等待（沙箱内加速 Sleep）、隐藏分析工具；结论写「沙箱环境不适配，行为可能未触发」。

## 4. 反汇编对抗

- 花指令（junk bytes）：`E8`/`EB` 后接垃圾字节，线性反汇编得到错误指令；识别：出现大量无效指令而顺序执行能跳回正常代码。处理：从已知入口顺序反汇编，遇 `jmp +N` 用正确偏移重来；`$RK disasm --offset <正确起点>` 多起点交叉验证。
- 跳转混淆/不透明谓词：`test eax,eax; jz` 恒真/恒假；识别常量条件，静态 patch 或动态记录实际路径。
- 指令重叠/多入口：同一字节被不同偏移解读；判据是函数边界异常、两条路径结果不同；从调用点分别反汇编对照。
- 无 IDA 时的近似：写 Python 单字节 opcode 长度表做顺序解码，标注「近似」；复杂函数交用户在 VM 用 Ghidra/IDA。
- 原则：每处可疑都记「假设 → 验证方式 → 结果」，别硬啃；结论区分已证实/推测。

## 5. 加壳/混淆识别清单

- 节：熵 >7.2、写+执行、节名 `UPX0`/`.vmp0`/`.themida`/`.enigma1`、节数少、最后一节 raw 远大于 vsize。
- 头：入口在最后节、SizeOfImage 异常、导入/重定位目录被抹、Checksum 错、时间戳 0/未来、overlay 占比大。
- 导入：函数数 <10、只有 LoadLibrary/GetProcAddress、无导入；运行时动态解析。
- 资源：`RT_RCDATA`/自定义资源体积大且高熵（加密配置/载荷）。
- 其它：TLS 回调先执行；CLR 目录非空但内容异常（.NET 混淆器）。
- 决策：UPX/FSG 类可脱（VM 工具）；Themida/VMProtect 成本高 → 优先取配置/字符串/网络行为，报告明确写「未脱壳，结论来自静态配置+行为」。

## 6. IAT 加密与重建

- 特征：导入表为空/垃圾、运行时频繁 `GetProcAddress`、哈希遍历模块列表（ROR13）、`LoadLibrary` 调用集中。
- 重建（VM）：x64dbg 停在 OEP → Scylla：`IAT Autosearch` → `Get Imports` → `Fix Dump`；或 dump 后遍历内存 IAT 区域把指针映射回 `模块+偏移`。
- 静态替代：`$RK strings` 搜 DLL/API 名；`disasm` 找 API 哈希算法与常量表，写 Python 还原 hash→函数名（可用本机 System32 DLL 的导出表建映射：`$RK pe C:\Windows\System32\kernel32.dll` 的 exports）。
- 判据：dump 后 `$RK pe dump.exe` 的 imports 数量/名称正常（KERNEL32/ADVAPI32/USER32）且 OEP 落在 .text，才算脱壳成功。

## 7. Hook 检测

- 类型：inline hook（函数头 `E9 xx`/`FF 25`）、IAT hook（表项指向模块外地址）、SSDT/内核 hook、ETW hook。
- 检测（VM 脚本）：对比磁盘文件与内存节内容哈希；检查函数头 5 字节是否为跳转；IAT 地址是否落在合法模块区间。
- 分析者视角：样本自身的 hook 检测属于保护行为，写入报告「反分析」章节，不影响功能结论时标低风险。

## 8. 报告落点

按 `references/reporting.md` 记录：技术点（反调试/反VM/反沙箱/花指令/IAT 加密/hook）、检测位置（地址/API/字符串原文）、绕过方式与是否影响结论置信度；无法绕过时写清「分析受限的范围」。
