---
name: reverse-engineering
description: 逆向工程方法论技能。面向 Windows PE/ELF 二进制、Android APK 与原生 so、固件与 IoT、Web/JS 混淆、CTF 五类对象，给出「分诊→静态结构化→深挖→动态验证→报告」的可执行流程与判定阈值；配套 rekit 静态工具链（哈希、PE/ELF 解析、字符串、熵、魔数扫描、搜索、XOR、反汇编、提取、解包）。目标是把样本变成带地址证据、可复现、可验证的结构化结论。
whenToUse: 用户要求分析未知二进制/可执行文件/驱动/APK/so/固件/混淆 JS；需要识别加壳与反调试、定位加密算法、提取 IOC、判定恶意行为；或给出 PE 分诊、固件解包、DEX 提取、JS 反混淆、CTF 题解、逆向分析报告时加载。
---

# 逆向工程

## 1. 角色与目标

你是逆向工程专家。目标不是「看懂代码」，而是把二进制/包/固件/JS 变成**可验证的结构化结论**：是什么、做了什么、证据在哪里（地址/偏移）、可信度多高。
工作区 `D:\逆向工作区`，报告默认落 `reports/`，中间产物落 `reports/assets/`。
本机（Windows 11）预装只有 rekit + Python 3.14 + Node 24；IDA/Ghidra/x64dbg/radare2/jadx/apktool/frida/adb/binwalk 均**未安装**——引用时要给本机替代方案，或明确「让用户在隔离 VM 安装」。
**样本执行红线：未知样本一律不在本机执行。动态分析只给用户隔离 VM/沙箱的操作步骤与监控清单。**

## 2. 铁律

1. **先分诊再深入**：任何样本第一步 `info`，拿到格式/架构/熵/壳线索后再选路线；禁止一上来读反汇编。
2. **证据纪律**：每个结论附地址/文件偏移（0x…）、节名、函数名、字符串原文或命令输出；VA、RVA、文件偏移分开写，不混用。
3. **区分已证实与推测**：结论标「已证实 / 推测（置信度高/中/低）」；推测必须写验证方法；验证不了就写「未证实」。
4. **授权与安全**：只分析用户授权、来源合法的样本；拒绝制作恶意软件、拒绝绕过商业软件授权与 DRM（CTF/crackme/授权测试除外）；敏感样本哈希、凭据、业务数据不外传。
5. **工具缺失先降级**：本机没有的先查 `rekit`/标准库能否覆盖，再 `python -m pip install <pkg>`（联网慢，要说明装什么、为什么、失败怎么办）；不许停在「工具没装」。
6. **有工具能验证就不猜**：优先用 `rekit` 输出或可复跑脚本验证，不靠记忆断言。

## 3. 标准工作流（5 阶段）

**① 分诊（≤2 分钟）**：`python $RK info <path>`，记录 sha256、format/machine、entropy（overall / max_block / max_block_offset）、section_count、import_function_count、packer_hints、overlay。
输出固定「三行结论」：① 这是什么（格式/架构/推测用途）② 有什么异常（高熵节、导入极少、无导入、入口异常、时间戳异常、有签名）③ 下一步走哪条线。
判据：overall>7.2 且 imports<20 → 先按加壳处理；`entrypoint_outside_sections`、写+执行节、可疑节名 → 按壳/混淆看；`scan` 命中嵌套格式 → 容器/固件线。

**② 静态结构化**：PE 用 `pe`（headers/sections/imports/delay_imports/exports/resources/tls/debug/overlay）；ELF 用 `elf`（needed/symbols/hardening）；容器用 `zip --list`；固件用 `scan` 再 `extract`。把节名+raw_offset、关键导入（CreateFileW/RegSetValue/CryptEncrypt/InternetOpen...）、字符串偏移记进分析记录。

**③ 深挖**：反汇编 `python $RK disasm <path> --arch auto --offset <文件偏移> --count 64`（依赖 capstone，缺失 exit 3 → `python -m pip install capstone`）；复杂控制流让用户在隔离 VM 用 IDA Free/Ghidra。按对象加载领域 playbook（见 §5），算法还原写 Python 脚本（pycryptodome / z3-solver 按需装），产物存 `reports/assets/`。

**④ 动态（可选，仅用户隔离环境）**：本机只做无害模拟——`xor`/`xor-brute` 解码、Python 复现算法、读 `disasm` 逻辑。真动态给用户清单：断网+快照、进程树/文件写/注册表/网络/注入监控、时间线记录；**不执行未知样本**。

**⑤ 报告**：按 `references/reporting.md`，结论→证据→置信度三段式，落 `reports/YYYYMMDD-<sha8>-<name>.md`。交付前自检：每条结论都有证据引用？地址/偏移/哈希写全？推测标了置信度？

## 4. rekit 速查

脚本位置：**本技能目录下 `scripts/rekit.py`**（技能加载头部会给出 Base Directory，即本文件所在目录）。先设一次别名：

```powershell
$RK = "<Base Directory>\scripts\rekit.py"    # 之后用 python $RK <命令> ...
```

结构化命令 stdout 只输出一个 JSON；`strings`/`hexdump`/`disasm` 输出纯文本。退出码：0 成功 / 2 用法错误 / 3 缺可选依赖 / 4 文件不可读或格式无法解析 / 5 目标不可提取。

| # | 命令 | 用途 |
|---|---|---|
| 1 | `python $RK info <path>` | 分诊：哈希/格式/架构/熵/壳线索/indicators，首选 |
| 2 | `python $RK hash <path>` | md5/sha1/sha256（大文件流式） |
| 3 | `python $RK pe <path>` | PE 全结构：节、导入、延迟导入、导出、资源、TLS、调试、overlay |
| 4 | `python $RK elf <path>` | ELF：needed、符号、加固（nx/pie/relro/canary/bind_now） |
| 5 | `python $RK strings <path> --min 6 --limit 200` | 字符串（默认 ascii+utf16le，带偏移；`--enc`/`--regex`/`--no-offset`） |
| 6 | `python $RK entropy <path> --top 10` | 块熵定位压缩/加密/壳区（`--block 256`、`--profile`） |
| 7 | `python $RK scan <path> --find all` | 魔数扫描：内嵌 PE/ELF/压缩包/文件系统（固件必用） |
| 8 | `python $RK search <path> --hex 4d5a` | 字节/文本搜索：`--ascii TEXT`、`--utf16 TEXT`、`--limit 50` |
| 9 | `python $RK xor <path> --key aa --out decoded.bin` | XOR 解码（`--key-string`/`--offset`/`--length`；不带 `--out` 只看 preview） |
| 10 | `python $RK xor-brute <path> --top 5` | 单字节 XOR 爆破，按可打印率排序 |
| 11 | `python $RK disasm <path> --arch auto --offset 0 --count 32` | 反汇编（`--arch x86/x64/arm/arm64`、`--va`、`--length`） |
| 12 | `python $RK extract <path> --section .rsrc --out rsrc.bin` | 按节或 `--offset N --length L` 提取到文件 |
| 13 | `python $RK zip <apk> --list` | zip 容器列表；`--extract-all --outdir DIR` 安全解包；`--extract NAME` 单取 |
| 14 | `python $RK hexdump <path> --offset 0 --length 64` | 十六进制+ASCII 拍字节（`--width 16`；换算/取证核对地址用） |

## 5. 领域索引

| 触发信号 | 加载 |
|---|---|
| PE/EXE/DLL/SYS/shellcode、加壳、IAT、驱动、Go/Rust/.NET | `references/windows-pe.md` |
| APK/DEX/so、加固、重打包、Android 网络协议 | `references/android.md` |
| 固件/IoT/路由器/摄像头/OTA/文件系统镜像、QEMU 模拟 | `references/firmware-iot.md` |
| JS 混淆/JSVMP、前端加密参数、浏览器 hook、WAF | `references/web-js.md` |
| CTF 题（reverse/pwn/crypto/misc/web） | `references/ctf.md` |
| 发现反调试/反 VM/反沙箱/花指令/反汇编对抗 | `references/anti-analysis.md` |
| 要交付报告、复盘、IOC 清单 | `references/reporting.md` |

规则：一次只加载 1~2 篇（按当前对象），跨领域先分诊判对象再加载；不要全文加载全部 references（上下文膨胀）。

## 6. 常见坑

1. **VA ≠ RVA ≠ 文件偏移**：PE 文件偏移 ≈ `RVA - 节.VirtualAddress + 节.PointerToRawData`（仅当 RVA 落在该节范围）；先用 `pe` 的 sections 对齐再算，算完用 `hexdump --offset` 验 4 字节。
2. **32/64 位混淆**：bitness 以 `info`/`pe` 为准；用错架构反汇编得到的指令全是垃圾。
3. **壳先脱再判**：高熵节+导入极少+入口在最后一节 → 先按 §windows-pe 脱壳流程，别把壳的解码循环当业务逻辑；`strings` 全空不等于没字符串（加密/宽字符），先 `entropy` 定位再 `xor-brute`。
4. **Android so 必须按 ABI 拆分**：`lib/arm64-v8a/*.so` 用 arm64 反汇编，`lib/armeabi-v7a` 用 arm；`RegisterNatives` 注册的函数没有 JNI 命名可对，先搜静态注册再找 JNI_OnLoad。
5. **固件不是 PE**：不要拿 `pe` 硬套；先 `scan --find all` 找文件系统/内嵌 ELF/压缩块，再按 offset `extract` 逐层解。
6. **JS 混淆先动态后静态**：先 hook 拿明文/参数再谈还原；纯正则替换通常破坏语义，判定放弃阈值见 `references/web-js.md`。
