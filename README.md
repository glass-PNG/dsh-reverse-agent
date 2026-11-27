# dsh-reverse-agent

给 [DeepSeek Harness](https://github.com/deepseek-ai) 的 **「逆向工程」Agent 预设**：在新建会话时选择该模式，即可获得一名带逆向工程角色提示词、内置静态分析工具链与领域方法论的中文逆向 Agent。

> 当前覆盖：Windows PE/EXE/DLL/驱动/shellcode、ELF、Android（APK/so/加固）、固件与嵌入式/IoT、Web/JS 混淆、通用 CTF。

## 特性

- **预设即装即用**：安装 bundle 后，新建会话的预设下拉出现「逆向工程」（id `reverse`），persona 内置分诊流程、证据纪律（偏移/RVA/VA 区分、结论附置信度）、安全红线和中文报告模板。
- **rekit 静态分析工具链**（技能自带脚本，纯 Python 标准库，无第三方依赖）：`info`、`hash`、`pe`、`elf`、`strings`、`entropy`、`hexdump`、`scan`、`search`、`xor`、`xor-brute`、`disasm`（可选 capstone）、`extract`、`zip`。全部输出 JSON，便于 Agent 二次处理。
- **技能化方法论**：`reverse-engineering` 技能包含 5 阶段工作流 + 7 篇按需加载的领域 playbook（Windows PE、Android、固件/IoT、Web/JS、CTF、反分析、报告），不把长文档塞进系统提示词，节省上下文。
- **按平台自适应**：Windows 上启用 `pwsh`，其他平台启用 `bash`；不需要的工具（web/定时任务/文件搜索）按标准预设配置裁剪。
- **静态分析优先**：默认不执行未知样本；rekit 只做解析与提取，不做动态调试。

## 安装

DSH 中通过 `plugin_manager` 安装 bundle（二选一）：

**方式 A：直接从 GitHub 安装**

```
plugin_manager(action="install_bundle", target="github:glass-PNG/dsh-reverse-agent")
```

**方式 B：克隆到本地目录后安装**（便于自行修改）

```bash
git clone https://github.com/glass-PNG/dsh-reverse-agent.git
```

```
plugin_manager(action="install_bundle", target="<clone 的绝对路径>")
```

安装成功后：

1. 刷新 DSH Web GUI（预设注册表会热更新，无需重启）；
2. 新建会话 → 预设选择「**逆向工程**」；
3. 发送任务，例如：`用 rekit 分析 C:\Windows\System32\notepad.exe，给我分诊结论`。

如果预设卡片显示「加载失败」，把卡片上的错误原文提 issue；常见原因是 DSH 版本过旧（需要支持 `@deepseek-ai/dsh-agent-preset` 的版本）。

## rekit 工具链

rekit 位于技能目录 `skills/reverse-engineering/scripts/rekit.py`，也可以脱离 Agent 直接在命令行使用（Python 3.8+）：

```bash
RK=dsh-reverse-agent/skills/reverse-engineering/scripts/rekit.py

python $RK info  sample.exe          # 分诊：格式/架构/熵/哈希/壳线索/结构摘要
python $RK pe    sample.exe          # PE：节表、导入导出、异常、签名目录、资源
python $RK scan  sample.exe --min-severity medium   # 字符串/互斥体/URL/加密常量线索
python $RK xor   sample.bin --key "flag"            # XOR 编解码
python $RK disasm sample.bin --arch x86 --base 0x401000 --start 0 --length 0x80  # 需 capstone
python $RK extract archive.zip --entry app/libtarget.so --out ./libtarget.so
```

- stdout 为单个 JSON 对象；`-o/--output` 可写文件；
- 退出码：`0` 成功、`2` 用法错误、`3` 缺少可选依赖（如 capstone）、`4` 文件不可读/格式无法解析、`5` 目标不可提取；
- 自测：`python skills/reverse-engineering/scripts/test_rekit.py`（102 项检查，应输出 `ALL TESTS PASSED (102)`）。

## 目录结构

```
dsh-reverse-agent/
├── package.json                 # bundle 声明：dsh.bundle.patch -> cordis.patch.yml
├── cordis.patch.yml             # 预设声明（@deepseek-ai/dsh-agent-preset，id=reverse）
├── skills/
│   └── reverse-engineering/
│       ├── SKILL.md             # 技能入口：工作流、rekit 速查、领域索引、常见坑
│       ├── references/          # 7 篇领域 playbook（按需加载）
│       │   ├── windows-pe.md    ├── android.md
│       │   ├── firmware-iot.md  ├── web-js.md
│       │   ├── ctf.md           ├── anti-analysis.md
│       │   └── reporting.md
│       └── scripts/
│           ├── rekit.py         # 静态分析 CLI
│           ├── test_rekit.py    # 自测
│           └── README.md        # rekit 用法与数据结构
├── README.md
├── LICENSE                      # MIT
└── .gitignore
```

## 安全边界

- **未知样本不在本机执行**：默认只用 rekit 做静态解析；动态分析需用户确认进入隔离环境（VM/真机）。
- **不承诺超出环境的工具**：本 bundle 不捆绑 IDA/Ghidra/x64dbg/frida/jadx 等；Android/固件/动态场景会给出替代静态方案或环境准备清单。
- 技能中的 `xor-brute` 对短样本密钥存在多解，结果需结合上下文判断（见 `scripts/README.md`）。

## 卸载

```
plugin_manager(action="remove_bundle", target="dsh-reverse-agent")
```

## 兼容性

- 需要 DSH 支持 `@deepseek-ai/dsh-agent-preset`（预设）与 `@deepseek-ai/dsh-skill-filesystem`（技能根）插件；已在 Windows + 内置 pwsh 环境验证，Linux/macOS 会自动启用 `bash` 分支。
- 技能目录通过 `!!js` 从宿主 profile 解析，不依赖本机绝对路径，安装位置可自由。

## 维护

- 修改 `skills/` 内容**无需重装**（技能根被监听，新会话生效）；
- 修改 `cordis.patch.yml`（预设插件清单）后需 `remove_bundle` → `install_bundle` 重装；
- 新增领域 playbook：在 `references/` 加文档，并在 `SKILL.md` 的领域索引加一行，保持 `SKILL.md` 正文精简。

## License

[MIT](LICENSE)
