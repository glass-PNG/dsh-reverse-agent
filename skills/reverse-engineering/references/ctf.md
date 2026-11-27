# CTF 作战手册

加载时机：用户给 CTF 题/附件/靶机，或明确说 reverse/pwn/crypto/misc/web 题型。本机只有 rekit + Python 3.14 + Node 24；缺 pwntools/IDA/Ghidra/Wireshark 时按本文替代方案办。

## 0. 通用起手式（每题 1 分钟）

1. `python $RK info <附件>`：类型/架构/熵/哈希 → 决定题型；纯文本附件先 `read`。
2. `python $RK strings <附件> --min 4 --limit 200`：找 flag 格式、提示语、URL、源码路径。
3. `python $RK hexdump <附件> --offset 0 --length 128`：确认文件头是否被改。
4. 读题面：题目名/描述/hint 常指向算法或工具；先看附件数量与大小。
5. 时间分配：单题 80 分钟无实质进展先换题，最后 30 分钟回填；低分题优先。

## 1. reverse

- 流程：`info` → `strings` → 找主函数（PE 看 `pe` 的 entrypoint_rva/导入；ELF 看 `elf` 的 symbols 里 `main`）→ `disasm` 关键函数（`python $RK disasm <file> --arch auto --offset <十进制> --count 64`，需 capstone）→ 还原算法 → Python 复现 → 得 flag。
- 判据：能静态读出比较/编码逻辑就静态做；循环/查表复杂时写 Python 逐字节模拟（不执行样本，crackme 在用户明确授权+隔离 VM 里才可运行）。
- 常见套路：输入逐字符比较（找循环 + `cmp`）、XOR+base64、自定义编码表、运行时拼接 flag、反调试导致直接跑失败。
- 本机未装 IDA/Ghidra：用 `disasm` + `strings` + Python 模拟；复杂控制流请用户在 VM 装 IDA Free/Ghidra（给下载与安装指引，不代下）。
- 动调（VM 内 x64dbg）：在比较指令处下断点看寄存器/栈真值，直接读 flag；记录断点地址与命令。

```python
# 逐字节模拟示例：reports/assets/ctf/solve_rev.py
target = bytes.fromhex("2a 2b 2c")   # 从反汇编/cmp 常量抄
flag = bytes(b ^ 0x41 for b in target)
print(flag)
```

## 2. pwn

- 检查（本机无 pwntools checksec）：`python $RK elf <bin>` 看 `hardening.nx/pie/relro/canary/bind_now`，`info.file_type` 看架构；导入里有没有 `system`/`execve`。
- 常见漏洞：栈溢出（ret2text/ret2libc/ret2syscall）、格式化字符串、堆（UAF/double free/tcache）、整数溢出、命令注入。
- 环境：`python -m pip install pwntools`（联网慢；装不上用标准库 socket+struct）。
- 偏移：pwntools `cyclic(200)`/`cyclic_find`，或手算（`A*72 + addr`）；libc 泄漏后用 `elf.symbols` 与 libc 偏移对齐，本地/远程不一致先对齐 libc 版本。
- pwntools 模板：
  ```python
  from pwn import *
  context(arch='amd64', os='linux', log_level='debug')
  p = remote('host', 1337)          # 本地: process('./chall')
  p.sendlineafter(b'> ', b'A'*72 + p64(0x401186))
  p.interactive()
  ```
- 无 pwntools 模板：
  ```python
  import socket, struct, sys
  s = socket.create_connection(('host', 1337), timeout=5)
  payload = b'A'*72 + struct.pack('<Q', 0x401186)
  s.sendall(payload + b'\n')
  sys.stdout.buffer.write(s.recv(4096))
  ```
- 合规：只打题目允许的靶机/本地实例，不攻击真实站点；exp 存 `reports/assets/ctf/`。

## 3. crypto

- 先识别：明文/密文格式（hex/base64/PEM/大整数）、给的参数（n,e,c 或 key/iv）、算法线索（题名/常量）。
- RSA 攻击顺序（逐项试）：
  - 小 e（e=3）且 m^e < n：整数开方得 m（`gmpy2.iroot` 或手写二分；`python -m pip install gmpy2`）。
  - 共模：同一 n 不同 e1/e2 → 扩展欧几里得得 s1,s2，`m = pow(c1,s1,n)*pow(c2,s2,n) % n`。
  - 维纳攻击（d 小）：连分数展开 e/n，试每个收敛子求 d；脚本约 30 行，写 `reports/assets/ctf/wiener.py`。
  - 小因子/接近因子：`sympy.factorint(n)`；费马分解（p、q 接近，n 为奇数时迭代 `a=isqrt(n)+1`）。
  - 低指数广播（同 m 多组 n,e）：CRT 合成后开方（Håstad）。
  - 已知明文关系/填充：`m = c^d mod n` 用泄漏的 d 或 phi 直接解。
  - 其它：`e` 与 `phi(n)` 不互素、`n` 可分解、`dp` 泄漏、`p=q`。
- AES：先判模式——ECB（相同明文块密文相同）、CBC（需 iv，注意 padding oracle）、CTR（nonce 重用=两次密文异或得明文异或）；`python -m pip install pycryptodome`，`from Crypto.Cipher import AES`；PKCS#7 去填充手写（`pad = c[-1]; c[:-pad]`）。
- XOR/编码链：先 `python $RK xor-brute <cipher> --top 10` 单字节；多字节用已知明文 `flag{` 反推 key 再 `python $RK xor <cipher> --key <hex> --out plain.bin`；编码链（base64/base32/hex/url/rot13/morse/JSFuck）用 Python 反复解码打印候选。
- 工具缺失：RSA 数学用标准库 + sympy/gmpy2（pip）；不要为敏感题目用在线网站，写本地脚本。

## 4. misc

- 文件头修复：`info` 报 unknown 且 `hexdump` 头被改 → 按 magic 补：PNG `89 50 4E 47`、JPG `FF D8`、ZIP `50 4B 03 04`、GZIP `1F 8B`、RAR `52 61 72 21`、7z、BMP、ELF `7F 45 4C 46`、PE `4D 5A`；改后用 `python $RK scan` 验证。
- 隐写：`python -m pip install Pillow` 写 LSB（按位读 RGB 最低位拼字节）、看 EXIF、文件尾附加数据（`python $RK scan` 找内嵌 zip）、PNG 块分析（tEXt/iTXt）；盲水印/频谱成本高，判断是否值得。
- 流量：本机无 Wireshark；`python -m pip install scapy` 解析 pcap（`rdpcap`），提取 HTTP 对象/凭据/传输文件；或 `dpkt`。
- 压缩包伪加密：本地文件头与中央目录的加密标志位不一致；用 Python 改正确标志后解压（注意 CRC 校验），或 7z 强行解出。
- 音频/二维码：Pillow 分析频谱图；二维码 `python -m pip install opencv-python` 解码（pyzbar 在 Windows 需 zbar DLL，优先 opencv）。
- 判据：见「附加数据/尾部数据」先 `scan` + `search --hex` 找下一个 magic，逐层剥。

## 5. web

- 源码泄露：`curl.exe http://host/.git/HEAD`、`/.svn/entries`、`/www.zip`、`/backup.sql`、`/index.php.bak`、`/.DS_Store`；本机有 curl.exe，也可 Python urllib。
- 反序列化：PHP（`O:`/`a:`、`__destruct`/`__wakeup`）、Python pickle、Java（base64 `rO0AB`）——先识别 payload 格式，再找 gadget 链。
- SSTI：试 `{{7*7}}`、`${7*7}`、`<%= 7*7 %>`；确认引擎后构造对应 payload（仅靶机）。
- 目录扫描：本机无 dirsearch，用 Python 字典轮询（自带小字典：admin/login/api/.git/flag.php），或 `python -m pip install dirsearch`。
- 只测试题目环境；不扫描公网真实站点。

## 6. flag 提取与验证

- 格式按赛题说明（`flag{...}`/`DASCTF{...}`/`ctfhub{...}` 等），拿到立即提交验证，不留到最后。
- 题解记录：考点、关键代码/命令、复原脚本路径、结论；给 Lead 的结论附证据（地址/命令输出）。
- 失败也产出：已排除算法、已确认的输入输出样例、下一步假设——便于换人接续。

## 7. 时间分配与并行

- 80 分钟规则：单题超时切换，先拿低分题。
- 静态（本机）与动态/在线环境（用户 VM）分开推进；不因等环境阻塞。
- 赛末 30 分钟：回填已验证 flag、整理题解、补写未解出的进展。
