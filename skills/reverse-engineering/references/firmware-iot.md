# 固件与 IoT 逆向

加载时机：目标不是标准 PE/ELF（`info` 的 format=unknown 或大体积 blob），或用户说「路由器/摄像头/光猫/OTA 包/固件镜像」；`scan` 命中 squashfs/cramfs/uimage/ubi 时。本机未装 binwalk/QEMU/WSL 工具链，所有模拟与运行步骤交用户在隔离 VM 执行。

## 1. 获取与保全

- 合法来源：厂商官网支持页、OTA 更新包、设备 Web 管理页上传的升级包、固件更新服务器（`strings` 找 URL）；硬件提取（UART/SPI flash 读取）仅限用户自有设备。
- 保全：先 `python $RK hash <fw>` 记录哈希，原件只读保存；所有提取产物写 `reports/assets/fw/`，不覆盖原文件。
- 初判：`python $RK info <fw>`（多为 unknown）、`python $RK entropy <fw> --top 10` 找压缩/加密/文件系统区、`python $RK hexdump <fw> --offset 0 --length 256` 看头部（厂商自定义头、`hsqs`、`UBI#`、`27 05 19 56` uImage）。

## 2. 分段（替代 binwalk）

- 全量魔数扫描：`python $RK scan <fw> --find all` → `hits: [{offset, type, detail}]`，覆盖内嵌 PE/ELF、gzip/xz/zstd/7z/rar/squashfs/cramfs/jffs2/uimage/ubi/ext 等。
- 只看关注类型：`python $RK scan <fw> --find pe`（嵌入式 PE 载荷）、`--find filesystems`、`--find elf`、`--find archives`。
- 按 hit 提取：`python $RK extract <fw> --offset <hit.offset> --length <到下一个 hit 的差值> --out reports/assets/fw/part_<offset>.bin`；不确定长度时先取保守长度再逐级验证。
- 嵌套解压循环：对 gzip/xz/zstd 用 7-Zip（`7z x part.bin`）或 Python 标准库（`gzip`/`lzma`/`bz2`）解开 → 再 `scan` → 直到出现文件系统。
- 禁止用 `strings` 拼结论：先拿到文件系统或可执行文件，再做语义分析；`scan` 的 offset 是十六进制输出，`extract --offset` 传十进制（0x 前缀自行换算）。

## 3. 文件系统提取与挂载（Windows 可行路径）

| 类型 | magic | 本机可做 | 需 VM/WSL |
|---|---|---|---|
| squashfs | `hsqs`/`sqsh` | 7-Zip 可尝试只读打开；`python -m pip install PySquashfsImage` 纯 Python 提取 | WSL：`sudo apt install squashfs-tools && unsquashfs fw.squashfs -d rootfs` |
| cramfs | `45 3d cd 28` | 7-Zip 支持有限；优先 WSL | WSL：`apt install cramfsprogs; cramfsck -x rootfs fw.cramfs` |
| jffs2 | `85 19 03 20` | `python -m pip install jefferson` 后 `jefferson fw.jffs2 -d rootfs` | — |
| ubifs/ubi | `UBI#` | `python -m pip install ubi_reader` → `ubireader_extract_images`、`ubireader_extract_files` | — |
| ext2/3/4 | 0x438 处 `53 ef` | 7-Zip 可直接打开 ext 镜像提取 | WSL `mount -o loop` |

- Windows 无原生 ext 挂载：用 WSL2（`wsl --install` 后 `wsl -e bash -c "mount -o loop /mnt/d/fw/rootfs.ext2 /mnt/rootfs"`）或 7-Zip 只读提取。
- 提取后优先看：`/etc/init.d/`、`/etc/rc.local`、`/etc/passwd`、`/etc/shadow`、`/etc/config/`、`/nvram/`、`/www/`、`/web/`、`/usr/sbin/`、`/bin/busybox`、`/lib/`。

## 4. 敏感信息检索清单

单文件用 rekit，rootfs 目录用 PowerShell：

```powershell
# 单文件：关键字符串（带 --regex 过滤）
python $RK strings rootfs/etc/config/x --min 6 --limit 500 --regex "(password|passwd|admin|secret|token|key)"
# 目录级：整棵 rootfs 检索
Get-ChildItem rootfs -Recurse -File | Select-String -Pattern 'password|passwd|BEGIN RSA PRIVATE KEY|psk=|wpa_passphrase|AES_KEY' -List
```

- 硬编码凭据：`admin:admin`、`root:`、`default_passwd`、`/etc/shadow` 的 `root:$1$...`；Web 后端源码里的 `strcmp` 常量与默认口令。
- 密钥/凭据：`BEGIN RSA PRIVATE KEY`、`BEGIN OPENSSH PRIVATE KEY`、`wpa_passphrase`、`psk=`、`shared_key`、`*.pem/*.crt/*.key`、`/etc/ssl/`。
- 后门账号：`/etc/passwd` 中 UID 0 的非 root、`/etc/inetd.conf`、`/etc/xinetd.d/`、启动脚本里追加的 `telnetd -l /bin/sh`、`dropbear`、`PermitRootLogin yes`。
- 服务面：`httpd`/`uhttpd`/`lighttpd`、`miniupnpd`、`tr069`、`ddns`、`mqtt`、`telnet`；启动脚本里 `-p` 端口与监听地址。
- 证据要求：每条给「文件路径 + 行/偏移 + 原文」，凭据只保留必要片段并脱敏。

## 5. Web UI 审计

- 定位：`/www`、`/web`、`/htdocs`、`cgi-bin`、`/usr/lib/lua/luci`（OpenWrt）；找 `*.cgi`、`*.lua`、`*.asp`、`*.php`、`*.js`；对应二进制用 `$RK elf`/`strings`/`disasm` 分析。
- 命令注入判据：用户可控参数直接进 `system(`/`popen(`/`exec`/`/bin/sh -c`，且过滤函数（`strchr`/白名单）之前未见字符过滤；同时要证明参数可达（路由/鉴权链）。代码层满足但未实测 → 标「静态疑似」。
- 认证绕过：看 `Cookie`/`Authorization` 解析、`/login` 重定向逻辑、默认口令、session 校验函数；`strcmp` 与常量比较、`if (auth == 1)` 类型错误。
- UPnP：`miniupnpd` 的 `AddPortMapping`/`GetExternalIPAddress` 控制接口版本漏洞；检查是否暴露在 `0.0.0.0`。
- 本机替代：静态审计源码 + `$RK strings` 找危险调用；动态验证只在用户授权设备的隔离网络做。
- 隐私：只分析授权设备，不连接公网目标。

## 6. QEMU 模拟（仅隔离 VM/Ubuntu 内）

- 用户态（优先）：Ubuntu VM `sudo apt install qemu-user-static`；`file rootfs/bin/busybox` 确定架构（MIPS LE/ARM/ARM64）；`sudo qemu-mipsel -L rootfs rootfs/bin/busybox sh`；跑 Web 服务：`sudo qemu-mipsel -L rootfs -E LD_PRELOAD= rootfs/usr/sbin/httpd -p 8080`。
- 系统态（有内核/镜像时）：firmadyne 或 FirmAE（Ubuntu VM 内，需网络隔离）；手工示例：
  ```bash
  qemu-system-mipsel -M malta -kernel vmlinux -hda rootfs.ext2 \
    -append "root=/dev/sda console=ttyS0" -nographic \
    -net nic -net user,hostfwd=tcp::8080-:80
  ```
  ARM 用 `qemu-system-arm -M virt -kernel zImage -append "console=ttyAMA0 root=/dev/vda"`。
- 约束：模拟网络必须 host-only/NAT 隔离，不桥接公网；跑前快照、跑后回滚；模拟器内运行未知固件服务仍算动态分析，放在隔离 VM。
- 本机不做：Windows 主机无 qemu，不要在宿主装来跑未知固件。

## 7. 固件签名校验与绕过判断

- 判据：镜像头有公钥/证书/签名块、尾部有 256/512 字节对齐的签名；Web 升级逻辑里出现 `verify`/`signature`/`rsa`/`ecdsa`/`sha256` 字符串。
- 常见实现：RSA PKCS#1 v1.5 over SHA-256（固件头+镜像）、厂商自定义 CRC/密钥、AES 加密镜像（整体熵接近 8，需先找解密密钥/算法）。
- 绕过判断只到「判断+授权测试方案」：校验在 bootloader（需硬件/漏洞，通常不可行）还是在 Web 升级接口（授权设备上可测）；不在本机执行、不提供可直接刷坏设备的镜像。
- 结论写法：校验点位置（文件/二进制/偏移）、算法、是否已绕过、证据与置信度。

## 8. 交付要求

- 固件分析报告记录：镜像哈希、大小、格式、分段表（offset/type/size/sha256）、文件系统类型与根目录树摘要、发现的凭据/密钥/后门（脱敏）、Web 攻击面、模拟结论。
- 所有 offset 用 0x 十六进制；提取命令原样记录以便复跑。
