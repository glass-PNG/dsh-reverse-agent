# Android APK / so 逆向

加载时机：`$RK info`/`scan` 判定 zip 且含 `AndroidManifest.xml` 与 `classes.dex`，或用户直接给 APK/so。本机无 jadx/apktool/frida/adb，所有需设备/模拟器的步骤写成交给用户的隔离环境清单。

## 1. APK 结构

- 容器：`AndroidManifest.xml`（二进制 AXML）、`classes.dex`（可能 classes2.dex…）、`resources.arsc`、`res/`、`lib/<abi>/*.so`、`assets/`、`META-INF/`（签名）。
- 列目录：`python $RK zip app.apk --list`（entries 含 name/size/crc32）；安全解包：`python $RK zip app.apk --extract-all --outdir out\apk`（拒绝绝对路径与 `..`，不会路径穿越）。
- 快速画像：`python $RK strings out\apk\AndroidManifest.xml --enc utf16le --min 3 --limit 100`（AXML 字符串池里有组件名/权限名，但拿不到属性映射，只能算部分解析）；`python $RK strings out\apk\classes.dex --min 6 --limit 300` 找类名 `Lcom/...;`、URL、日志 tag。

## 2. 加固识别

| 厂商 | 特征文件/目录 | 特征类名/字符串 |
|---|---|---|
| 360 | `libjiagu.so`/`libjiagu_a64.so`、`assets/libjiagu*` | `com.stub.StubApp`、`com.qihoo.util`、`jiagu` |
| 梆梆 | `libSecShell.so`/`libsecexe*.so`、`assets/` 下加密 dex | `com.secneo.apkwrapper`、`SecShell` |
| 爱加密 | `libexec.so`/`libexecmain.so`、`ijiami.dat`、`libijiami*.so` | `com.shell.SuperApplication`、`ijiami` |
| 腾讯乐固 | `libshella*.so`/`libshellx*.so`、`assets/0OO00l111l1l` | `com.tencent.StubShell` |
| 娜迦 | `libchaosvmp.so`/`libddog.so`/`libfdog.so`/`libnagain.so` | `naga` |
| 阿里聚安全 | `libmobisec.so` | `mobisec` |

判据：`lib/` 下只有一个加固 so 且 `classes.dex` 很小（<200KB）、`strings classes.dex` 无业务逻辑/HTTP/加密关键词、`assets/` 出现加密 dex → 判加固，转脱壳；`python $RK entropy classes.dex --top 5` 熵接近 8 → 加密载荷。

## 3. 脱壳（用户隔离环境，先确认授权）

- 前提：**有 root 的 Android 模拟器**（Android Studio AVD 或 Genymotion）+ 与设备架构匹配的 frida-server；本机无 adb/frida，禁止在本机尝试。只对用户授权 App 脱壳。
- 方案 A（推荐）：`python -m pip install frida-tools frida-dexdump`（用户 VM/主机均可，需 adb 连接模拟器）→ `frida-dexdump -U -f com.pkg.name` → 内存中 dump 出 dex。
- 方案 B：FART / Youpk（需 root 设备或自编译 ROM），适合静态加固强的样本。
- 方案 C：重打包注入 frida-gadget（改包+重签，见 §7），只在授权测试设备上用。
- 验证：dump 结果 `python $RK scan dumped.dex` 应命中 `dex`（magic `64 65 78 0a`）；`strings --min 6` 出现业务类名/URL/加密关键词才算成功；失败常见原因：只脱了壳 dex 没脱真实 dex、架构不匹配、脱壳时机太早。
- 合规：不得绕过商业授权、不得获取他人数据；脱壳结果不外传。

## 4. DEX 分析（无 jadx/baksmali 时）

本机未装 jadx/apktool/baksmali，可用路径：

1. `python -m pip install androguard`（纯 Python；版本间 API 有差异，先 `python -c "import androguard; print(androguard.__version__)"`），用其 API 解析 class/method/字符串/交叉引用。
2. 隔离 VM 装 jadx（`jadx -d out classes.dex` 或 GUI）或 baksmali/smali；需要高质量反编译时这是正路。也可用在线反编译服务，但**敏感/商业样本禁止上传**，仅限公开题或用户明确同意。
3. 本机无依赖组合：
   - `python $RK strings classes.dex --min 6 --limit 500`：类名、方法名、URL、User-Agent、日志 tag（DEX 的 string_ids 是 MUTF-8 明文，可直接读）。
   - `python $RK search classes.dex --ascii "sign"` / `--ascii "http"` / `--ascii "native"`：定位加签/网络/native 声明。
   - `python $RK entropy classes.dex` 判断是否加密/加固。
   - 写 Python 解析 DEX 头（magic/checksum/file_size/string_ids_size/offset、method_ids_size）做方法表枚举；dex 不是机器码，**不要用 `disasm` 反汇编 dex**。
4. 关注：`Application`/`Activity` 的 `onCreate`、`System.loadLibrary("xxx")`、`native` 方法声明 → 这些决定 so 入口。

## 5. so 分析

- ABI 拆分：`lib/arm64-v8a/`（ARM64）、`lib/armeabi-v7a/`（ARM32）、`lib/x86_64/`、`lib/x86/`。反汇编必须匹配：`python $RK disasm lib/arm64-v8a/libx.so --arch arm64 --offset <十进制> --count 64`；ARM32 用 `--arch arm`。
- 结构/符号：`python $RK elf libx.so` 看 needed、imported/exported、hardening（加固 so 常见 no PIE 但 relro 完整）；`python $RK strings libx.so --min 5` 搜 `Java_`（静态注册）与 `JNI_OnLoad`。
- 动态注册 RegisterNatives：JNI_OnLoad 中 `env->RegisterNatives(clazz, methods, n)`，methods 是 `{name, signature, fnPtr}` 数组。定位：从 `JNI_OnLoad` 起 `disasm`，跟 `GetEnv`→`FindClass`→`RegisterNatives`；字符串里出现 `(Ljava/lang/String;)Ljava/lang/String;` 形式签名即注册表就在附近。注册后的 native 函数没有 `Java_` 前缀，字符串搜不到，只能靠 RegisterNatives 交叉引用。
- 常见加密实现：AES（S-box 表/`aesenc` 指令）、RSA（大整数运算/`__gmpz` 风格常量）、XXTEA/TEA（常量 `0x9E3779B9`/`0x61C88647`）、字符串解密（短循环 + XOR + 基址）、白盒 AES（大量查表、无标准 S-box 直接出现）。
- 判据：so 熵 >7.2 且搜不到 `Java_` 字符串 → 可能被加固/壳；`.init_array`/`JNI_OnLoad` 中有 `/proc/self/maps` 读取、`ptrace`、`frida`/`gum`/`xposed` 字符串 → 有反调试/反 hook（见 `references/anti-analysis.md`）。
- 用户环境动态 hook（授权测试）：`Interceptor.attach(Module.findExportByName("libx.so", "JNI_OnLoad"), {onEnter: function(a){...}, onLeave: function(r){...}})`；无 frida 时用 Python 重写算法做静态还原。

## 6. Manifest / 签名 / 证书校验

- 优先在 VM 用 `apktool d app.apk` 得到可读 XML；本机只能 `strings --enc utf16le` 部分读取（标「部分解析」）。
- 关键属性：`android:debuggable`、`android:allowBackup`、组件 `exported`、`usesCleartextTraffic`、`networkSecurityConfig`、`targetSdkVersion`、`android:permission`。
- 签名：`META-INF/*.RSA`/`CERT.RSA`；本机可 `python -m pip install pycryptodome` + PKCS#7 解析提取证书，或 `openssl pkcs7 -inform DER -print_certs`（若装了 openssl）；比对证书哈希判断是否二次打包。
- 证书校验定位：搜 `getPackageInfo`、`GET_SIGNATURES`、`Signature`、`X509Certificate`、`checkServerTrusted`、`CertificatePinner`、`okhttp3`；失败分支常 `System.exit(0)` 或 throw → 可作为 patch 点（仅授权测试）。

## 7. 修改与重打包（仅授权测试）

- 标准链路：VM 内 `apktool d` 改 smali/资源 → `apktool b` → `apksigner sign`（或 `jarsigner`）→ 装到隔离测试机。
- 本机无 apktool/apksigner 的边界：`zip` 解包后可直接替换 `assets/`、`res/raw/` 等**非编译资源**并用 zip 重打包，但改 AXML/arsc/smali 会被工具链校验拦下；**不要手工改 dex 字节码后声称可运行**（校验、对齐、签名都会失败）。需要改包时明确让用户在 VM 安装 apktool + Android SDK build-tools。
- 改包后必须报告：签名变化（新指纹）、与官方包的差异、风险提示。

## 8. 网络协议与隐私

- 抓包：隔离真机/模拟器 + mitmproxy/Charles + 系统证书；SSL pinning 需 frida 脚本绕过（用户环境）。本机无抓包工具，不做动态抓包。
- 定位加密字段：搜 `sign`/`signature`/`token`/`timestamp`/`nonce`/`encrypt`/`key`/`iv`、`HmacSHA256`、`AES`、`RSA`、`okhttp` Interceptor、`X-` 头；结合 frida hook `okhttp3.Request$Builder.addHeader` 或 Java 层方法打印明文。
- frida hook 模板（Java 层，用户环境）：
  ```javascript
  Java.perform(function () {
    var C = Java.use("com.x.y.SignUtil");
    C.sign.overload("java.lang.String").implementation = function (s) {
      console.log("[sign in]", s);
      var r = this.sign(s);
      console.log("[sign out]", r);
      return r;
    };
  });
  ```
- 隐私合规：只分析授权样本；日志/上报里的手机号、IMEI、位置、账号要脱敏；不协助绕过隐私授权或窃取数据。
