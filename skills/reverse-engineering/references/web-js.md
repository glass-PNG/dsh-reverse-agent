# Web / JS 混淆逆向

加载时机：用户给 URL/JS 文件，要还原加密参数（sign/token）、分析混淆代码、绕过前端检测，或 CTF web 题。本机无浏览器自动化/抓包工具，动态 hook 与在线验证交用户在隔离 VM 浏览器执行或提供脚本。

## 0. Node 环境（DSH 自带，不在 PATH）

```powershell
$NODE = (Get-ChildItem "$env:DSH_HOME\dsh-runtimes" -Recurse -Filter node.exe -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
& $NODE --version        # 本机实测 v24.21.0，路径 ...\dependencies\node\bin\node.exe
$PNPM = "$env:DSH_HOME\dsh-runtimes\dsh-primary-runtime\dependencies\pnpm\bin\pnpm.mjs"
& $NODE $PNPM add @babel/parser @babel/traverse @babel/generator   # 需要 AST 时（联网慢，可只装到 reports/assets/js）
```

- 反混淆脚本与中间产物放 `reports/assets/js/`；不把 node_modules 放技能目录。
- 常用 `node -e` 一行式（先统计规模，再决定路线）：
  ```powershell
  & $NODE -e "const fs=require('fs');const s=fs.readFileSync('in.js','utf8');console.log('len',s.length,'eval',(s.match(/eval/g)||[]).length,'_0x',(s.match(/_0x/g)||[]).length)"
  ```
- 无网络/不想装包时的替代路线见 §2 的「轻量法」。

## 1. 混淆类型识别

| 类型 | 特征 | 处理 |
|---|---|---|
| obfuscator.io / javascript-obfuscator | 大量 `_0x` 变量、字符串数组 + 偏移函数、`while(!![])`、控制流平坦化 `switch`、`debugger` 保护 | AST 还原字符串数组与控制流（babel） |
| P.A.C.K.E.R. / eval packer | 外层 `eval(function(p,a,c,k,e,d){...})`，参数是字典数组 | 提取 p/a/c/k 按 packer 算法解，或把 `eval` 换成打印 |
| 自研 eval/Function 打包 | 单行 IIFE、`Function("...")()`、超长 base64 + `atob` | 先格式化，找到解码入口再替换 |
| JSVMP（VM 保护） | 大 `switch` 解释器 + 字节码数组、`charCodeAt` 密集、`while(1)` 分发 | 动态 trace 指令序列 → 静态还原（成本高，见 §7） |
| WASM 保护 | `WebAssembly.instantiate` + `.wasm` 资源 | 提取 wasm，`wasm2wat`（VM/在线）后分析 |
| 仅压缩 | 单行、变量名保留、`!function(e){...}` | 直接格式化读逻辑 |

判据：文件里 `_0x` 标识符 >100 且字符串数组函数存在 → 字符串混淆；出现 `switch` + `while` + 字节码数组 → JSVMP；只有 eval 外壳、内层可读 → packer。

## 2. 反混淆步骤（通用）

1. **格式化**：`& $NODE $PNPM dlx prettier --parser babel in.js > out.js`（无网时用简单 Python 在 `;`/`}` 后加换行，先让结构可读）。
2. **找字符串表**：搜 `var _0x\w+\s*=\s*\[`、`\b_0x[0-9a-f]{4,6}\b`、`atob(`、`fromCharCode`、`String.fromCharCode`；确认解码函数（如 `_0xabc(index, key)`）。
3. **还原字符串（轻量法，无需 babel）**：只执行解码函数（不执行主逻辑），再用正则替换调用点：
   ```javascript
   // reports/assets/js/decode-strings.js  用法: node decode-strings.js in.js out.js
   const fs = require('fs'), vm = require('vm');
   const src = fs.readFileSync(process.argv[2], 'utf8');
   // 1) 从源码截出 "function _0xabc(...){...}" 与它的数组 var _0xdef=[...]
   const m = src.match(/function (_0x[0-9a-f]+)\([\s\S]*?\n\}/);
   const arr = src.match(/var (_0x[0-9a-f]+)\s*=\s*\[[\s\S]*?\];/);
   const ctx = {}; vm.createContext(ctx);
   vm.runInContext((arr ? arr[0] : '') + '\n' + (m ? m[0] : ''), ctx);
   const dec = ctx[m[1]];
   const out = src.replace(/_\w+\((0x[0-9a-f]+|\d+)\)/g, (s, a) => {
     try { return JSON.stringify(dec(Number(a))); } catch (e) { return s; }
   });
   fs.writeFileSync(process.argv[3], out);
   ```
   **安全**：解码函数可能带反调试/环境检测，先在隔离 VM 跑，或在 `vm` 里屏蔽 `require/process`。
4. **还原控制流**：识别平坦化 dispatcher（`while(!![]){switch(_0x[i++]){...}}`），用 babel `@babel/traverse` 做常量折叠/分支化简；只做文本替换不改变求值顺序，避免破坏语义。
5. **hook 验证**：还原结果与线上行为比对（同输入同输出），不靠肉眼；记录输入/输出/时间。

## 3. 浏览器动态 hook 清单

在隔离 VM 的浏览器 DevTools Console 或 Playwright 页面里注入（先记录，再定位）：

```javascript
// JSON.parse
JSON.parse = new Proxy(JSON.parse, {apply(t, th, a){ const r = Reflect.apply(t, th, a); console.log('[JSON.parse]', a[0], '->', r); return r; }});
// fetch + XHR
const _fetch = window.fetch; window.fetch = async (...a) => { console.log('[fetch]', a); const r = await _fetch(...a); console.log('[status]', r.status); return r; };
const _open = XMLHttpRequest.prototype.open, _send = XMLHttpRequest.prototype.send;
XMLHttpRequest.prototype.open = function(m, u){ console.log('[xhr.open]', m, u); return _open.apply(this, arguments); };
XMLHttpRequest.prototype.send = function(b){ console.log('[xhr.send]', b); return _send.apply(this, arguments); };
// crypto.subtle
const _digest = crypto.subtle.digest.bind(crypto.subtle);
crypto.subtle.digest = async (alg, d) => { const r = await _digest(alg, d); console.log('[digest]', alg, Buffer.from(r).toString('hex')); return r; };
// eval / Function
window.eval = new Proxy(eval, {apply(t, th, a){ console.log('[eval]', String(a[0]).slice(0, 200)); return Reflect.apply(t, th, a); }});
// 定位调用栈：在目标函数入口打印
console.log(new Error().stack);
```

- 抓请求参数后用 `Error().stack` 反查生成 sign 的函数文件/行号；优先从网络调用处反推，不从 eval 入口硬啃。
- 页面有反 hook（`toString` 校验/`console` 检测）时伪装：`window.fetch.toString = () => 'function fetch() { [native code] }'`；或改用 §6 的绕过。
- 记录所有 hook 的输入输出到文件（`reports/assets/js/hook-log.txt`）。

## 4. 加密参数定位关键词表

- 参数名：`sign`/`signature`/`_sign`/`X-Sign`/`x-sign`/`token`/`auth`/`nonce`/`timestamp`/`ts`/`appId`/`channel`/`encrypt`/`data`/`key`/`iv`/`salt`/`pageSize`。
- 算法/库：`md5`/`sha1`/`sha256`/`hmac`/`HmacSHA256`/`CryptoJS`/`AES`/`DES`/`RSA`/`JSEncrypt`/`sm2`/`sm3`/`sm4`/`btoa`/`atob`/`charCodeAt`/`fromCharCode`/`sort()`/`encodeURIComponent`。
- 组合特征：`Object.keys(obj).sort()` + `&key=` 拼接 + 大写 hex（常见加签）；`Date.now()`/`Math.random()`（timestamp/nonce）；`utf8_to_b64`/`encodeBase64`（自研编码）。
- 定位后复现：取函数源码 → node 里补 `window/document/navigator` stub → 相同输入调用，与抓包比对，一致才算证实。

## 5. Node 复现模板

```javascript
// reports/assets/js/sign.js  用法: node sign.js '<params json>'
// 把线上函数复制到此处，补齐依赖；不要 require 线上页面代码
global.window = global; global.navigator = { userAgent: 'Mozilla/5.0' };
global.document = { cookie: '' };
function sign(params) { /* 粘贴还原后的函数 */ }
const p = JSON.parse(process.argv[2] || '{}');
console.log(sign(p));
```

- 缺 AES/RSA 实现时：`& $NODE $PNPM add crypto-js node-forge`（慢，可接受）；或 `python -m pip install pycryptodome` 在 Python 侧复算。
- 判据：同输入/时间戳/随机数下输出与浏览器一致；不一致先怀疑 `Date.now()`、`Math.random()`、编码顺序、浮点。

## 6. 反调试 / 检测与绕过

- 常见：定时 `debugger`、`console.log` 重写检测、`Function.prototype.toString` 校验、DevTools 尺寸检测（`outerWidth - innerWidth > 160`）、`performance.now` 计时、`Error.stack` 格式检测。
- 处理：DevTools 对 `debugger` 行右键「Never pause here」；改用「注入 hook（不改源码）」+ 离线分析；`toString` 伪装见 §3；尺寸检测在独立窗口运行或 patch。
- 只在授权目标上做；抓到的 Cookie/token 属敏感凭据，不写入报告正文。

## 7. WAF / JSVMP 处理策略与放弃判据

- WAF 拦截：先定位维度（UA/TLS 指纹/Cookie/签名）。签名问题回 §3/§4；TLS 指纹需 curl-impersonate 或浏览器环境（本机无，用户 VM 方案）。
- JSVMP：`node --inspect-brk` 后 hook 解释器 dispatch（记录 opcode 与操作数），把字节码翻译成可读指令；单层 VM 通常 1~3 小时可还原，多层嵌套成本指数上升。
- 放弃判据（满足任一即转黑盒）：字节码 >5000 条且无法从请求侧定位；保护层 >1（VM+反调试+环境绑定）；投入 >2 小时仍无稳定 oracle。转黑盒后只能给行为结论并标「推测/黑盒」，不要伪造算法结论。

## 8. 交付输出

- 还原后的函数/脚本路径、输入输出样例、加密算法（算法+密钥+模式+编码链）、定位证据（文件/行号/调用栈）、置信度。
- 敏感数据（Cookie/token/账号）脱敏；CTF 题解流程见 `references/ctf.md`。
