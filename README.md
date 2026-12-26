# webterm

自研 Web 运维网关：多用户登录 → 主机清单 → 浏览器里的 SSH 终端 / RDP / VNC 远程桌面 + SFTP 文件管理 + 资源状态 + 审计。
目标是用一版**结构独立、依赖最小**的实现替换旧版 `webssh` 里承载他人版权的代码，只借鉴"浏览器开终端 / 远程桌面"这个产品思路，不复用其源码。

## 路线定位

本仓库是 **webssh 的合规自研替代实现**（2026-12-26 定案）：旧版 `webssh-1.0.0` 的终端、文件、审计代码来自他人开源实现（MIT © eooce），继续在其上迭代会一直背着代码归属问题。webterm 的自有代码（Go 网关 + 原生 JS 前端）全部重写；前端只引用 3 个通用第三方库（xterm.js、IronRDP WASM、noVNC，许可证与版权见 `web/vendor/README.md`），Go 侧只用标准库 + x/crypto、gorilla/websocket、pkg/sftp。

旧仓库处置：`webssh-1.0.0` 已转私有、停止功能演进，仅作历史参照；线上替换以本仓库为准。

功能对照（旧版 → 本版）：

| 能力 | webssh | webterm |
|---|---|---|
| SSH 终端 | ✅ | ✅ 自有 WS JSON 协议 |
| 密码 / 私钥登录 | ✅ | ✅ |
| 主机清单 | ✅ 数据库 + 管理页 | ✅ `hosts.json` + 页面管理（新增 / 编辑 / 删除） |
| SFTP 文件管理 | ✅ | ✅ 列目录 / 上传 / 下载 / 删除 / 建目录 |
| 命令审计 | 部分 | ✅ 命令级 + 文件操作 + 桌面会话事件，`sid` 串联、带操作人 `by` |
| 服务资源状态 | ✅ SSH 单行脚本 | ✅ SSH 探针：CPU / 内存 / Swap / 磁盘 / 负载 / 运行时长 |
| RDP 远程桌面 | ✅ RDCleanPath + IronRDP | ✅ 自研 RDCleanPath 桥接 + IronRDP WASM |
| VNC 远程桌面 | ✅ 透明转发 + noVNC | ✅ 自研 WS↔TCP 透明转发 + noVNC |
| 多用户与角色 | ✅ | ✅ admin / operator / viewer，按主机授权 |
| 前端 | Vue3 + Element Plus | 原生 JS，零构建 |

状态：**v0.3.0**。`go build` / `go vet` 通过，`go test ./...` 覆盖 auth、inventory、metrics、desktop（RDCleanPath + X.224 + TLS + WS 中继端到端）、api（角色/授权/CRUD/静态资源）、gateway、files、sftpx。

## 它做什么

- **多用户与角色**（`users.json`）：`admin` 管理全部（含主机/用户管理）、`operator` 在被授权主机上开终端/桌面/文件读写/看审计、`viewer` 只读（资源状态与文件查看）。每个用户有独立的主机授权列表（`["*"]` = 全部）。连续登录失败按来源 IP 锁定；停用/改密/删除立即踢掉该账号所有会话。
- **主机清单**（`hosts.json`）：每台主机有协议 `proto`（`ssh` 默认 / `rdp` / `vnc`），凭据只在服务端使用，接口只下发脱敏字段；页面「管理」可增删改。
- **浏览器终端**：xterm.js 渲染，`/ws` 上走自有的极简 JSON 协议。
- **RDP 远程桌面**：浏览器端 IronRDP（WebAssembly）跑协议栈，`/ws/rdp` 上网关完成 X.224 协商 + TLS 握手并回传服务器证书链，再中继解密后的字节流；目标地址只认主机清单，不采信请求里的 `destination`。
- **VNC 远程桌面**：浏览器端 noVNC，`/ws/vnc` 上网关在 WebSocket 与 VNC 的 TCP 端口之间透明转发。
- **SFTP 文件管理**：列目录、上传（流式，单文件上限 1 GiB）、下载、新建目录、删除。
- **资源状态**：对 SSH 主机单次连接执行探针脚本，解析 CPU（`/proc/stat` 两次采样）、内存（优先 `MemAvailable`）、Swap、磁盘（`/dev/*` 按容量降序最多 8 个）、负载、内核、运行时长。
- **审计**：命令按行还原写入 `audit.jsonl`，文件操作、桌面会话开启/关闭/失败、登录、主机与用户变更同样入库，统一带操作人。
- 静态资源零构建：`web/` 下就是 HTML/CSS/JS，直接由 Go 托管（显式 MIME，`.wasm` 为 `application/wasm`）。

## 与旧版的隔离点

| 维度 | 旧版 webssh | 本项目 |
|---|---|---|
| HTTP 框架 | gin + 中间件生态 | 标准库 `net/http` + Go 1.22 路由模式 |
| WS 协议 | 复用 xterm 原始二进制流 | 终端为自定义 JSON：`{t:in/out/win/bye, d:base64}`；RDP/VNC 为二进制 |
| 代码结构 | `controller/` `core/` 分层 | `internal/{config,auth,inventory,sshx,gateway,sftpx,files,desktop,metrics,api,audit}` 按职责切分 |
| 前端 | Vue3 + Element Plus + 打包 | 原生 JS 多脚本，无框架无构建 |
| 认证 | 见旧版 `controller/auth.go` | 多用户库 + 内存会话表 + 来源 IP 失败计数锁定 |
| 桌面桥接 | 旧版 `core/rdpproxy.go` | 重写：`internal/desktop`（DER 编解码、X.224+TLS 握手、双向中继） |

## 快速开始

```bash
# 1. 生成密码哈希
./webterm -hash '你的密码'
# 输出形如 $2a$10$....，填到 config.json 的 admin.password_hash
# 该账号只在首次启动（users.json 不存在）时用来创建首个管理员

# 2. 准备配置
cp config.example.json config.json
cp hosts.example.json hosts.json     # 按真实主机改

# 3. 起服务
./webterm -c config.json             # 默认 127.0.0.1:18080

# 4. 打开 http://127.0.0.1:18080 ，登录后在「管理」里建用户、配主机授权

# 忘记管理员密码 / 从命令行建号（不依赖服务是否在跑）
./webterm -c config.json -reset admin -pw '新密码'
./webterm -c config.json -reset ops1 -pw '新密码' -role operator
```

`hosts.json` 单条示例：

```json
{ "id": "dt01", "name": "DT01 测试机", "proto": "ssh", "addr": "192.0.2.215", "port": 22,
  "user": "ops", "password": "***", "env": "test", "tags": ["dt"] }
```

- SSH 主机把 `password` 换成 `private_key`（PEM 文本）与可选 `passphrase`。
- RDP 主机：`"proto": "rdp"`，默认端口 3389，可加 `"domain": "CORP"`（登录域）。
- VNC 主机：`"proto": "vnc"`，默认端口 5900，密码放 `password`。
- `id` 须为小写字母/数字开头，1-32 位小写字母、数字、`_` 或 `-`。

## 角色与权限

| 角色 | 主机列表 | 终端 / 桌面 WS | 文件读（列/下载） | 文件写（上传/建目录/删除） | 资源状态 | 审计 | 主机 / 用户管理 |
|---|---|---|---|---|---|---|---|
| admin | 全部 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| operator | 仅授权主机 | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| viewer | 仅授权主机 | ❌ | ✅ | ❌ | ✅ | ❌ | ❌ |

## HTTP 接口

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/api/login` `/api/logout` | 公开 / 登录 | 登录 / 注销 |
| GET | `/api/session` | 登录 | 当前会话 `{user:{user,display,role,hosts},ttl_min}` |
| GET | `/api/hosts` | 登录 | 按授权过滤的主机清单（脱敏视图 `proto/has_password/has_key`） |
| POST | `/api/hosts` | admin | 新增主机（端口缺省取协议默认端口） |
| PUT | `/api/hosts/{id}` | admin | 修改主机（未传字段不改，密码类传空串不改） |
| DELETE | `/api/hosts/{id}` | admin | 删除主机 |
| GET | `/api/users` | admin | 用户列表 |
| POST | `/api/users` | admin | 新增用户 `{user,display,password,role,hosts}` |
| PUT | `/api/users/{user}` | admin | 改资料 / 角色 / 授权 / 停用 / 重置密码（不能自禁、自删、自降级） |
| DELETE | `/api/users/{user}` | admin | 删除用户 |
| GET | `/api/audit?limit=` | operator+ | 最近 N 条审计（默认 100，上限 1000） |
| GET | `/api/metrics?host=` | 登录 + 主机授权 | 资源状态（仅 SSH 主机） |
| GET | `/api/connect-info?host=` | operator+ 主机授权 | RDP/VNC 凭据 `{proto,addr,port,user,password,domain}`（走响应体，不进 URL） |
| GET | `/api/files?host=&path=` | 登录 + 主机授权 | 列目录 |
| GET | `/api/download?host=&path=` | 登录 + 主机授权 | 下载文件（流式） |
| POST | `/api/upload?host=&dir=&name=` | operator+ 主机授权 | 上传，请求体即文件内容 |
| POST | `/api/mkdir?host=&path=` | operator+ 主机授权 | 建目录（递归） |
| DELETE | `/api/files?host=&path=` | operator+ 主机授权 | 删除文件/空目录 |
| GET | `/ws?host=&cols=&rows=` | operator+ 主机授权 | SSH 终端 WebSocket |
| GET | `/ws/rdp?host=` | operator+ 主机授权 | RDP WebSocket（RDCleanPath） |
| GET | `/ws/vnc?host=` | operator+ 主机授权 | VNC WebSocket（RFB） |

## 审计记录格式

`audit.jsonl` 每行一个 JSON，`ev` 区分事件，`by` 是登录账号：

```
{"ts":"...","ev":"login_ok","ip":"...","by":"admin","role":"admin"}
{"ts":"...","ev":"session_open","sid":"a1b2...","host":"dt01","addr":"...:22","user":"ops","by":"admin"}
{"ts":"...","ev":"cmd","sid":"a1b2...","host":"dt01","user":"ops","by":"admin","cmd":"systemctl status nginx","seq":3}
{"ts":"...","ev":"session_close","sid":"a1b2...","host":"dt01","sec":96,"cmds":7}
{"ts":"...","ev":"file_op","op":"upload","host":"dt01","path":"/tmp/a.log","bytes":8123,"ok":true,"by":"admin"}
{"ts":"...","ev":"desktop_open","proto":"rdp","sid":"c3d4...","host":"win01","addr":"...:3389","by":"ops1"}
{"ts":"...","ev":"desktop_close","proto":"rdp","sid":"c3d4...","sec":120,"err":"..."}
{"ts":"...","ev":"desktop_fail","proto":"vnc","sid":"e5f6...","host":"vnc01","by":"ops1","err":"dial tcp ...: i/o timeout"}
{"ts":"...","ev":"desktop_dest_mismatch","proto":"rdp","sid":"c3d4...","host":"win01","by":"ops1","want":"192.0.2.99:3389"}
{"ts":"...","ev":"host_add","by":"admin","host":"win02","proto":"rdp","addr":"192.0.2.30"}
{"ts":"...","ev":"user_add","by":"admin","target":"ops1","role":"operator"}
```

`sid` 把同一会话的建连、每条命令、断连串起来；`cmd` 是"用户实际回车那一行"的还原结果（已处理退格、Ctrl-C、ANSI 转义）。它不是服务端 shell 审计——脚本内部执行、Tab 补全展开后的完整命令看不到，需要更强保证时应在目标机侧接 auditd / 命令包装。

## WebSocket 协议

```
GET /ws?host=<id>&cols=120&rows=32        # SSH 终端（需已登录 Cookie）

客户端 → 服务端
  {"t":"in","d":"<base64 键输入>"}
  {"t":"win","cols":120,"rows":32}
  {"t":"bye"}

服务端 → 客户端
  {"t":"out","d":"<base64 终端输出>"}
  {"t":"state","s":"ready|closed"}
  {"t":"err","m":"失败原因"}
```

```
GET /ws/rdp?host=<id>                     # RDP：浏览器 → 网关
  首帧（二进制）：RDCleanPath 请求（ASN.1 DER，含 x224 协商包与 destination）
  网关回帧（二进制）：RDCleanPath 响应（serverAddr + x224 响应 + 服务器证书链）或错误 PDU
  之后：双向中继解密后的 RDP 字节流（TLS 由网关终结）

GET /ws/vnc?host=<id>                     # VNC：WebSocket(二进制) ↔ TCP 透明转发
```

## 安全边界（部署前必读）

1. `HostKeyCallback` 目前是 `InsecureIgnoreHostKey`——内网自建场景下不校验目标机指纹，**暴露公网前必须改成 `known_hosts` 校验**。
2. RDP 代理到目标机的 TLS 不校验证书（`InsecureSkipVerify`），服务器证书链原样交给浏览器端 IronRDP 处理；不信任内网自签证书时应按需收紧。
3. `hosts.json` 里是明文主机密码/私钥，`users.json` 里是 bcrypt 哈希，两者权限需 600，且已在 `.gitignore` 排除。
4. 服务默认只监听 `127.0.0.1`，要对外请在前面加反代并启用 HTTPS（Cookie 会自动带 `Secure`）；WS 升级做了同源校验（`CheckOrigin`）。
5. 会话存在内存，进程重启即全部失效，需要持久会话时再引入存储。
6. 上传只做大小限制（1 GiB）不做类型/内容扫描；删除目录要求目录为空，避免一条命令误删整棵树。
7. 登录失败按来源 IP 计数锁定（默认 5 次 / 10 分钟）；`/api/logout` 与会话过期都会从内存表移除。

## 目录

```
main.go                     启动、-hash / -reset、静态托管装配
internal/config             JSON 配置 + 默认值
internal/auth               多用户库（users.json）、角色与主机授权、会话表、失败锁定
internal/inventory          主机清单（ssh/rdp/vnc）加载、校验、增删改与脱敏视图
internal/sshx               SSH 拨号与认证（终端 / SFTP / 资源探针共用，支持总超时）
internal/gateway            WS ↔ SSH 桥接 + 命令行还原
internal/sftpx              SFTP 封装（列/读/写/建目录/删）
internal/files              文件管理 HTTP 接口
internal/desktop            RDP（RDCleanPath + X.224/TLS + 中继）与 VNC（透明转发）
internal/metrics            SSH 资源状态采集与解析
internal/api                路由装配、中间件、会话/主机/用户/审计/资源/凭据接口
internal/audit              JSONL 审计写入 + 尾部倒读查询
web/                        index.html / app.js / desktop.js / admin.js / style.css
web/vendor                  xterm.js、rdp（IronRDP）、novnc 第三方库（见其 README.md）
```

## 尚未覆盖（下一步）

- 文件重命名、编辑器内联查看、断点续传
- 命令级审计的告警规则（危险命令拦截、按主机白名单）
- 目标机指纹校验（known_hosts）、双人复核
- 会话录屏与回放（现在只存命令文本）
- 资源状态历史趋势（当前只取瞬时值）