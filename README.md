# webterm

自研 Web SSH 网关：单管理员登录 → 主机清单 → 浏览器里跑真实终端。
目标是用一版**结构独立、依赖最小**的实现替换旧版 `webssh` 里承载他人版权的代码，只借鉴"浏览器开终端"这个产品思路，不复用其源码。

## 路线定位

本仓库是 **webssh 的合规自研替代实现**（2026-12-26 定案）：旧版 `webssh-1.0.0` 的终端、文件、审计代码来自他人开源实现（MIT © eooce），继续在其上迭代会一直背着代码归属问题。webterm 只借鉴"浏览器开终端 + 运维网关"这个产品思路，代码、协议、分层、前端全部重写——自有代码约 2.4k 行，第三方只剩 4 个通用库（xterm.js、x/crypto、gorilla/websocket、pkg/sftp）。

旧仓库处置：`webssh-1.0.0` 已转私有、停止功能演进，仅作历史参照；线上替换以本仓库为准。

功能对照（旧版 → 本版）：

| 能力 | webssh | webterm |
|---|---|---|
| SSH 终端 | ✅ | ✅ 自有 WS JSON 协议 |
| 密码 / 私钥登录 | ✅ | ✅ |
| 主机清单 | ✅ 数据库 + 管理页 | ✅ `hosts.json`，暂无管理 UI |
| SFTP 文件管理 | ✅ | ✅ 列目录 / 上传 / 下载 / 删除 / 建目录 |
| 命令审计 | 部分 | ✅ 命令级 + 文件操作，`sid` 串联会话 |
| RDP / VNC 桥接 | ✅ | ❌ 未实现，纯 SSH |
| 多用户与角色 | ✅ | ❌ 单管理员 |
| 前端 | Vue3 + Element Plus | 原生 JS，零构建 |

**替换前必须补齐**：若现网还在用 RDP/VNC 转发，先保留 webssh 实例或规划这两条协议的迁移；纯 SSH 场景可直接切换。

状态：**v0.2.0 可跑**。`go build` 通过，`go vet` 干净，含一条端到端测试（WebSocket → SSH → 回显）。v0.2 补齐 SFTP 文件管理与命令级审计。

## 它做什么

- 单账号登录（bcrypt 哈希 + 内存会话 + 连续失败锁定）
- 主机清单（`hosts.json`）：密码或私钥登录，凭据只在服务端使用，接口只下发脱敏字段
- 浏览器终端：xterm.js 渲染，`/ws` 上走自有的极简 JSON 协议
- **SFTP 文件管理**：列目录、上传（流式，单文件上限 1 GiB）、下载、新建目录、删除
- **命令级审计**：终端输入按行还原成命令写入 `audit.jsonl`；文件操作同样入库
- 静态资源零构建：`web/` 下就是 HTML/CSS/JS，直接由 Go 托管

## 与旧版的隔离点

| 维度 | 旧版 webssh | 本项目 |
|---|---|---|
| HTTP 框架 | gin + 中间件生态 | 标准库 `net/http` + Go 1.22 路由模式 |
| WS 协议 | 复用 xterm 原始二进制流 | 自定义 JSON：`{t:in/out/win/bye, d:base64}` |
| 代码结构 | `controller/` `core/` 分层 | `internal/{config,auth,inventory,gateway,audit}` 按职责切分 |
| 前端 | Vue3 + Element Plus + 打包 | 原生 JS 单页，无框架无构建 |
| 认证 | 见旧版 `controller/auth.go` | 内存会话表 + 来源 IP 失败计数锁定 |

> 唯一复用的第三方库是 xterm.js（MIT，xtermjs 项目）与 `golang.org/x/crypto/ssh`、`gorilla/websocket`，都是通用库，不是业务代码。

## 快速开始

```bash
# 1. 生成密码哈希
./webterm -hash '你的密码'
# 输出形如 $2a$10$....，填到 config.json 的 admin.password_hash

# 2. 准备配置
cp config.example.json config.json
cp hosts.example.json hosts.json     # 按真实主机改

# 3. 起服务
./webterm -c config.json             # 默认 127.0.0.1:18080

# 4. 打开 http://127.0.0.1:18080
```

`hosts.json` 单条：

```json
{ "id": "dt01", "name": "DT01 测试机", "addr": "192.0.2.215", "port": 22,
  "user": "ops", "password": "***", "env": "test", "tags": ["dt"] }
```

私钥登录把 `password` 换成 `private_key`（PEM 文本）与可选 `passphrase`。

## HTTP 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/login` `/api/logout` | 登录 / 注销 |
| GET | `/api/session` | 当前会话 |
| GET | `/api/hosts` | 主机清单（脱敏） |
| GET | `/api/files?host=&path=` | 列目录 |
| GET | `/api/download?host=&path=` | 下载文件（流式） |
| POST | `/api/upload?host=&dir=&name=` | 上传，请求体即文件内容 |
| POST | `/api/mkdir?host=&path=` | 建目录（递归） |
| DELETE | `/api/files?host=&path=` | 删除文件/空目录 |
| GET | `/api/audit?limit=` | 最近 N 条审计（默认 100，上限 1000） |
| GET | `/ws?host=&cols=&rows=` | 终端 WebSocket |

## 审计记录格式

`audit.jsonl` 每行一个 JSON，`ev` 区分事件：

```
{"ts":"...","ev":"login_ok","ip":"...","user":"admin"}
{"ts":"...","ev":"session_open","sid":"a1b2...","host":"dt01","addr":"...:22","user":"ops","cols":120,"rows":32}
{"ts":"...","ev":"cmd","sid":"a1b2...","host":"dt01","user":"ops","cmd":"systemctl status nginx","seq":3}
{"ts":"...","ev":"session_close","sid":"a1b2...","host":"dt01","sec":96,"cmds":7}
{"ts":"...","ev":"file_op","op":"upload","host":"dt01","path":"/tmp/a.log","bytes":8123,"ok":true}
```

`sid` 把同一会话的建连、每条命令、断连串起来；`cmd` 是"用户实际回车那一行"的还原结果（已处理退格、Ctrl-C、ANSI 转义）。它不是服务端 shell 审计——脚本内部执行、Tab 补全展开后的完整命令看不到，需要更强保证时应在目标机侧接 auditd / 命令包装。

## WebSocket 协议

```
GET /ws?host=<id>&cols=120&rows=32        # 需已登录（会话 Cookie）

客户端 → 服务端
  {"t":"in","d":"<base64 键输入>"}
  {"t":"win","cols":120,"rows":32}
  {"t":"bye"}

服务端 → 客户端
  {"t":"out","d":"<base64 终端输出>"}
  {"t":"state","s":"ready|closed"}
  {"t":"err","m":"失败原因"}
```

## 安全边界（部署前必读）

1. `HostKeyCallback` 目前是 `InsecureIgnoreHostKey`——内网自建场景下不校验目标机指纹，**暴露公网前必须改成 `known_hosts` 校验**。
2. `hosts.json` 里是明文主机密码，文件权限需 600，且已在 `.gitignore` 排除。
3. 服务默认只监听 `127.0.0.1`，要对外请在前面加反代并启用 HTTPS（Cookie 会自动带 `Secure`）。
4. 会话存在内存，进程重启即全部失效，需要持久会话时再引入存储。
5. 上传只做大小限制（1 GiB）不做类型/内容扫描；删除目录要求目录为空，避免一条命令误删整棵树。

## 目录

```
main.go                     启动、路由、登录接口、静态托管
internal/config             JSON 配置 + 校验
internal/auth               bcrypt、会话表、失败锁定
internal/inventory          主机清单加载与脱敏视图
internal/sshx               SSH 拨号与认证（终端与 SFTP 共用）
internal/gateway            WS ↔ SSH 桥接 + 命令行还原
internal/sftpx              SFTP 封装（列/读/写/建目录/删）
internal/files              文件管理 HTTP 接口
internal/audit              JSONL 审计写入 + 尾部倒读查询
web/                        index.html / app.js / style.css / vendor(xterm)
```

## 尚未覆盖（下一步）

- 文件重命名、编辑器内联查看、断点续传
- 命令级审计的告警规则（危险命令拦截、按主机白名单）
- 目标机指纹校验、双人复核、按主机授权
- 多用户与角色（当前单管理员）
- 会话录屏与回放（现在只存命令文本）
