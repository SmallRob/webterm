# web/vendor — 第三方前端库（原样引用，未修改源码）

本目录只存放 webterm 浏览器端依赖的通用第三方库，各自保留原始许可证文件。
webterm 自身的业务代码在 `web/` 根目录（index.html / app.js / desktop.js / admin.js / style.css），不在此处。

| 目录 / 文件 | 库 | 用途 | 许可证 | 版权 |
|---|---|---|---|---|
| `xterm.js`、`xterm.css` | xterm.js | 终端渲染（SSH） | MIT | © The xterm.js authors |
| `rdp/`（`rdp_client.js`、`rdp_client_bg.wasm`） | IronRDP Web 客户端（ironrdp-wasm） | RDP 协议栈（浏览器端） | MIT，见 `rdp/LICENSE` | © 2026 Marc-André Moreau |
| `novnc/` | noVNC（core + vendor） | VNC/RFB 协议栈（浏览器端） | MPL-2.0，见 `novnc/LICENSE.txt` | © The noVNC authors |

说明：

- 这三个库都是通用前端库，不是业务代码；webterm 只通过公开接口调用（Terminal、SessionBuilder、RFB）。
- 网关侧不包含任何第三方业务实现：RDP 的 RDCleanPath 桥接（`internal/desktop`）与 VNC 的透明转发均为本项目自研。