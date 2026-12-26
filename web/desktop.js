/* webterm 前端：RDP / VNC 远程桌面会话管理。
 *
 * RDP：浏览器端 IronRDP（WebAssembly）负责协议栈与画面渲染，本页只做两件事：
 *      1) 向 /api/connect-info 取连接凭据（凭据不进 URL）；
 *      2) 把 IronRDP 的 proxyAddress 指向 /ws/rdp?host=<id>，网关完成 RDCleanPath 握手后中继字节流。
 * VNC：浏览器端 noVNC 负责 RFB 协议与渲染，WebSocket 指向 /ws/vnc?host=<id>，网关透明转发 TCP。
 */
(() => {
  'use strict';

  const WT = window.WT;

  /* ---------- 通用 ---------- */
  const wsBase = () => (location.protocol === 'https:' ? 'wss' : 'ws') + '://' + location.host;

  const describeRdpError = (err) => {
    if (!err) return '未知错误';
    let kind;
    try { kind = typeof err.kind === 'function' ? err.kind() : undefined; } catch (_) { kind = undefined; }
    const kindMap = {
      0: '通用错误',
      1: '账号或密码错误',
      2: '登录被拒绝（用户名/域不正确）',
      3: '权限不足，服务器拒绝访问',
      4: 'RDCleanPath 通道异常',
      5: '无法连接到代理',
      6: 'RDP 协议协商失败',
    };
    let base = err.message || String(err);
    if (kind !== undefined && kindMap[kind]) base = kindMap[kind];
    let bt = '';
    try { bt = typeof err.backtrace === 'function' ? err.backtrace() : ''; } catch (_) { bt = ''; }
    return bt ? base + '（' + String(bt).split('\n')[0] + '）' : base;
  };

  /* ================= RDP ================= */

  let rdpMod = null;
  let rdpLoading = null;
  const RDP_MODULE_URL = '/vendor/rdp/rdp_client.js';
  const RDP_WASM_URL = '/vendor/rdp/rdp_client_bg.wasm';

  async function loadRdp() {
    if (rdpMod) return rdpMod;
    if (!rdpLoading) {
      rdpLoading = import(RDP_MODULE_URL)
        .then(async (mod) => {
          // wasm-bindgen 的 web 目标：default 导出是初始化函数，参数为 .wasm 地址
          await mod.default(RDP_WASM_URL);
          if (typeof mod.setup === 'function') {
            try { mod.setup('warn'); } catch (_) { /* 日志级别设置失败不影响会话 */ }
          }
          rdpMod = mod;
          return mod;
        })
        .catch((e) => {
          rdpLoading = null;
          throw new Error('加载 RDP 协议栈失败: ' + ((e && e.message) || e));
        });
    }
    return rdpLoading;
  }

  // PC/AT 扫描码表（含扩展键 0xE0 前缀），IronRDP DeviceEvent 直接消费该编码。
  const SCANCODE_MAP = {
    Escape: 0x01, Digit1: 0x02, Digit2: 0x03, Digit3: 0x04,
    Digit4: 0x05, Digit5: 0x06, Digit6: 0x07, Digit7: 0x08,
    Digit8: 0x09, Digit9: 0x0A, Digit0: 0x0B, Minus: 0x0C,
    Equal: 0x0D, Backspace: 0x0E, Tab: 0x0F,
    KeyQ: 0x10, KeyW: 0x11, KeyE: 0x12, KeyR: 0x13,
    KeyT: 0x14, KeyY: 0x15, KeyU: 0x16, KeyI: 0x17,
    KeyO: 0x18, KeyP: 0x19, BracketLeft: 0x1A, BracketRight: 0x1B,
    Enter: 0x1C, ControlLeft: 0x1D,
    KeyA: 0x1E, KeyS: 0x1F, KeyD: 0x20, KeyF: 0x21,
    KeyG: 0x22, KeyH: 0x23, KeyJ: 0x24, KeyK: 0x25,
    KeyL: 0x26, Semicolon: 0x27, Quote: 0x28, Backquote: 0x29,
    ShiftLeft: 0x2A, Backslash: 0x2B,
    KeyZ: 0x2C, KeyX: 0x2D, KeyC: 0x2E, KeyV: 0x2F,
    KeyB: 0x30, KeyN: 0x31, KeyM: 0x32, Comma: 0x33,
    Period: 0x34, Slash: 0x35, ShiftRight: 0x36,
    NumpadMultiply: 0x37, AltLeft: 0x38, Space: 0x39,
    CapsLock: 0x3A,
    F1: 0x3B, F2: 0x3C, F3: 0x3D, F4: 0x3E,
    F5: 0x3F, F6: 0x40, F7: 0x41, F8: 0x42,
    F9: 0x43, F10: 0x44,
    NumLock: 0x45, ScrollLock: 0x46,
    Numpad7: 0x47, Numpad8: 0x48, Numpad9: 0x49,
    NumpadSubtract: 0x4A, Numpad4: 0x4B, Numpad5: 0x4C,
    Numpad6: 0x4D, NumpadAdd: 0x4E, Numpad1: 0x4F,
    Numpad2: 0x50, Numpad3: 0x51, Numpad0: 0x52,
    NumpadDecimal: 0x53,
    F11: 0x57, F12: 0x58,
    NumpadEnter: 0xE01C, ControlRight: 0xE01D,
    NumpadDivide: 0xE035, PrintScreen: 0xE037,
    AltRight: 0xE038, Home: 0xE047, ArrowUp: 0xE048,
    PageUp: 0xE049, ArrowLeft: 0xE04B, ArrowRight: 0xE04D,
    End: 0xE04F, ArrowDown: 0xE050, PageDown: 0xE051,
    Insert: 0xE052, Delete: 0xE053,
    MetaLeft: 0xE05B, MetaRight: 0xE05C, ContextMenu: 0xE05D,
    Pause: 0xE11D45,
  };
  const CTRL_LEFT = 0x1D;
  const ALT_LEFT = 0x38;
  const DELETE = 0xE053;

  async function openRdp(hostId, { canvas, stage, handlers }) {
    const info = await WT.api('/api/connect-info?host=' + encodeURIComponent(hostId));
    if (!info.data || !info.data.ok) {
      throw new Error((info.data && info.data.error) || '获取 RDP 连接凭据失败');
    }
    const ci = info.data;
    const mod = await loadRdp();
    const { SessionBuilder, DesktopSize, Extension, ClipboardData, DeviceEvent, InputTransaction } = mod;

    const width = Math.max(stage.clientWidth || 0, 640);
    const height = Math.max(stage.clientHeight || 0, 480);

    let session = null;
    let dead = false;
    const unloaders = [];

    const applyCanvasSize = (w, h) => {
      if (!w || !h) return;
      canvas.width = w;
      canvas.height = h;
    };

    const builder = new SessionBuilder();
    builder.username(ci.user || '');
    builder.password(ci.password || '');
    if (ci.domain) builder.serverDomain(ci.domain);
    // destination 是 RDP 目标（仅用于 RDCleanPath 请求；网关只认主机清单里的 addr:port）
    builder.destination(ci.addr + ':' + ci.port);
    builder.proxyAddress(wsBase() + '/ws/rdp?host=' + encodeURIComponent(hostId));
    builder.authToken('none');
    builder.desktopSize(new DesktopSize(width, height));
    builder.renderCanvas(canvas);
    // CredSSP / NLA 支持，Windows 域环境必需
    builder.extension(new Extension('enable_credssp', true));
    builder.setCursorStyleCallbackContext(canvas);
    builder.setCursorStyleCallback((style) => { canvas.style.cursor = style || 'default'; });
    builder.canvasResizedCallback((size) => {
      if (size && size.width) applyCanvasSize(size.width, size.height);
    });

    // 剪贴板互通（CLIPRDR 通道）
    builder.remoteClipboardChangedCallback((content) => {
      try {
        if (!content || (typeof content.isEmpty === 'function' && content.isEmpty())) return;
        const items = (typeof content.items === 'function' ? content.items() : []) || [];
        const textItem = items.find((i) => typeof i.mimeType === 'function' && i.mimeType() === 'text/plain');
        if (textItem && navigator.clipboard) {
          navigator.clipboard.writeText(String(textItem.value())).catch(() => {});
        }
      } catch (_) { /* 剪贴板异常不影响会话 */ }
    });
    builder.forceClipboardUpdateCallback(async () => {
      try {
        const data = new ClipboardData();
        try {
          const text = await navigator.clipboard.readText();
          if (text) data.addText('text/plain', text);
        } catch (_) { /* 无权限时发送空剪贴板 */ }
        if (session) await session.onClipboardPaste(data);
      } catch (_) { /* ignore */ }
    });

    try {
      session = await builder.connect();
    } catch (err) {
      throw new Error(describeRdpError(err));
    }
    if (dead) {
      try { session.shutdown(); } catch (_) { /* ignore */ }
      return { destroy() {}, sendCtrlAltDel() {}, syncResolution() {} };
    }

    try {
      const ds = session.desktopSize();
      if (ds && ds.width) applyCanvasSize(ds.width, ds.height);
    } catch (_) { /* ignore */ }

    unloaders.push(bindRdpInputs(canvas, session, mod));

    const ctl = {
      destroy() {
        if (dead) return;
        dead = true;
        try { session.shutdown(); } catch (_) { /* ignore */ }
        session = null;
        for (const fn of unloaders) { try { fn(); } catch (_) { /* ignore */ } }
        unloaders.length = 0;
        canvas.style.cursor = '';
      },
      sendCtrlAltDel() {
        if (!session) return;
        try {
          const tx = new InputTransaction();
          tx.addEvent(DeviceEvent.keyPressed(CTRL_LEFT));
          tx.addEvent(DeviceEvent.keyPressed(ALT_LEFT));
          tx.addEvent(DeviceEvent.keyPressed(DELETE));
          tx.addEvent(DeviceEvent.keyReleased(DELETE));
          tx.addEvent(DeviceEvent.keyReleased(ALT_LEFT));
          tx.addEvent(DeviceEvent.keyReleased(CTRL_LEFT));
          session.applyInputs(tx);
        } catch (_) { WT.toast('发送 Ctrl+Alt+Del 失败'); }
      },
      syncResolution() {
        if (!session) return;
        const w = Math.max(stage.clientWidth - 4, 640);
        const h = Math.max(stage.clientHeight - 4, 480);
        try {
          session.resize(w, h);
          WT.toast('已请求把远程分辨率调整为 ' + w + '×' + h);
        } catch (_) { WT.toast('当前服务器不支持动态调整分辨率'); }
      },
    };

    handlers.onConnected();
    try { canvas.focus(); } catch (_) { /* ignore */ }

    session.run().then((info2) => {
      if (dead) return;
      dead = true;
      let reason = '会话已结束';
      try { if (info2 && typeof info2.reason === 'function' && info2.reason()) reason = String(info2.reason()); } catch (_) { /* ignore */ }
      for (const fn of unloaders) { try { fn(); } catch (_) { /* ignore */ } }
      unloaders.length = 0;
      session = null;
      handlers.onClosed(reason);
    }).catch((err) => {
      if (dead) return;
      dead = true;
      for (const fn of unloaders) { try { fn(); } catch (_) { /* ignore */ } }
      unloaders.length = 0;
      session = null;
      handlers.onClosed(describeRdpError(err));
    });

    return ctl;
  }

  function bindRdpInputs(canvas, session, mod) {
    const { DeviceEvent, InputTransaction } = mod;

    const apply = (events) => {
      if (!session) return;
      try {
        const tx = new InputTransaction();
        events.forEach((e) => tx.addEvent(e));
        session.applyInputs(tx);
      } catch (_) { /* ignore */ }
    };

    const syncLockKeys = (e) => {
      try {
        session.synchronizeLockKeys(
          e.getModifierState && e.getModifierState('ScrollLock'),
          e.getModifierState && e.getModifierState('NumLock'),
          e.getModifierState && e.getModifierState('CapsLock'),
          false,
        );
      } catch (_) { /* ignore */ }
    };

    const onKeyDown = (e) => {
      const code = SCANCODE_MAP[e.code];
      if (code === undefined) return;
      e.preventDefault();
      e.stopPropagation();
      apply([DeviceEvent.keyPressed(code)]);
      syncLockKeys(e);
    };
    const onKeyUp = (e) => {
      const code = SCANCODE_MAP[e.code];
      if (code === undefined) return;
      e.preventDefault();
      e.stopPropagation();
      apply([DeviceEvent.keyReleased(code)]);
      syncLockKeys(e);
    };
    const onMouseMove = (e) => {
      const rect = canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const x = Math.round((e.clientX - rect.left) * (canvas.width / rect.width));
      const y = Math.round((e.clientY - rect.top) * (canvas.height / rect.height));
      apply([DeviceEvent.mouseMove(x, y)]);
    };
    const onMouseDown = (e) => {
      e.preventDefault();
      canvas.focus();
      apply([DeviceEvent.mouseButtonPressed(e.button)]);
    };
    const onMouseUp = (e) => {
      e.preventDefault();
      apply([DeviceEvent.mouseButtonReleased(e.button)]);
    };
    const onWheel = (e) => {
      e.preventDefault();
      const events = [];
      if (e.deltaY !== 0) events.push(DeviceEvent.wheelRotations(true, e.deltaY > 0 ? -1 : 1, 1));
      if (e.deltaX !== 0) events.push(DeviceEvent.wheelRotations(false, e.deltaX > 0 ? -1 : 1, 1));
      if (events.length) apply(events);
    };
    const onContextMenu = (e) => e.preventDefault();

    canvas.addEventListener('keydown', onKeyDown);
    canvas.addEventListener('keyup', onKeyUp);
    canvas.addEventListener('mousemove', onMouseMove);
    canvas.addEventListener('mousedown', onMouseDown);
    canvas.addEventListener('mouseup', onMouseUp);
    canvas.addEventListener('wheel', onWheel, { passive: false });
    canvas.addEventListener('contextmenu', onContextMenu);

    return () => {
      canvas.removeEventListener('keydown', onKeyDown);
      canvas.removeEventListener('keyup', onKeyUp);
      canvas.removeEventListener('mousemove', onMouseMove);
      canvas.removeEventListener('mousedown', onMouseDown);
      canvas.removeEventListener('mouseup', onMouseUp);
      canvas.removeEventListener('wheel', onWheel);
      canvas.removeEventListener('contextmenu', onContextMenu);
    };
  }

  /* ================= VNC ================= */

  let rfbMod = null;
  let rfbLoading = null;

  async function loadVnc() {
    if (rfbMod) return rfbMod;
    if (!rfbLoading) {
      rfbLoading = import('/vendor/novnc/core/rfb.js')
        .then((m) => {
          rfbMod = m.default || m;
          return rfbMod;
        })
        .catch((e) => {
          rfbLoading = null;
          throw new Error('加载 VNC 协议栈失败: ' + ((e && e.message) || e));
        });
    }
    return rfbLoading;
  }

  async function openVnc(hostId, { screen, handlers }) {
    const info = await WT.api('/api/connect-info?host=' + encodeURIComponent(hostId));
    if (!info.data || !info.data.ok) {
      throw new Error((info.data && info.data.error) || '获取 VNC 连接凭据失败');
    }
    const ci = info.data;
    const RFB = await loadVnc();

    const url = wsBase() + '/ws/vnc?host=' + encodeURIComponent(hostId);
    let rfb;
    try {
      rfb = new RFB(screen, url, { credentials: { password: ci.password || '' }, shared: true });
    } catch (err) {
      throw new Error((err && err.message) || String(err));
    }
    rfb.scaleViewport = true;
    rfb.resizeSession = false;
    rfb.clipViewport = false;
    rfb.focusOnClick = true;
    rfb.background = '#0e1116';

    let dead = false;
    let connected = false;

    rfb.addEventListener('connect', () => {
      if (dead) return;
      connected = true;
      handlers.onConnected();
      try { rfb.focus(); } catch (_) { /* ignore */ }
    });

    rfb.addEventListener('disconnect', (e) => {
      if (dead) return;
      dead = true;
      let msg = 'VNC 会话已结束';
      const d = (e && e.detail) || {};
      if (d.reason) msg = String(d.reason);
      else if (!connected || !d.clean) msg = '未能建立 VNC 会话：目标不可达、认证失败或连接被网关关闭';
      connected = false;
      handlers.onClosed(msg);
    });

    rfb.addEventListener('securityfailure', (e) => {
      if (dead) return;
      dead = true;
      connected = false;
      const d = (e && e.detail) || {};
      handlers.onClosed('VNC 安全握手失败：' + (d.reason || '密码错误或安全类型不受支持'));
    });

    return {
      destroy() {
        dead = true;
        connected = false;
        try { rfb.disconnect(); } catch (_) { /* ignore */ }
        try { screen.replaceChildren(); } catch (_) { /* ignore */ }
      },
      sendCtrlAltDel() {
        if (!connected) return;
        try { rfb.sendCtrlAltDel(); } catch (_) { /* ignore */ }
      },
      syncResolution() {
        try {
          rfb.scaleViewport = false;
          rfb.resizeSession = true;
          WT.toast('已请求远端桌面调整为当前窗口大小（需服务端支持）');
        } catch (_) { /* ignore */ }
      },
    };
  }

  window.WTDesktop = { openRdp, openVnc };
})();