/* webterm 前端主控：原生 JS + xterm.js，无框架、无构建步骤。
 * 职责：登录会话、主机列表与授权、SSH 终端、文件 / 资源 / 审计抽屉，以及调度 desktop.js（RDP/VNC）与 admin.js（管理页）。
 * 跨文件入口统一挂在 window.WT 上。
 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const state = {
    user: null,      // { user, display, role, hosts }
    hosts: [],
    current: null,   // { id, name, proto }
    mode: 'idle',    // idle | ssh | rdp | vnc
    term: null,
    ws: null,
    desk: null,      // RDP / VNC 会话控制器
    connSeq: 0,      // 递增序号，丢弃过期的异步连接结果
    fitTimer: 0,
  };

  /* ---------- 工具 ---------- */
  const el = (tag, props, ...kids) => {
    const n = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') n.className = v;
        else if (k === 'text') n.textContent = v;
        else if (k === 'style') n.setAttribute('style', v);
        else if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2).toLowerCase(), v);
        else if (k === 'value' || k === 'disabled' || k === 'checked' || k === 'hidden' || k === 'selected') n[k] = v;
        else n.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      n.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return n;
  };

  const b64enc = (bytes) => {
    let s = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(s);
  };

  const b64dec = (str) => {
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };

  const isAdmin = () => !!(state.user && state.user.role === 'admin');
  const canOperate = () => !!(state.user && (state.user.role === 'admin' || state.user.role === 'operator'));
  const roleLabel = (r) => ({ admin: '管理员', operator: '运维', viewer: '只读' }[r] || r || '-');
  const protoOf = (h) => (h && h.proto) || 'ssh';

  async function api(path, opts = {}) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts });
    let data = null;
    try { data = await res.json(); } catch (_) { /* 非 JSON 响应 */ }
    if (res.status === 401 && !path.startsWith('/api/login')) showLogin();
    return { status: res.status, data };
  }

  const jsonBody = (method, obj) => ({
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(obj),
  });

  function setState(text, cls) {
    const node = $('state');
    node.textContent = text;
    node.className = 'badge' + (cls ? ' ' + cls : '');
  }

  function setHint(text) {
    const h = $('hint');
    if (!text) { h.classList.add('hidden'); return; }
    h.textContent = text;
    h.classList.remove('hidden');
  }

  function toast(msg) { window.alert(msg); }

  function hostTitle(h) {
    const proto = protoOf(h).toUpperCase();
    if (protoOf(h) === 'ssh') {
      return (h.name || h.id) + '  ' + (h.user ? h.user + '@' : '') + h.addr + ':' + h.port + '  [' + proto + ']';
    }
    return (h.name || h.id) + '  ' + h.addr + ':' + h.port + '  [' + proto + ']';
  }

  function currentHost() {
    if (!state.current) return null;
    return state.hosts.find((h) => h.id === state.current.id) || state.current;
  }

  /* ---------- 登录 ---------- */
  function showLogin() {
    try { closeSession(); } catch (_) { /* ignore */ }
    state.user = null;
    state.hosts = [];
    state.current = null;
    $('login').classList.remove('hidden');
    $('app').classList.add('hidden');
    $('drawer').classList.add('hidden');
    $('modal').classList.add('hidden');
    $('user').focus();
  }

  async function showApp() {
    const s = await api('/api/session');
    if (s.status !== 200 || !s.data || !s.data.ok) return showLogin();
    state.user = s.data.user;
    renderWho();
    $('login').classList.add('hidden');
    $('app').classList.remove('hidden');
    if (isAdmin()) $('btnAdmin').classList.remove('hidden');
    else $('btnAdmin').classList.add('hidden');
    if (!canOperate()) $('btnAudit').classList.add('hidden');
    else $('btnAudit').classList.remove('hidden');
    updateBar();
    await loadHosts();
    if (state.mode === 'idle') setHint(canOperate() ? '从左侧选择一台主机建立会话' : '只读账号：从左侧选择主机查看资源状态与文件列表');
  }

  function renderWho() {
    const u = state.user;
    if (!u) { $('whoami').textContent = '-'; return; }
    $('whoami').textContent = (u.display ? u.display : u.user) + ' · ' + roleLabel(u.role);
    $('whoami').title = u.user + '（' + roleLabel(u.role) + '）';
  }

  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('loginBtn');
    $('loginErr').textContent = '';
    btn.disabled = true;
    const r = await api('/api/login', jsonBody('POST', { user: $('user').value.trim(), password: $('pass').value }));
    btn.disabled = false;
    if (r.status === 200 && r.data && r.data.ok) {
      $('pass').value = '';
      await showApp();
      return;
    }
    $('loginErr').textContent = (r.data && r.data.error) || '登录失败';
  });

  $('logout').addEventListener('click', async () => {
    await api('/api/logout', { method: 'POST' });
    showLogin();
  });

  /* ---------- 主机列表 ---------- */
  async function loadHosts() {
    const r = await api('/api/hosts');
    if (r.status === 401) return;
    state.hosts = (r.data && r.data.hosts) || [];
    // 当前主机已被管理员删除或收回授权时，关闭会话
    if (state.current && !state.hosts.some((h) => h.id === state.current.id)) {
      disconnect();
      setHint('当前主机已不可用');
    }
    renderHosts();
    updateBar();
  }

  function renderHosts() {
    const kw = $('filter').value.trim().toLowerCase();
    const ul = $('hostList');
    ul.replaceChildren();
    const list = state.hosts.filter((h) => !kw || (h.name + ' ' + h.addr + ' ' + h.id + ' ' + (h.env || '') + ' ' + protoOf(h)).toLowerCase().includes(kw));
    if (!list.length) {
      ul.append(el('li', { class: 'empty', text: state.hosts.length ? '没有匹配的主机' : '没有已授权的主机' }));
      return;
    }
    list.forEach((h) => {
      const li = el('li', { class: state.current && state.current.id === h.id ? 'active' : '' });
      const head = el('div', { class: 'h-row' },
        el('span', { class: 'name', text: h.name || h.id }),
        el('span', { class: 'proto ' + protoOf(h), text: protoOf(h).toUpperCase() }),
      );
      const meta = el('span', {
        class: 'meta',
        text: (protoOf(h) === 'ssh' && h.user ? h.user + '@' : '') + h.addr + ':' + h.port + (h.env ? ' · ' + h.env : ''),
      });
      li.append(head, meta);
      li.addEventListener('click', () => selectHost(h));
      ul.appendChild(li);
    });
  }

  $('filter').addEventListener('input', renderHosts);

  function selectHost(host) {
    closeSession();
    if (!canOperate()) {
      // 只读：只选中，供资源状态 / 文件列表使用
      state.current = { id: host.id, name: host.name || host.id, proto: protoOf(host) };
      renderHosts();
      $('title').textContent = hostTitle(host);
      setHint('只读账号：可查看该主机的资源状态与文件列表，不能建立会话或修改');
      updateBar();
      if (!$('drawer').classList.contains('hidden') && fstate.pane === 'files') loadFiles('/');
      if (!$('drawer').classList.contains('hidden') && fstate.pane === 'metrics') loadMetrics();
      return;
    }
    if (protoOf(host) === 'ssh') connectSSH(host);
    else openDesktop(host);
  }

  /* ---------- 顶栏 ---------- */
  function updateBar() {
    const host = currentHost();
    const desk = state.mode === 'rdp' || state.mode === 'vnc';
    $('deskTools').classList.toggle('hidden', !desk);
    $('fit').classList.toggle('hidden', state.mode !== 'ssh');
    $('close').classList.toggle('hidden', state.mode === 'idle');
    $('btnFiles').disabled = !host;
    $('btnMetrics').disabled = !host;
    $('btnAudit').disabled = !canOperate();
  }

  function closeSession() {
    state.connSeq++;
    if (state.ws) {
      try { state.ws.send(JSON.stringify({ t: 'bye' })); } catch (_) { /* ignore */ }
      try { state.ws.close(); } catch (_) { /* ignore */ }
      state.ws = null;
    }
    if (state.desk) {
      try { state.desk.destroy(); } catch (_) { /* ignore */ }
      state.desk = null;
    }
    for (const id of ['rdpStage', 'vncStage', 'rdpOverlay', 'vncOverlay']) $(id).classList.add('hidden');
    $('term').classList.remove('hidden');
    state.mode = 'idle';
    setState('空闲');
    updateBar();
  }

  function disconnect() {
    closeSession();
    state.current = null;
    $('title').textContent = '未连接';
    setHint(canOperate() ? '从左侧选择一台主机建立会话' : '只读账号：从左侧选择主机查看资源状态与文件列表');
    renderHosts();
    updateBar();
  }

  $('close').addEventListener('click', disconnect);

  /* ---------- SSH 终端 ---------- */
  function ensureTerm() {
    if (state.term) return state.term;
    const term = new Terminal({
      fontSize: 14,
      fontFamily: '"Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace',
      cursorBlink: true,
      scrollback: 5000,
      theme: {
        background: '#0e1116',
        foreground: '#d7dee8',
        cursor: '#4ec9a5',
        selectionBackground: '#2c5b45',
      },
    });
    term.open($('term'));
    term.onData((d) => {
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
      state.ws.send(JSON.stringify({ t: 'in', d: b64enc(new TextEncoder().encode(d)) }));
    });
    state.term = term;
    return term;
  }

  function fitNow() {
    const term = state.term;
    if (!term || state.mode !== 'ssh') return;
    const box = $('term');
    const cols = Math.max(40, Math.floor((box.clientWidth - 18) / 8.4));
    const rows = Math.max(12, Math.floor((box.clientHeight - 12) / 17));
    try { term.resize(cols, rows); } catch (_) { /* 容器尚未布局 */ }
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ t: 'win', cols, rows }));
    }
  }

  function connectSSH(host) {
    state.connSeq++;
    state.mode = 'ssh';
    state.current = { id: host.id, name: host.name || host.id, proto: 'ssh' };
    const term = ensureTerm();
    term.reset();
    setHint(null);
    $('title').textContent = hostTitle(host);
    renderHosts();
    updateBar();
    fstate.path = '/';
    if (!$('drawer').classList.contains('hidden')) {
      if (fstate.pane === 'files') loadFiles('/');
      else if (fstate.pane === 'metrics') loadMetrics();
    }
    setState('连接中', 'warn');
    fitNow();

    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const q = new URLSearchParams({ host: host.id, cols: String(term.cols), rows: String(term.rows) });
    const ws = new WebSocket(proto + '://' + location.host + '/ws?' + q.toString());
    ws.binaryType = 'arraybuffer';
    state.ws = ws;

    ws.onmessage = (ev) => {
      let m;
      try { m = JSON.parse(ev.data); } catch (_) { return; }
      if (m.t === 'out') term.write(b64dec(m.d));
      else if (m.t === 'state') {
        if (m.s === 'ready') { setState('已连接', ''); term.focus(); }
        else { setState('已断开', 'bad'); }
      } else if (m.t === 'err') {
        setState('失败', 'bad');
        term.writeln('\r\n\x1b[31m' + m.m + '\x1b[0m');
      }
    };

    ws.onclose = () => {
      if (state.ws === ws) { state.ws = null; setState('已断开', 'bad'); }
    };
    ws.onerror = () => { if (state.ws === ws) setState('连接异常', 'bad'); };
  }

  $('fit').addEventListener('click', fitNow);
  window.addEventListener('resize', () => {
    clearTimeout(state.fitTimer);
    state.fitTimer = setTimeout(() => {
      fitNow();
      if (state.desk && typeof state.desk.onContainerResize === 'function') state.desk.onContainerResize();
    }, 160);
  });

  /* ---------- RDP / VNC ---------- */
  async function openDesktop(host) {
    state.connSeq++;
    const seq = state.connSeq;
    const isRdp = protoOf(host) === 'rdp';
    const prefix = isRdp ? 'rdp' : 'vnc';
    state.mode = protoOf(host);
    state.current = { id: host.id, name: host.name || host.id, proto: protoOf(host) };
    $('term').classList.add('hidden');
    $('vncStage').classList.toggle('hidden', isRdp);
    $('rdpStage').classList.toggle('hidden', !isRdp);
    setHint(null);
    $('title').textContent = hostTitle(host);
    renderHosts();
    updateBar();
    setState('连接中', 'warn');

    const overlay = $(prefix + 'Overlay');
    const titleEl = $(prefix + 'OverlayTitle');
    const msgEl = $(prefix + 'OverlayMsg');
    overlay.classList.remove('hidden');
    titleEl.textContent = '正在连接 ' + prefix.toUpperCase();
    msgEl.textContent = '正在建立远程桌面会话…';

    const handlers = {
      onConnected: () => {
        if (seq !== state.connSeq) return;
        overlay.classList.add('hidden');
        setState('已连接', '');
      },
      onClosed: (msg) => {
        if (seq !== state.connSeq) return;
        state.desk = null;
        setState('已断开', 'bad');
        titleEl.textContent = prefix.toUpperCase() + ' 会话已结束';
        msgEl.textContent = msg || '会话已结束';
        overlay.classList.remove('hidden');
        updateBar();
      },
    };

    try {
      const mod = window.WTDesktop;
      if (!mod) throw new Error('桌面模块未加载');
      const ctl = isRdp
        ? await mod.openRdp(host.id, { canvas: $('rdpCanvas'), stage: $('rdpStage'), handlers })
        : await mod.openVnc(host.id, { screen: $('vncScreen'), handlers });
      if (seq !== state.connSeq) {
        // 连接期间用户已切换主机或断开
        try { ctl.destroy(); } catch (_) { /* ignore */ }
        return;
      }
      state.desk = ctl;
      updateBar();
    } catch (err) {
      if (seq !== state.connSeq) return;
      setState('失败', 'bad');
      titleEl.textContent = prefix.toUpperCase() + ' 连接失败';
      msgEl.textContent = (err && err.message) || String(err);
      overlay.classList.remove('hidden');
    }
  }

  const retryDesktop = () => {
    const h = currentHost();
    if (h && canOperate()) selectHost(h);
  };
  $('rdpRetry').addEventListener('click', retryDesktop);
  $('vncRetry').addEventListener('click', retryDesktop);

  $('btnCad').addEventListener('click', () => {
    if (state.desk && typeof state.desk.sendCtrlAltDel === 'function') state.desk.sendCtrlAltDel();
  });
  $('btnResize').addEventListener('click', () => {
    if (state.desk && typeof state.desk.syncResolution === 'function') state.desk.syncResolution();
  });
  $('btnFull').addEventListener('click', () => {
    const target = state.mode === 'rdp' ? $('rdpStage') : state.mode === 'vnc' ? $('vncStage') : null;
    if (!target) return;
    if (!document.fullscreenElement) {
      (target.requestFullscreen || target.webkitRequestFullscreen || (() => {})).call(target);
    } else {
      document.exitFullscreen();
    }
  });

  /* ---------- 右侧抽屉：文件 / 资源 / 审计 / 管理 ---------- */
  const fstate = { path: '/', pane: 'files', metricsLoading: false };

  const hid = () => (state.current ? state.current.id : '');
  const joinPath = (dir, name) => (dir === '/' ? '/' + name : dir + '/' + name);

  function fmtSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  const fmtKB = (kb) => fmtSize(kb * 1024);

  function drawer(pane) {
    $('drawer').classList.remove('hidden');
    fstate.pane = pane;
    for (const p of ['files', 'metrics', 'audit', 'admin']) $(p + 'Pane').classList.toggle('hidden', p !== pane);
    $('filesTool').classList.toggle('hidden', pane !== 'files');
    $('drawer').classList.toggle('wide', pane === 'admin');
    $('drawerTitle').textContent = { files: '文件', metrics: '资源状态', audit: '审计记录', admin: '管理' }[pane] || '';
    syncFileTools();
    if (pane === 'files') loadFiles(fstate.path);
    else if (pane === 'metrics') loadMetrics();
    else if (pane === 'audit') loadAudit();
    else if (pane === 'admin' && window.WTAdmin) window.WTAdmin.open();
  }

  /* ----- 文件（SFTP） ----- */
  async function loadFiles(p) {
    const host = currentHost();
    if (!host) {
      $('fileList').replaceChildren(el('li', { class: 'empty', text: '请先从左侧选择一台主机' }));
      return;
    }
    if (protoOf(host) !== 'ssh') {
      $('fileList').replaceChildren(el('li', { class: 'empty', text: protoOf(host).toUpperCase() + ' 主机不支持文件管理，仅 SSH 主机可用' }));
      return;
    }
    const r = await api('/api/files?host=' + encodeURIComponent(host.id) + '&path=' + encodeURIComponent(p || '/'));
    if (!r.data || !r.data.ok) {
      $('fileList').replaceChildren(el('li', { class: 'empty', text: (r.data && r.data.error) || '读取目录失败' }));
      return;
    }
    fstate.path = r.data.path;
    $('pathInput').value = fstate.path;
    renderFiles(r.data.entries || []);
  }

  function renderFiles(entries) {
    const ul = $('fileList');
    ul.replaceChildren();
    if (!entries.length) {
      ul.append(el('li', { class: 'empty', text: '空目录' }));
      return;
    }
    entries.forEach((e) => {
      const li = el('li');
      const nm = el('span', { class: 'fname', text: (e.is_dir ? '■ ' : '· ') + e.name, title: e.name + '  ' + e.mode + '  ' + e.mtime });
      if (e.is_dir) nm.addEventListener('click', () => loadFiles(joinPath(fstate.path, e.name)));
      li.appendChild(nm);
      li.appendChild(el('span', { class: 'fsize', text: e.is_dir ? '' : fmtSize(e.size) }));
      if (!e.is_dir) {
        li.appendChild(el('span', {
          class: 'act', text: '下载',
          onclick: () => {
            const p = joinPath(fstate.path, e.name);
            location.href = '/api/download?host=' + encodeURIComponent(hid()) + '&path=' + encodeURIComponent(p);
          },
        }));
      }
      if (canOperate()) {
        li.appendChild(el('span', {
          class: 'act danger', text: '删除',
          onclick: async () => {
            const p = joinPath(fstate.path, e.name);
            if (!confirm('确认删除 ' + p + ' ?')) return;
            const r = await api('/api/files?host=' + encodeURIComponent(hid()) + '&path=' + encodeURIComponent(p), { method: 'DELETE' });
            if (r.data && r.data.ok) loadFiles(fstate.path);
            else toast((r.data && r.data.error) || '删除失败');
          },
        }));
      }
      ul.appendChild(li);
    });
  }

  $('uploadInput').addEventListener('change', async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    if (!f) return;
    if (!state.current) { toast('请先选择一台主机'); ev.target.value = ''; return; }
    const url = '/api/upload?host=' + encodeURIComponent(hid()) +
      '&dir=' + encodeURIComponent(fstate.path) + '&name=' + encodeURIComponent(f.name);
    const res = await fetch(url, { method: 'POST', credentials: 'same-origin', body: f });
    let d = null;
    try { d = await res.json(); } catch (_) { /* ignore */ }
    ev.target.value = '';
    if (d && d.ok) loadFiles(fstate.path);
    else toast((d && d.error) || '上传失败');
  });

  $('btnMkdir').addEventListener('click', async () => {
    if (!state.current) { toast('请先选择一台主机'); return; }
    const name = prompt('新目录名称');
    if (!name) return;
    const p = joinPath(fstate.path, name.trim());
    const r = await api('/api/mkdir?host=' + encodeURIComponent(hid()) + '&path=' + encodeURIComponent(p), { method: 'POST' });
    if (r.data && r.data.ok) loadFiles(fstate.path);
    else toast((r.data && r.data.error) || '创建失败');
  });

  $('btnUp').addEventListener('click', () => {
    if (fstate.path === '/') return;
    const parts = fstate.path.split('/').filter(Boolean);
    parts.pop();
    loadFiles('/' + parts.join('/'));
  });

  $('btnGo').addEventListener('click', () => loadFiles($('pathInput').value.trim() || '/'));
  $('pathInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') loadFiles($('pathInput').value.trim() || '/');
  });
  $('btnRefresh').addEventListener('click', () => {
    if (fstate.pane === 'files') loadFiles(fstate.path);
    else loadAudit();
  });

  /* ----- 资源状态 ----- */
  const pctClass = (p) => (p >= 90 ? 'hot' : p >= 75 ? 'warm' : '');
  const clampPct = (p) => Math.max(0, Math.min(100, Number(p) || 0));

  function mbar(pct, cls) {
    return el('div', { class: 'mbar' },
      el('div', { class: 'mbar-fill ' + (pctClass(pct) + ' ' + (cls || '')).trim(), style: 'width:' + clampPct(pct).toFixed(1) + '%' }),
    );
  }

  function fmtUptime(sec) {
    sec = Number(sec) || 0;
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return d + ' 天 ' + h + ' 小时';
    if (h > 0) return h + ' 小时 ' + m + ' 分钟';
    return m + ' 分钟';
  }

  async function loadMetrics() {
    const host = currentHost();
    const body = $('metricsBody');
    $('metricsHost').textContent = host ? (host.name || host.id) + ' · ' + host.addr : '未选择主机';
    $('metricsTime').textContent = '';
    if (!host) {
      body.replaceChildren(el('div', { class: 'empty', text: '请先从左侧选择一台主机' }));
      return;
    }
    if (protoOf(host) !== 'ssh') {
      body.replaceChildren(el('div', { class: 'empty', text: '仅 SSH 主机支持资源状态采集' }));
      return;
    }
    if (fstate.metricsLoading) return;
    fstate.metricsLoading = true;
    body.replaceChildren(el('div', { class: 'empty', text: '采集中…' }));
    try {
      const r = await api('/api/metrics?host=' + encodeURIComponent(host.id));
      if (!currentHost() || currentHost().id !== host.id) return;
      if (!r.data || !r.data.ok) {
        body.replaceChildren(el('div', { class: 'empty', text: (r.data && r.data.error) || '采集失败' }));
        return;
      }
      renderMetrics(r.data.stats);
    } finally {
      fstate.metricsLoading = false;
    }
  }

  function renderMetrics(st) {
    const body = $('metricsBody');
    if (!st) { body.replaceChildren(el('div', { class: 'empty', text: '无数据' })); return; }
    $('metricsTime').textContent = '更新于 ' + ((st.collected_at || '').replace('T', ' ').slice(0, 19) || '-');
    const nodes = [];

    // CPU
    const cpuOk = typeof st.cpu_percent === 'number' && st.cpu_percent >= 0;
    const load = (st.load || []).map((x) => Number(x).toFixed(2)).join('  ');
    nodes.push(el('div', { class: 'm-card' },
      el('div', { class: 'm-head' }, el('span', { text: 'CPU' }), el('span', { class: 'm-big ' + (cpuOk ? pctClass(st.cpu_percent) : ''), text: cpuOk ? st.cpu_percent.toFixed(1) + '%' : '—' })),
      mbar(cpuOk ? st.cpu_percent : 0),
      el('div', { class: 'm-sub', text: (st.cores || '-') + ' 核' + (load ? ' · 负载 ' + load : '') }),
    ));

    // 内存
    const mem = st.mem || {};
    const memPct = mem.percent >= 0 ? mem.percent : (mem.total_kb ? (mem.used_kb / mem.total_kb) * 100 : 0);
    nodes.push(el('div', { class: 'm-card' },
      el('div', { class: 'm-head' }, el('span', { text: '内存' }), el('span', { class: 'm-big ' + pctClass(memPct), text: clampPct(memPct).toFixed(1) + '%' })),
      mbar(memPct),
      el('div', { class: 'm-sub', text: fmtKB(mem.used_kb || 0) + ' / ' + fmtKB(mem.total_kb || 0) }),
    ));

    // Swap
    const sw = st.swap || {};
    if (sw.total_kb > 0) {
      nodes.push(el('div', { class: 'm-card' },
        el('div', { class: 'm-head' }, el('span', { text: 'Swap' }), el('span', { class: 'm-big ' + pctClass(sw.percent), text: clampPct(sw.percent).toFixed(1) + '%' })),
        mbar(sw.percent),
        el('div', { class: 'm-sub', text: fmtKB(sw.used_kb || 0) + ' / ' + fmtKB(sw.total_kb || 0) }),
      ));
    }

    nodes.push(el('div', { class: 'm-card m-info' },
      el('div', { class: 'm-row' }, el('span', { class: 'm-k', text: '主机名' }), el('span', { text: st.hostname || '-' })),
      el('div', { class: 'm-row' }, el('span', { class: 'm-k', text: '内核' }), el('span', { text: st.kernel || '-' })),
      el('div', { class: 'm-row' }, el('span', { class: 'm-k', text: '运行时长' }), el('span', { text: fmtUptime(st.uptime_sec) + (st.uptime ? ' (' + st.uptime + ')' : '') })),
      el('div', { class: 'm-row' }, el('span', { class: 'm-k', text: '采集时间' }), el('span', { text: (st.time || '-') })),
    ));

    // 磁盘
    const disks = st.disks || [];
    const diskBox = el('div', { class: 'm-card' }, el('div', { class: 'm-head' }, el('span', { text: '磁盘' })));
    if (!disks.length) {
      diskBox.append(el('div', { class: 'm-sub', text: '无磁盘数据' }));
    } else {
      disks.forEach((d) => {
        diskBox.append(el('div', { class: 'm-disk' },
          el('div', { class: 'm-disk-head' },
            el('span', { class: 'm-mount', text: d.mount || d.fs, title: d.fs }),
            el('span', { class: 'm-sub', text: fmtKB(d.used_kb) + ' / ' + fmtKB(d.total_kb) + ' · ' + clampPct(d.percent).toFixed(0) + '%' }),
          ),
          mbar(d.percent),
        ));
      });
    }
    nodes.push(diskBox);

    body.replaceChildren(...nodes);
  }

  $('btnMetricsRefresh').addEventListener('click', loadMetrics);

  /* ----- 审计 ----- */
  async function loadAudit() {
    const r = await api('/api/audit?limit=200');
    const ul = $('auditList');
    ul.replaceChildren();
    if (!r.data || !r.data.ok) {
      ul.append(el('li', { class: 'empty', text: (r.data && r.data.error) || '读取审计失败' }));
      return;
    }
    const list = r.data.events || [];
    if (!list.length) {
      ul.append(el('li', { class: 'empty', text: '暂无记录' }));
      return;
    }
    list.slice().reverse().forEach((ev) => {
      const li = el('li');
      const tail = [
        ev.host || '',
        ev.sid ? 'sid:' + ev.sid : '',
        ev.user || '',
        ev.by ? 'by:' + ev.by : '',
        ev.proto || '',
        ev.role || '',
        ev.target ? '→ ' + ev.target : '',
        ev.addr || '',
        ev.want ? 'want:' + ev.want : '',
        ev.sec !== undefined ? ev.sec + 's' : '',
      ].filter(Boolean).join(' · ');
      li.append(el('div', { class: 'meta', text: (ev.ts || '') + '  ' + (ev.ev || '') + (tail ? '  ' + tail : '') }));
      if (ev.cmd) li.append(el('div', { class: 'cmd', text: '$ ' + ev.cmd }));
      if (ev.path) li.append(el('div', { class: 'path', text: (ev.op ? ev.op + ' ' : '') + ev.path + (ev.bytes ? '  (' + fmtSize(Number(ev.bytes)) + ')' : '') }));
      if (ev.err) li.append(el('div', { class: 'meta', text: 'err: ' + ev.err }));
      ul.appendChild(li);
    });
  }

  $('btnFiles').addEventListener('click', () => drawer('files'));
  $('btnMetrics').addEventListener('click', () => drawer('metrics'));
  $('btnAudit').addEventListener('click', () => drawer('audit'));
  $('btnAdmin').addEventListener('click', () => drawer('admin'));
  $('drawerClose').addEventListener('click', () => $('drawer').classList.add('hidden'));

  // 只读账号隐藏文件写操作
  function syncFileTools() {
    const ro = !canOperate();
    $('lblUpload').classList.toggle('hidden', ro);
    $('btnMkdir').classList.toggle('hidden', ro);
  }

  /* ---------- 对外接口（供 desktop.js / admin.js 使用） ---------- */
  window.WT = {
    el, api, jsonBody, state,
    setState, setHint, toast,
    currentHost, hostById: (id) => state.hosts.find((h) => h.id === id) || null,
    hostTitle, protoOf, roleLabel, isAdmin, canOperate, fmtSize, fmtKB, pctClass, mbar, fmtUptime,
    refreshHosts: loadHosts,
    closeSession, disconnect, selectHost, drawer,
    openModal: (title, bodyNode, footNodes) => {
      $('modalTitle').textContent = title;
      $('modalBody').replaceChildren(bodyNode);
      $('modalFoot').replaceChildren(...(footNodes || []));
      $('modal').classList.remove('hidden');
    },
    closeModal: () => $('modal').classList.add('hidden'),
  };

  $('modalClose').addEventListener('click', () => $('modal').classList.add('hidden'));
  $('modal').addEventListener('mousedown', (e) => { if (e.target === $('modal')) $('modal').classList.add('hidden'); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('modal').classList.contains('hidden')) $('modal').classList.add('hidden'); });

  /* ---------- 启动 ---------- */
  (async () => {
    const r = await api('/api/session');
    if (r.status === 200) await showApp();
    else showLogin();
  })();
})();