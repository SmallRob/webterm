/* webterm 前端：原生 JS + xterm.js，无框架、无构建步骤。 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = {
    hosts: [],
    current: null,   // { id, name }
    term: null,
    ws: null,
    fitTimer: 0,
  };

  /* ---------- 工具 ---------- */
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

  async function api(path, opts = {}) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts });
    let data = null;
    try { data = await res.json(); } catch (_) { /* 非 JSON 响应 */ }
    return { status: res.status, data };
  }

  function setState(text, cls) {
    const el = $('state');
    el.textContent = text;
    el.className = 'badge' + (cls ? ' ' + cls : '');
  }

  /* ---------- 登录 ---------- */
  function showLogin() {
    $('login').classList.remove('hidden');
    $('app').classList.add('hidden');
    $('user').focus();
  }

  async function showApp() {
    const s = await api('/api/session');
    if (s.status === 401) return showLogin();
    $('whoami').textContent = (s.data && s.data.user) || '-';
    $('login').classList.add('hidden');
    $('app').classList.remove('hidden');
    await loadHosts();
  }

  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('loginBtn');
    $('loginErr').textContent = '';
    btn.disabled = true;
    const r = await api('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user: $('user').value.trim(), password: $('pass').value }),
    });
    btn.disabled = false;
    if (r.status === 200 && r.data && r.data.ok) {
      $('pass').value = '';
      await showApp();
      return;
    }
    $('loginErr').textContent = (r.data && r.data.error) || '登录失败';
  });

  $('logout').addEventListener('click', async () => {
    disconnect();
    await api('/api/logout', { method: 'POST' });
    showLogin();
  });

  /* ---------- 主机列表 ---------- */
  async function loadHosts() {
    const r = await api('/api/hosts');
    if (r.status === 401) return showLogin();
    state.hosts = (r.data && r.data.hosts) || [];
    renderHosts();
  }

  function renderHosts() {
    const kw = $('filter').value.trim().toLowerCase();
    const ul = $('hostList');
    ul.innerHTML = '';
    state.hosts
      .filter((h) => !kw || (h.name + ' ' + h.addr + ' ' + h.id).toLowerCase().includes(kw))
      .forEach((h) => {
        const li = document.createElement('li');
        if (state.current && state.current.id === h.id) li.className = 'active';
        const name = document.createElement('span');
        name.className = 'name';
        name.textContent = h.name || h.id;
        const meta = document.createElement('span');
        meta.className = 'meta';
        meta.textContent = h.user + '@' + h.addr + ':' + h.port + (h.env ? ' · ' + h.env : '');
        li.append(name, meta);
        li.addEventListener('click', () => connect(h));
        ul.appendChild(li);
      });
  }

  $('filter').addEventListener('input', renderHosts);

  /* ---------- 终端 ---------- */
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
    if (!term) return;
    const box = $('term');
    const cols = Math.max(40, Math.floor((box.clientWidth - 18) / 8.4));
    const rows = Math.max(12, Math.floor((box.clientHeight - 12) / 17));
    try { term.resize(cols, rows); } catch (_) { /* 容器尚未布局 */ }
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ t: 'win', cols, rows }));
    }
  }

  function disconnect() {
    if (state.ws) {
      try { state.ws.send(JSON.stringify({ t: 'bye' })); } catch (_) { /* ignore */ }
      try { state.ws.close(); } catch (_) { /* ignore */ }
      state.ws = null;
    }
    setState('空闲');
    $('title').textContent = '未连接';
    state.current = null;
    renderHosts();
  }

  function connect(host) {
    disconnect();
    const term = ensureTerm();
    term.reset();
    $('hint').classList.add('hidden');
    $('title').textContent = (host.name || host.id) + '  ' + host.user + '@' + host.addr;
    state.current = { id: host.id, name: host.name || host.id };
    fstate.path = '/';
    if (!$('drawer').classList.contains('hidden') && fstate.pane === 'files') loadFiles('/');
    renderHosts();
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
      if (state.ws === ws) { setState('已断开', 'bad'); state.ws = null; }
    };
    ws.onerror = () => setState('连接异常', 'bad');
  }

  $('close').addEventListener('click', disconnect);
  $('fit').addEventListener('click', fitNow);
  window.addEventListener('resize', () => {
    clearTimeout(state.fitTimer);
    state.fitTimer = setTimeout(fitNow, 160);
  });

  /* ---------- 右侧抽屉：文件 / 审计 ---------- */
  const fstate = { path: '/', pane: 'files' };

  const hid = () => (state.current ? state.current.id : '');
  const joinPath = (dir, name) => (dir === '/' ? '/' + name : dir + '/' + name);

  function fmtSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  function drawer(pane) {
    $('drawer').classList.remove('hidden');
    fstate.pane = pane;
    const files = pane === 'files';
    $('filesPane').classList.toggle('hidden', !files);
    $('auditPane').classList.toggle('hidden', files);
    $('filesTool').classList.toggle('hidden', !files);
    $('drawerTitle').textContent = files ? '文件' : '审计记录';
    if (files) loadFiles(fstate.path);
    else loadAudit();
  }

  async function loadFiles(p) {
    if (!state.current) {
      $('fileList').innerHTML = '<li class="empty">请先从左侧选择并连接一台主机</li>';
      return;
    }
    const r = await api('/api/files?host=' + encodeURIComponent(hid()) + '&path=' + encodeURIComponent(p || '/'));
    if (!r.data || !r.data.ok) {
      $('fileList').innerHTML = '<li class="empty">' + ((r.data && r.data.error) || '读取目录失败') + '</li>';
      return;
    }
    fstate.path = r.data.path;
    $('pathInput').value = fstate.path;
    renderFiles(r.data.entries || []);
  }

  function renderFiles(entries) {
    const ul = $('fileList');
    ul.innerHTML = '';
    if (!entries.length) {
      ul.innerHTML = '<li class="empty">空目录</li>';
      return;
    }
    entries.forEach((e) => {
      const li = document.createElement('li');

      const nm = document.createElement('span');
      nm.className = 'fname';
      nm.textContent = (e.is_dir ? '■ ' : '· ') + e.name;
      nm.title = e.name + '  ' + e.mode + '  ' + e.mtime;
      if (e.is_dir) nm.addEventListener('click', () => loadFiles(joinPath(fstate.path, e.name)));
      li.appendChild(nm);

      const sz = document.createElement('span');
      sz.className = 'fsize';
      sz.textContent = e.is_dir ? '' : fmtSize(e.size);
      li.appendChild(sz);

      if (!e.is_dir) {
        const dl = document.createElement('span');
        dl.className = 'act';
        dl.textContent = '下载';
        dl.addEventListener('click', () => {
          const p = joinPath(fstate.path, e.name);
          location.href = '/api/download?host=' + encodeURIComponent(hid()) + '&path=' + encodeURIComponent(p);
        });
        li.appendChild(dl);
      }

      const del = document.createElement('span');
      del.className = 'act danger';
      del.textContent = '删除';
      del.addEventListener('click', async () => {
        const p = joinPath(fstate.path, e.name);
        if (!confirm('确认删除 ' + p + ' ?')) return;
        const r = await api('/api/files?host=' + encodeURIComponent(hid()) + '&path=' + encodeURIComponent(p), { method: 'DELETE' });
        if (r.data && r.data.ok) loadFiles(fstate.path);
        else alert((r.data && r.data.error) || '删除失败');
      });
      li.appendChild(del);

      ul.appendChild(li);
    });
  }

  $('uploadInput').addEventListener('change', async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    if (!f) return;
    if (!state.current) { alert('请先连接一台主机'); return; }
    const url = '/api/upload?host=' + encodeURIComponent(hid()) +
      '&dir=' + encodeURIComponent(fstate.path) + '&name=' + encodeURIComponent(f.name);
    const res = await fetch(url, { method: 'POST', credentials: 'same-origin', body: f });
    let d = null;
    try { d = await res.json(); } catch (_) { /* ignore */ }
    ev.target.value = '';
    if (d && d.ok) loadFiles(fstate.path);
    else alert((d && d.error) || '上传失败');
  });

  $('btnMkdir').addEventListener('click', async () => {
    if (!state.current) { alert('请先连接一台主机'); return; }
    const name = prompt('新目录名称');
    if (!name) return;
    const p = joinPath(fstate.path, name.trim());
    const r = await api('/api/mkdir?host=' + encodeURIComponent(hid()) + '&path=' + encodeURIComponent(p), { method: 'POST' });
    if (r.data && r.data.ok) loadFiles(fstate.path);
    else alert((r.data && r.data.error) || '创建失败');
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

  async function loadAudit() {
    const r = await api('/api/audit?limit=200');
    const ul = $('auditList');
    ul.innerHTML = '';
    if (!r.data || !r.data.ok) {
      ul.innerHTML = '<li class="empty">' + ((r.data && r.data.error) || '读取审计失败') + '</li>';
      return;
    }
    const list = r.data.events || [];
    if (!list.length) {
      ul.innerHTML = '<li class="empty">暂无记录</li>';
      return;
    }
    list.slice().reverse().forEach((ev) => {
      const li = document.createElement('li');
      const meta = document.createElement('div');
      meta.className = 'meta';
      const tail = [ev.host, ev.sid ? 'sid:' + ev.sid : '', ev.user].filter(Boolean).join(' · ');
      meta.textContent = (ev.ts || '') + '  ' + (ev.ev || '') + (tail ? '  ' + tail : '');
      li.appendChild(meta);

      if (ev.cmd) {
        const c = document.createElement('div');
        c.className = 'cmd';
        c.textContent = '$ ' + ev.cmd;
        li.appendChild(c);
      }
      if (ev.path) {
        const p = document.createElement('div');
        p.className = 'path';
        p.textContent = (ev.op ? ev.op + ' ' : '') + ev.path + (ev.bytes ? '  (' + fmtSize(Number(ev.bytes)) + ')' : '');
        li.appendChild(p);
      }
      if (ev.err) {
        const e2 = document.createElement('div');
        e2.className = 'meta';
        e2.textContent = 'err: ' + ev.err;
        li.appendChild(e2);
      }
      ul.appendChild(li);
    });
  }

  $('btnFiles').addEventListener('click', () => drawer('files'));
  $('btnAudit').addEventListener('click', () => drawer('audit'));
  $('drawerClose').addEventListener('click', () => $('drawer').classList.add('hidden'));

  /* ---------- 启动 ---------- */
  (async () => {
    const r = await api('/api/session');
    if (r.status === 200) await showApp();
    else showLogin();
  })();
})();
