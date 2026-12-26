/* webterm 前端：管理抽屉（主机清单 CRUD、用户与角色 / 主机授权管理），仅管理员可见。
 * 依赖 app.js 暴露的 window.WT（el / api / jsonBody / state / refreshHosts ...）。
 */
(() => {
  'use strict';

  const WT = window.WT;
  const $ = (id) => document.getElementById(id);
  const { el, api, jsonBody } = WT;

  const ROLE_LABEL = { admin: '管理员', operator: '运维', viewer: '只读' };
  const PROTO_LABEL = { ssh: 'SSH', rdp: 'RDP', vnc: 'VNC' };
  const DEFAULT_PORT = { ssh: 22, rdp: 3389, vnc: 5900 };

  let tab = 'hosts';
  let allHosts = [];
  let users = [];
  let wired = false;

  function wire() {
    if (wired) return;
    wired = true;
    $('tabHosts').addEventListener('click', () => switchTab('hosts'));
    $('tabUsers').addEventListener('click', () => switchTab('users'));
    $('btnAdminAdd').addEventListener('click', () => {
      if (tab === 'hosts') hostForm(null);
      else userForm(null);
    });
  }

  function switchTab(next) {
    tab = next;
    $('tabHosts').classList.toggle('active', tab === 'hosts');
    $('tabUsers').classList.toggle('active', tab === 'users');
    $('adminHosts').classList.toggle('hidden', tab !== 'hosts');
    $('adminUsers').classList.toggle('hidden', tab !== 'users');
    $('btnAdminAdd').textContent = tab === 'hosts' ? '新增主机' : '新增用户';
    if (tab === 'hosts') renderHosts();
    else renderUsers();
  }

  async function open() {
    wire();
    if (!WT.isAdmin()) {
      $('adminHosts').replaceChildren(el('div', { class: 'empty', text: '仅管理员可访问' }));
      $('adminUsers').replaceChildren(el('div', { class: 'empty', text: '仅管理员可访问' }));
      return;
    }
    switchTab(tab);
  }

  /* ================= 主机 ================= */

  async function renderHosts() {
    const r = await api('/api/hosts');
    allHosts = (r.data && r.data.hosts) || [];
    const box = $('adminHosts');
    box.replaceChildren();
    if (!allHosts.length) {
      box.append(el('div', { class: 'empty', text: '尚无主机，点击右上角「新增主机」' }));
      return;
    }
    allHosts.forEach((h) => {
      const proto = WT.protoOf(h);
      const cred = [h.has_password ? '已存密码' : '', h.has_key ? '已存密钥' : ''].filter(Boolean).join(' / ') || '未配置';
      box.append(el('div', { class: 'a-item' },
        el('div', { class: 'a-main' },
          el('div', { class: 'a-title' },
            el('span', { text: h.name || h.id }),
            el('span', { class: 'proto ' + proto, text: PROTO_LABEL[proto] || proto.toUpperCase() }),
            el('span', { class: 'a-id', text: h.id }),
          ),
          el('div', { class: 'a-meta', text: (h.user ? h.user + '@' : '') + h.addr + ':' + h.port + (h.domain ? ' · 域 ' + h.domain : '') + (h.env ? ' · ' + h.env : '') }),
          el('div', { class: 'a-meta', text: '凭据：' + cred }),
        ),
        el('div', { class: 'a-actions' },
          el('button', { class: 'ghost', text: '编辑', onclick: () => hostForm(h) }),
          el('button', { class: 'ghost danger', text: '删除', onclick: () => deleteHost(h) }),
        ),
      ));
    });
  }

  const field = (label, input, hint) => el('label', { class: 'f' },
    el('span', { class: 'f-label', text: label }),
    input,
    hint ? el('span', { class: 'f-hint', text: hint }) : null,
  );

  function hostForm(h) {
    const editing = !!h;
    const cur = h || { proto: 'ssh', port: 22 };
    const inId = el('input', { id: 'fId', value: cur.id || '', placeholder: '如 prod-web-01（小写字母/数字/_/-）', disabled: editing, autocomplete: 'off' });
    const inName = el('input', { id: 'fName', value: cur.name || '', placeholder: '显示名称（留空同 id）', autocomplete: 'off' });
    const inProto = el('select', { id: 'fProto' },
      el('option', { value: 'ssh', text: 'SSH（终端 + SFTP + 资源状态）' }),
      el('option', { value: 'rdp', text: 'RDP（远程桌面）' }),
      el('option', { value: 'vnc', text: 'VNC（远程桌面）' }),
    );
    inProto.value = WT.protoOf(cur);
    const inAddr = el('input', { id: 'fAddr', value: cur.addr || '', placeholder: '192.0.2.10 或主机名', autocomplete: 'off' });
    const inPort = el('input', { id: 'fPort', type: 'number', min: '1', max: '65535', value: cur.port || DEFAULT_PORT[inProto.value] });
    inProto.addEventListener('change', () => {
      const oldDefault = Object.values(DEFAULT_PORT).includes(Number(inPort.value));
      if (!inPort.value || oldDefault) inPort.value = DEFAULT_PORT[inProto.value];
    });
    const inUser = el('input', { id: 'fUser', value: cur.user || '', placeholder: '登录用户名（SSH 必填）', autocomplete: 'off' });
    const inPass = el('input', {
      id: 'fPass', type: 'password', autocomplete: 'new-password',
      placeholder: editing ? (cur.has_password ? '已配置，留空保持不变' : '未配置，留空保持不变') : '登录密码 / VNC 密码（可选）',
    });
    const inDomain = el('input', { id: 'fDomain', value: cur.domain || '', placeholder: 'RDP 登录域（可选，如 CORP）', autocomplete: 'off' });
    const inEnv = el('input', { id: 'fEnv', value: cur.env || '', placeholder: '环境标签（可选，如 prod / test）', autocomplete: 'off' });
    const inTags = el('input', { id: 'fTags', value: (cur.tags || []).join(', '), placeholder: '逗号分隔（可选）', autocomplete: 'off' });
    const inKey = el('textarea', {
      id: 'fKey', rows: '3', spellcheck: 'false',
      placeholder: editing ? (cur.has_key ? '已配置，留空保持不变' : '未配置；粘贴 PEM / OpenSSH 私钥（仅 SSH）') : '粘贴 PEM / OpenSSH 私钥（仅 SSH，可选）',
    });
    const inPhrase = el('input', {
      id: 'fPhrase', type: 'password', autocomplete: 'new-password',
      placeholder: editing ? '已配置则留空保持不变' : '私钥口令（可选）',
    });

    const body = el('div', { class: 'form' },
      field('主机 ID', inId, editing ? 'ID 创建后不可修改' : null),
      field('名称', inName),
      field('协议', inProto),
      field('地址', inAddr),
      field('端口', inPort),
      field('登录用户', inUser),
      field('密码', inPass, editing ? '留空表示不改原密码' : null),
      field('域（RDP）', inDomain),
      field('环境', inEnv),
      field('标签', inTags),
      el('details', { class: 'f-details' },
        el('summary', { text: 'SSH 密钥登录（可选）' }),
        field('私钥', inKey, editing ? '留空表示不改原私钥' : null),
        field('私钥口令', inPhrase),
      ),
    );

    const errEl = el('p', { class: 'err' });
    const saveBtn = el('button', { class: 'primary', text: editing ? '保存修改' : '创建主机' });

    const submit = async () => {
      errEl.textContent = '';
      const portNum = Number(inPort.value) || DEFAULT_PORT[inProto.value];
      const tags = inTags.value.split(',').map((s) => s.trim()).filter(Boolean);
      const payload = {
        name: inName.value.trim(),
        proto: inProto.value,
        addr: inAddr.value.trim(),
        port: portNum,
        user: inUser.value.trim(),
        domain: inDomain.value.trim(),
        env: inEnv.value.trim(),
        tags,
        password: inPass.value,
        private_key: inKey.value,
        passphrase: inPhrase.value,
      };
      saveBtn.disabled = true;
      let r;
      if (editing) {
        r = await api('/api/hosts/' + encodeURIComponent(cur.id), jsonBody('PUT', payload));
      } else {
        payload.id = inId.value.trim();
        r = await api('/api/hosts', jsonBody('POST', payload));
      }
      saveBtn.disabled = false;
      if (r.data && r.data.ok) {
        WT.closeModal();
        await WT.refreshHosts();
        await renderHosts();
        return;
      }
      errEl.textContent = (r.data && r.data.error) || '保存失败';
    };
    saveBtn.addEventListener('click', submit);

    WT.openModal(editing ? '编辑主机 · ' + cur.id : '新增主机', body, [
      el('div', { class: 'modal-foot-left' }, errEl),
      el('button', { class: 'ghost', text: '取消', onclick: () => WT.closeModal() }),
      saveBtn,
    ]);
    (editing ? inName : inId).focus();
  }

  async function deleteHost(h) {
    if (!confirm('确认删除主机「' + (h.name || h.id) + '」？\n删除后该主机的终端 / 桌面 / 文件入口都会失效。')) return;
    const r = await api('/api/hosts/' + encodeURIComponent(h.id), { method: 'DELETE' });
    if (!(r.data && r.data.ok)) {
      WT.toast((r.data && r.data.error) || '删除失败');
      return;
    }
    await WT.refreshHosts();
    await renderHosts();
  }

  /* ================= 用户 ================= */

  async function renderUsers() {
    const [ru, rh] = await Promise.all([api('/api/users'), api('/api/hosts')]);
    users = (ru.data && ru.data.users) || [];
    allHosts = (rh.data && rh.data.hosts) || [];
    const box = $('adminUsers');
    box.replaceChildren();
    if (!users.length) {
      box.append(el('div', { class: 'empty', text: '暂无用户' }));
      return;
    }
    const me = WT.state.user ? WT.state.user.user : '';
    users.forEach((u) => {
      const hs = u.hosts || [];
      const hostText = hs.includes('*') ? '全部主机' : hs.length ? hs.join('、') : '无授权';
      box.append(el('div', { class: 'a-item' + (u.disabled ? ' disabled' : '') },
        el('div', { class: 'a-main' },
          el('div', { class: 'a-title' },
            el('span', { text: u.display ? u.display + '（' + u.user + '）' : u.user }),
            el('span', { class: 'role ' + u.role, text: ROLE_LABEL[u.role] || u.role }),
            u.disabled ? el('span', { class: 'tag-off', text: '已停用' }) : null,
            u.user === me ? el('span', { class: 'a-id', text: '当前账号' }) : null,
          ),
          el('div', { class: 'a-meta', text: '主机：' + hostText }),
        ),
        el('div', { class: 'a-actions' },
          el('button', { class: 'ghost', text: '编辑', onclick: () => userForm(u) }),
          u.user !== me ? el('button', { class: 'ghost danger', text: '删除', onclick: () => deleteUser(u) }) : null,
        ),
      ));
    });
  }

  function userForm(u) {
    const editing = !!u;
    const cur = u || { role: 'operator', hosts: [] };
    const me = WT.state.user ? WT.state.user.user : '';
    const isSelf = editing && cur.user === me;

    const inUser = el('input', { id: 'uUser', value: cur.user || '', placeholder: '小写字母开头，2-32 位（字母/数字/_ - .）', disabled: editing, autocomplete: 'off' });
    const inDisplay = el('input', { id: 'uDisplay', value: cur.display || '', placeholder: '显示名称（可选）', autocomplete: 'off' });
    const inPass = el('input', {
      id: 'uPass', type: 'password', autocomplete: 'new-password',
      placeholder: editing ? '留空表示不改密码' : '密码（至少 8 位）',
    });
    const inRole = el('select', { id: 'uRole', disabled: isSelf && cur.role === 'admin' },
      el('option', { value: 'admin', text: '管理员 admin：全部主机 + 管理主机/用户' }),
      el('option', { value: 'operator', text: '运维 operator：授权主机的终端/桌面/文件读写/审计' }),
      el('option', { value: 'viewer', text: '只读 viewer：授权主机的资源状态与文件查看' }),
    );
    inRole.value = cur.role || 'operator';

    // 主机授权：全部主机（*）+ 逐台勾选
    const hostBox = el('div', { class: 'host-checks' });
    const checks = [];
    const allCb = el('input', { type: 'checkbox' });
    const syncAll = () => {
      const isAll = allCb.checked;
      hostBox.querySelectorAll('input[data-hid]').forEach((c) => {
        c.disabled = isAll;
        if (isAll) c.checked = false;
      });
    };
    allCb.addEventListener('change', syncAll);
    hostBox.append(el('label', { class: 'chk' }, allCb, el('span', { text: '全部主机（*，含以后新增的主机）' })));
    allHosts.forEach((h) => {
      const cb = el('input', { type: 'checkbox' });
      cb.dataset.hid = h.id;
      checks.push(cb);
      hostBox.append(el('label', { class: 'chk' }, cb, el('span', { text: (h.name || h.id) + ' · ' + h.addr + ':' + h.port })));
    });
    const curHosts = cur.hosts || [];
    if (curHosts.includes('*')) allCb.checked = true;
    else checks.forEach((c) => { c.checked = curHosts.includes(c.dataset.hid); });
    syncAll();

    const syncRole = () => {
      const admin = inRole.value === 'admin';
      allCb.checked = admin ? true : allCb.checked;
      allCb.disabled = admin;
      syncAll();
      hostBox.classList.toggle('muted', admin);
    };
    inRole.addEventListener('change', syncRole);
    syncRole();

    const inDisabled = el('input', { type: 'checkbox', checked: !!cur.disabled, disabled: isSelf });
    const disabledRow = editing
      ? el('label', { class: 'f-check' }, inDisabled, el('span', { text: '停用该账号（停用后立即踢下线且不能登录）' }))
      : null;

    const body = el('div', { class: 'form' },
      field('用户名', inUser, editing ? '用户名创建后不可修改' : null),
      field('显示名称', inDisplay),
      field('密码', inPass, editing ? '留空表示不改；修改后该账号现有会话立即失效' : null),
      field('角色', inRole),
      el('div', { class: 'f' }, el('span', { class: 'f-label', text: '主机授权' }), hostBox),
      disabledRow,
    );

    const errEl = el('p', { class: 'err' });
    const saveBtn = el('button', { class: 'primary', text: editing ? '保存修改' : '创建用户' });
    saveBtn.addEventListener('click', async () => {
      errEl.textContent = '';
      const role = inRole.value;
      let hosts;
      if (role === 'admin' || allCb.checked) hosts = ['*'];
      else hosts = checks.filter((c) => c.checked).map((c) => c.dataset.hid);
      saveBtn.disabled = true;
      let r;
      if (editing) {
        const payload = { display: inDisplay.value.trim(), role, hosts, disabled: !!inDisabled.checked };
        if (inPass.value) payload.password = inPass.value;
        r = await api('/api/users/' + encodeURIComponent(cur.user), jsonBody('PUT', payload));
      } else {
        r = await api('/api/users', jsonBody('POST', {
          user: inUser.value.trim(), display: inDisplay.value.trim(), password: inPass.value, role, hosts,
        }));
      }
      saveBtn.disabled = false;
      if (r.data && r.data.ok) {
        WT.closeModal();
        await renderUsers();
        return;
      }
      errEl.textContent = (r.data && r.data.error) || '保存失败';
    });

    WT.openModal(editing ? '编辑用户 · ' + cur.user : '新增用户', body, [
      el('div', { class: 'modal-foot-left' }, errEl),
      el('button', { class: 'ghost', text: '取消', onclick: () => WT.closeModal() }),
      saveBtn,
    ]);
    (editing ? inDisplay : inUser).focus();
  }

  async function deleteUser(u) {
    if (!confirm('确认删除用户「' + u.user + '」？\n删除后该账号立即失效。')) return;
    const r = await api('/api/users/' + encodeURIComponent(u.user), { method: 'DELETE' });
    if (!(r.data && r.data.ok)) {
      WT.toast((r.data && r.data.error) || '删除失败');
      return;
    }
    await renderUsers();
  }

  window.WTAdmin = { open };
})();