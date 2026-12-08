(function () {
  'use strict';

  var I18N = {
    zh: {
      adminPassword: '管理员密码',
      signIn: '登录',
      tabKeys: 'Keys',
      tabConns: '连接',
      tabAudit: '审计',
      coexistShort: ':8443 共存',
      deployTitle: '节点速查',
      popListen: '监听',
      popConsole: '控制台',
      popMem: '内存',
      coexistNote: '检测到 :8443 共存，可点击「导入 :8443」平滑迁移。',
      sshTunnel: 'SSH 隧道',
      caddyProxy: 'Caddy 反代',
      copy: '复制',
      copyConfig: '复制配置',
      download: '下载文件',
      localQr: '本地二维码',
      scanAndLink: '扫码 & 直连链接',
      clientConfig: '客户端配置',
      refresh: '刷新',
      changePwd: '修改管理员密码',
      toggleTheme: '切换主题',
      logout: '退出',
      mListener: '监听',
      mKeys: '活跃 Key',
      mConns: '连接 · 速率',
      mTraffic: '累计流量',
      searchPlaceholder: '搜索...',
      filterAll: '全部',
      filterActive: 'Active',
      filterDisabled: 'Disabled',
      filterRevoked: 'Revoked',
      importLegacy: '导入 :8443',
      addKey: '新增 Key',
      colKeyName: '名称',
      colStatus: '状态',
      colConnRate: '连接 / 速率',
      colQuota: '用量 / 配额',
      colExpirySeen: '到期 / 活跃',
      colActions: '操作',
      colConnKey: 'Key',
      colClientIP: '客户端 IP',
      colConnected: '已连接',
      colTraffic: '↑ / ↓ 流量',
      colTime: '时间',
      colAction: '操作',
      colTarget: '目标',
      colDetail: '详情',
      createKeyTitle: '新增 Key',
      editKeyTitle: '编辑 Key',
      fieldName: '名称 *',
      fieldNamePh: 'iphone-alice',
      fieldNote: '备注',
      fieldNotePh: '可选',
      fieldExpiry: '有效期',
      expKeep: '保持不变',
      expNever: '永不过期',
      exp24h: '24h',
      exp7d: '7d',
      exp30d: '30d',
      expCustom: '自定义',
      fieldCustomHours: '小时数',
      fieldQuota: '配额 (GiB)',
      fieldMaxConns: '最大并发',
      fieldSecret: '自定义密码',
      fieldSecretPh: '留空自动生成',
      resetTraffic: '清零流量计数',
      cancel: '取消',
      create: '创建',
      save: '保存',
      confirm: '确认',
      pwdCurrent: '当前密码',
      pwdNew: '新密码（≥12 位）',
      pwdConfirm: '确认新密码',
      pwdMismatch: '两次输入的新密码不一致',
      pwdTooShort: '新密码至少 12 位',
      pwdUpdated: '管理员密码已更新',
      tipCopyUri: '复制 anytls:// 链接',
      tipExport: '导出 / 二维码',
      tipEdit: '编辑',
      tipRotate: '轮换密钥',
      tipDisable: '暂停',
      tipEnable: '启用',
      tipRevoke: '吊销',
      tipDelete: '删除',
      tipKick: '踢断连接',
      unlimited: '不限',
      neverExp: '永不',
      neverSeen: '无活跃',
      emptyKeys: '暂无匹配 Key',
      emptyConns: '暂无活跃连接',
      emptyAudit: '暂无审计记录',
      copied: '已复制',
      copiedUri: '已复制 anytls:// 链接',
      copiedConfig: '已复制配置',
      copyFailed: '复制失败',
      loginFailedCount: '密码错误（第 {n} 次）',
      loginRateLimited: '尝试过多，请稍后再试',
      importCreated: '已导入 :8443 为「{name}」',
      importExists: ':8443 已存在（{name}）',
      rotateTitle: '轮换密钥',
      rotateBody: '为「{name}」生成新密钥并断开现有连接？旧配置将立即失效。',
      rotateToast: '密钥已轮换，断开 {n} 条连接',
      revokeTitle: '吊销 Key',
      revokeBody: '吊销「{name}」将踢断所有连接且不可恢复，确认继续？',
      deleteTitle: '删除 Key',
      deleteBody: '永久删除「{name}」并断开所有连接？',
      kickedToast: '已完成，断开 {n} 条连接',
      connKicked: '已踢断连接',
      enabledToast: '已启用「{name}」',
      savedToast: '已保存「{name}」',
      qrUnavailable: '内容过长，请直接复制',
      formatUnsupported: '# 当前服务端暂未提供此格式导出',
      probeLabel: '回落 {f} · 拒绝 {a}'
    },
    en: {
      adminPassword: 'Admin Password',
      signIn: 'Sign In',
      tabKeys: 'Keys',
      tabConns: 'Connections',
      tabAudit: 'Audit',
      coexistShort: ':8443 Coexist',
      deployTitle: 'Node Info',
      popListen: 'Listen',
      popConsole: 'Console',
      popMem: 'Memory',
      coexistNote: 'Legacy :8443 detected. Use "Import :8443" to migrate.',
      sshTunnel: 'SSH Tunnel',
      caddyProxy: 'Caddy Proxy',
      copy: 'Copy',
      copyConfig: 'Copy Config',
      download: 'Download File',
      localQr: 'Local QR',
      scanAndLink: 'Scan & Direct Link',
      clientConfig: 'Client Config',
      refresh: 'Refresh',
      changePwd: 'Change Password',
      toggleTheme: 'Toggle Theme',
      logout: 'Logout',
      mListener: 'Listener',
      mKeys: 'Active Keys',
      mConns: 'Conns · Rate',
      mTraffic: 'Total Traffic',
      searchPlaceholder: 'Search...',
      filterAll: 'All',
      filterActive: 'Active',
      filterDisabled: 'Disabled',
      filterRevoked: 'Revoked',
      importLegacy: 'Import :8443',
      addKey: 'New Key',
      colKeyName: 'Name',
      colStatus: 'Status',
      colConnRate: 'Conns / Rate',
      colQuota: 'Usage / Quota',
      colExpirySeen: 'Expiry / Seen',
      colActions: 'Actions',
      colConnKey: 'Key',
      colClientIP: 'Client IP',
      colConnected: 'Duration',
      colTraffic: '↑ / ↓ Traffic',
      colTime: 'Time',
      colAction: 'Action',
      colTarget: 'Target',
      colDetail: 'Detail',
      createKeyTitle: 'New Key',
      editKeyTitle: 'Edit Key',
      fieldName: 'Name *',
      fieldNamePh: 'iphone-alice',
      fieldNote: 'Note',
      fieldNotePh: 'Optional',
      fieldExpiry: 'Expiry',
      expKeep: 'Keep unchanged',
      expNever: 'Never',
      exp24h: '24h',
      exp7d: '7d',
      exp30d: '30d',
      expCustom: 'Custom',
      fieldCustomHours: 'Hours',
      fieldQuota: 'Quota (GiB)',
      fieldMaxConns: 'Max Conns',
      fieldSecret: 'Custom Secret',
      fieldSecretPh: 'Auto-generate if empty',
      resetTraffic: 'Reset traffic counters',
      cancel: 'Cancel',
      create: 'Create',
      save: 'Save',
      confirm: 'Confirm',
      pwdCurrent: 'Current Password',
      pwdNew: 'New Password (≥12 chars)',
      pwdConfirm: 'Confirm Password',
      pwdMismatch: 'Passwords do not match',
      pwdTooShort: 'At least 12 characters required',
      pwdUpdated: 'Password updated',
      tipCopyUri: 'Copy anytls:// link',
      tipExport: 'Export / QR',
      tipEdit: 'Edit',
      tipRotate: 'Rotate Secret',
      tipDisable: 'Pause',
      tipEnable: 'Enable',
      tipRevoke: 'Revoke',
      tipDelete: 'Delete',
      tipKick: 'Disconnect',
      unlimited: 'Unlimited',
      neverExp: 'Never',
      neverSeen: 'Never',
      emptyKeys: 'No matching keys',
      emptyConns: 'No active connections',
      emptyAudit: 'No audit events',
      copied: 'Copied',
      copiedUri: 'Copied anytls:// link',
      copiedConfig: 'Config copied',
      copyFailed: 'Copy failed',
      loginFailedCount: 'Invalid password (attempt {n})',
      loginRateLimited: 'Too many attempts, try later',
      importCreated: 'Imported :8443 as "{name}"',
      importExists: ':8443 already imported ({name})',
      rotateTitle: 'Rotate Secret',
      rotateBody: 'Generate a new secret for "{name}" and disconnect active sessions?',
      rotateToast: 'Secret rotated; kicked {n} conn(s)',
      revokeTitle: 'Revoke Key',
      revokeBody: 'Revoking "{name}" kicks all sessions and cannot be undone. Continue?',
      deleteTitle: 'Delete Key',
      deleteBody: 'Permanently delete "{name}" and disconnect all sessions?',
      kickedToast: 'Done; kicked {n} conn(s)',
      connKicked: 'Connection closed',
      enabledToast: 'Enabled "{name}"',
      savedToast: 'Saved "{name}"',
      qrUnavailable: 'URI too long for QR',
      formatUnsupported: '# Format not provided by current backend',
      probeLabel: 'Probe {f} · Reject {a}'
    }
  };

  var state = {
    lang: localStorage.getItem('anytls_lang') || 'zh',
    theme: localStorage.getItem('anytls_theme') || (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'),
    token: '',
    csrfToken: '',
    loginFails: 0,
    activeTab: 'keys',
    overview: null,
    keys: [],
    connections: [],
    audit: [],
    filterStatus: 'all',
    searchQuery: '',
    pollTimer: null,
    editingKeyId: null,
    exportKeyId: null,
    exportKeyName: '',
    exportData: null,
    exportTab: 'singbox',
    exportFetchTimer: null,
    uriCache: {},
    confirmCallback: null
  };

  var iconCache = {};

  function t(key, vars) {
    var dict = I18N[state.lang] || I18N.zh;
    var str = dict[key] || I18N.zh[key] || key;
    if (vars) {
      Object.keys(vars).forEach(function (k) {
        str = str.replace('{' + k + '}', String(vars[k]));
      });
    }
    return str;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function icon(name) {
    if (!iconCache[name]) {
      var tpl = document.querySelector('#icon-templates [data-icon="' + name + '"]');
      if (tpl) iconCache[name] = tpl;
    }
    if (iconCache[name]) {
      return iconCache[name].cloneNode(true);
    }
    return el('span', '', '');
  }

  function formatBytes(bytes) {
    var n = Number(bytes) || 0;
    if (n < 1024) return n + ' B';
    var units = ['KiB', 'MiB', 'GiB', 'TiB'];
    var idx = -1;
    do {
      n /= 1024;
      idx++;
    } while (n >= 1024 && idx < units.length - 1);
    return n.toFixed(n >= 100 ? 0 : n >= 10 ? 1 : 2) + ' ' + units[idx];
  }

  function formatRate(bps) {
    var n = Number(bps);
    if (isNaN(n) || n < 0) return '—';
    if (n < 1024) return Math.round(n) + ' B/s';
    if (n < 1024 * 1024) return (n / 1024).toFixed(n >= 102400 ? 0 : 1) + ' KB/s';
    return (n / (1024 * 1024)).toFixed(2) + ' MB/s';
  }

  function formatDuration(sec) {
    var s = Math.max(0, Math.floor(Number(sec) || 0));
    var d = Math.floor(s / 86400);
    var h = Math.floor((s % 86400) / 3600);
    var m = Math.floor((s % 3600) / 60);
    if (d > 0) return d + 'd ' + h + 'h';
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm ' + (s % 60) + 's';
    return s + 's';
  }

  function formatShortTime(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    var pad = function (v) { return v < 10 ? '0' + v : String(v); };
    return (d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  function formatRelative(iso) {
    if (!iso) return t('neverSeen');
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    var diff = Math.floor((Date.now() - d.getTime()) / 1000);
    if (diff < 60) return (diff < 0 ? 0 : diff) + 's';
    if (diff < 3600) return Math.floor(diff / 60) + 'm';
    if (diff < 86400) return Math.floor(diff / 3600) + 'h';
    return Math.floor(diff / 86400) + 'd';
  }

  function extractPort(addr, fallback) {
    if (!addr) return fallback;
    var idx = addr.lastIndexOf(':');
    return idx >= 0 ? addr.slice(idx) : addr;
  }

  function showToast(msg, kind) {
    var container = $('toast-container');
    var node = el('div', 'toast' + (kind ? ' ' + kind : ''), msg);
    container.appendChild(node);
    setTimeout(function () {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, 3200);
  }

  function flashIconCopied(btn, restoreIconName) {
    if (!btn) return;
    if (btn._copiedTimer) {
      clearTimeout(btn._copiedTimer);
    }
    btn.classList.add('icon-btn-copied');
    clearChildren(btn);
    btn.appendChild(icon('check'));
    btn._copiedTimer = setTimeout(function () {
      btn._copiedTimer = null;
      btn.classList.remove('icon-btn-copied');
      clearChildren(btn);
      btn.appendChild(icon(restoreIconName || 'copy'));
    }, 1500);
  }

  function copyText(text, toastMsg, onOk) {
    if (!text) return;
    var okMsg = toastMsg || t('copied');
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        showToast(okMsg, 'success');
        if (onOk) onOk();
      }, function () {
        fallbackCopy(text, okMsg, onOk);
      });
    } else {
      fallbackCopy(text, okMsg, onOk);
    }
  }

  function fallbackCopy(text, toastMsg, onOk) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      showToast(toastMsg || t('copied'), 'success');
      if (onOk) onOk();
    } catch (_) {
      showToast(t('copyFailed'), 'error');
    }
    document.body.removeChild(ta);
  }

  function renderThemeIcons() {
    var iconName = state.theme === 'dark' ? 'sun' : 'moon';
    ['theme-btn', 'login-theme-btn'].forEach(function (id) {
      var btn = $(id);
      if (!btn) return;
      clearChildren(btn);
      btn.appendChild(icon(iconName));
    });
  }

  function applyTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
    localStorage.setItem('anytls_theme', state.theme);
    renderThemeIcons();
  }

  function applyI18n() {
    localStorage.setItem('anytls_lang', state.lang);
    document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
    var nextLang = state.lang === 'zh' ? 'EN' : '中';
    $('lang-btn').textContent = nextLang;
    $('login-lang-btn').textContent = nextLang;

    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].textContent = t(nodes[i].getAttribute('data-i18n'));
    }
    var phs = document.querySelectorAll('[data-i18n-placeholder]');
    for (var j = 0; j < phs.length; j++) {
      phs[j].setAttribute('placeholder', t(phs[j].getAttribute('data-i18n-placeholder')));
    }
    var titles = document.querySelectorAll('[data-i18n-title]');
    for (var k = 0; k < titles.length; k++) {
      var tipText = t(titles[k].getAttribute('data-i18n-title'));
      titles[k].setAttribute('title', tipText);
      if (titles[k].hasAttribute('aria-label')) {
        titles[k].setAttribute('aria-label', tipText);
      }
    }
    applyTheme();
    if (state.overview) renderOverview();
    renderKeys();
    renderConnections();
    renderAudit();
  }

  async function apiFetch(path, options) {
    var opts = Object.assign({ credentials: 'same-origin' }, options || {});
    var headers = Object.assign({}, opts.headers || {});
    if (state.token) {
      headers['Authorization'] = 'Bearer ' + state.token;
    }
    var method = (opts.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      if (state.csrfToken) headers['X-CSRF-Token'] = state.csrfToken;
      if (opts.body !== undefined && !headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
      }
    }
    opts.headers = headers;

    var resp = await fetch(path, opts);
    var data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = {};
    }
    if (resp.status === 401 && path !== '/api/v1/auth/login') {
      enterLogin();
      throw new Error('unauthorized');
    }
    if (!resp.ok) {
      var err = new Error((data && data.error) || ('HTTP ' + resp.status));
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function enterLogin() {
    stopPolling();
    state.token = '';
    state.csrfToken = '';
    state.uriCache = {};
    closeAllModals();
    closePopover();
    $('app-view').classList.add('hidden');
    $('login-view').classList.remove('hidden');
    $('login-password').focus();
  }

  function enterApp() {
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    refreshAll(false);
    startPolling();
  }

  function startPolling() {
    stopPolling();
    state.pollTimer = setInterval(function () {
      if (!document.hidden && !$('app-view').classList.contains('hidden')) {
        refreshAll(true);
      }
    }, 5000);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function switchTab(tab) {
    state.activeTab = tab;
    var tabs = document.querySelectorAll('#main-tabs [data-tab]');
    for (var i = 0; i < tabs.length; i++) {
      var active = tabs[i].getAttribute('data-tab') === tab;
      tabs[i].classList.toggle('active', active);
      tabs[i].setAttribute('aria-selected', active ? 'true' : 'false');
    }
    $('panel-keys').classList.toggle('hidden', tab !== 'keys');
    $('panel-connections').classList.toggle('hidden', tab !== 'connections');
    $('panel-audit').classList.toggle('hidden', tab !== 'audit');

    if (tab === 'connections') {
      fetchConnections();
    } else if (tab === 'audit') {
      fetchAudit();
    }
  }

  async function fetchConnections() {
    try {
      var res = await apiFetch('/api/v1/connections');
      state.connections = (res && res.connections) || [];
    } catch (err) {
      if (err.status === 404 || err.status === 405) {
        state.connections = [];
      }
    }
    renderConnections();
  }

  async function fetchAudit() {
    try {
      var res = await apiFetch('/api/v1/audit?limit=100');
      state.audit = (res && res.events) || [];
      renderAudit();
    } catch (_) {}
  }

  async function refreshAll(silent) {
    var btn = $('refresh-btn');
    if (!silent && btn) btn.classList.add('is-spinning');
    try {
      var tasks = [
        apiFetch('/api/v1/overview'),
        apiFetch('/api/v1/keys')
      ];
      if (state.activeTab === 'audit') {
        tasks.push(apiFetch('/api/v1/audit?limit=100'));
      }
      var results = await Promise.all(tasks);
      state.overview = results[0];
      state.keys = (results[1] && results[1].keys) || [];
      if (results[2]) {
        state.audit = (results[2] && results[2].events) || [];
      }
      renderOverview();
      renderKeys();
      if (state.activeTab === 'connections') {
        await fetchConnections();
      } else if (state.activeTab === 'audit') {
        renderAudit();
      }
    } catch (err) {
      if (!silent && err.message !== 'unauthorized') {
        showToast(err.message, 'error');
      }
    } finally {
      if (btn) btn.classList.remove('is-spinning');
    }
  }

  function renderOverview() {
    var ov = state.overview;
    if (!ov) return;

    $('version-badge').textContent = ov.version || 'dev';

    var running = ov.status === 'running';
    var portStr = extractPort(ov.listen_addr, ':9443');
    $('capsule-dot').className = 'dot ' + (running ? 'dot-running' : 'dot-stopped');
    $('capsule-port').textContent = portStr;
    $('capsule-coexist').classList.toggle('hidden', !ov.legacy_port_8443_detected);

    // Popover details
    var tlsMode = ov.tls_mode || 'self-signed';
    var isCustomTLS = tlsMode.toLowerCase().indexOf('custom') !== -1 || tlsMode.toLowerCase().indexOf('acme') !== -1;
    var tlsLabel = isCustomTLS ? 'Custom TLS' : 'Self-signed';
    $('pop-tls-badge').textContent = tlsLabel;
    $('pop-tls-badge').className = 'micro-badge' + (isCustomTLS ? ' ok' : '');
    $('pop-listen').textContent = ov.listen_addr || '-';
    $('pop-console').textContent = ov.console_addr || '127.0.0.1:19443';
    $('pop-mem').textContent = formatBytes(ov.memory_rss_bytes || 0);
    $('pop-coexist-note').classList.toggle('hidden', !ov.legacy_port_8443_detected);

    var consolePort = extractPort(ov.console_addr, ':19443').replace(':', '') || '19443';
    var hostName = window.location.hostname || 'SERVER_IP';
    $('pop-ssh-cmd').textContent = 'ssh -N -L ' + consolePort + ':127.0.0.1:' + consolePort + ' root@' + hostName;
    $('pop-caddy-cmd').textContent = 'console.example.com {\n  reverse_proxy 127.0.0.1:' + consolePort + '\n}';

    // Slim Metrics Strip
    $('m-status-dot').className = 'dot ' + (running ? 'dot-running' : 'dot-stopped');
    $('m-listen-addr').textContent = portStr;
    $('m-uptime').textContent = formatDuration(ov.uptime_seconds || 0);
    $('m-tls-badge').textContent = tlsLabel;
    $('m-tls-badge').className = 'micro-badge' + (isCustomTLS ? ' ok' : '');

    $('m-keys-active').textContent = String(ov.active_keys || 0);
    $('m-keys-total').textContent = '/ ' + String(ov.total_keys || 0);

    var activeConns = ov.active_conns || 0;
    $('m-conns-val').textContent = String(activeConns);
    var countBadge = $('tab-conns-count');
    countBadge.textContent = String(activeConns);
    countBadge.classList.toggle('hidden', activeConns <= 0);

    if (ov.rate_up_bps !== undefined || ov.rate_down_bps !== undefined) {
      $('m-rate-val').textContent = '↑ ' + formatRate(ov.rate_up_bps || 0) + ' · ↓ ' + formatRate(ov.rate_down_bps || 0);
    } else {
      $('m-rate-val').textContent = '—';
    }

    $('m-traffic-up').textContent = '↑ ' + formatBytes(ov.total_bytes_up || 0);
    $('m-traffic-down').textContent = '↓ ' + formatBytes(ov.total_bytes_down || 0);

    var fb = ov.fallback_count;
    var af = ov.auth_fail_count;
    if (fb !== undefined || af !== undefined) {
      $('m-probe-meta').textContent = t('probeLabel', { f: fb || 0, a: af || 0 });
    } else {
      $('m-probe-meta').textContent = '';
    }
  }

  function keyQuotaBytes(k) {
    return Number(k.traffic_limit_bytes || k.quota_bytes || 0);
  }

  function makeIconAction(iconName, tipKey, extraClass, onClick) {
    var btn = el('button', 'icon-btn icon-btn-sm' + (extraClass ? ' ' + extraClass : ''));
    btn.type = 'button';
    btn.title = t(tipKey);
    btn.setAttribute('aria-label', t(tipKey));
    btn.appendChild(icon(iconName));
    btn.addEventListener('click', onClick);
    return btn;
  }

  async function quickCopyKeyURI(k, btn) {
    if (!k || !k.id) return;
    var cached = state.uriCache[k.id];
    if (cached) {
      copyText(cached, t('copiedUri'), function () {
        flashIconCopied(btn, 'copy');
      });
      return;
    }
    if (btn && btn.dataset.busy === '1') return;
    if (btn) btn.dataset.busy = '1';
    try {
      var data = await apiFetch('/api/v1/keys/' + encodeURIComponent(k.id) + '/export');
      var uri = (data && data.uri) || '';
      if (!uri) {
        showToast(t('copyFailed'), 'error');
        return;
      }
      state.uriCache[k.id] = uri;
      copyText(uri, t('copiedUri'), function () {
        flashIconCopied(btn, 'copy');
      });
    } catch (err) {
      if (err && err.message !== 'unauthorized') {
        showToast(err.message, 'error');
      }
    } finally {
      if (btn) btn.dataset.busy = '';
    }
  }

  function buildKeyActions(k) {
    var wrap = el('div', 'row-actions');
    var copyCls = k.status === 'active' ? 'icon-btn-primary' : 'icon-btn-accent';
    var copyBtn = makeIconAction('copy', 'tipCopyUri', copyCls, function () {
      quickCopyKeyURI(k, copyBtn);
    });
    wrap.appendChild(copyBtn);
    wrap.appendChild(makeIconAction('qr', 'tipExport', 'icon-btn-accent', function () {
      openExportModal(k.id, k.name);
    }));
    wrap.appendChild(makeIconAction('edit', 'tipEdit', '', function () {
      openEditKeyModal(k);
    }));
    if (k.status !== 'revoked') {
      wrap.appendChild(makeIconAction('rotate', 'tipRotate', 'icon-btn-accent', function () {
        openConfirm(t('rotateTitle'), t('rotateBody', { name: k.name }), false, function () {
          return rotateKey(k);
        });
      }));
    }
    if (k.status === 'active') {
      wrap.appendChild(makeIconAction('pause', 'tipDisable', 'icon-btn-warn', function () {
        disableKey(k);
      }));
    } else if (k.status === 'disabled') {
      wrap.appendChild(makeIconAction('play', 'tipEnable', 'icon-btn-ok', function () {
        enableKey(k);
      }));
    }
    if (k.status !== 'revoked') {
      wrap.appendChild(makeIconAction('ban', 'tipRevoke', 'icon-btn-danger', function () {
        openConfirm(t('revokeTitle'), t('revokeBody', { name: k.name }), true, function () {
          return revokeKey(k);
        });
      }));
    }
    wrap.appendChild(makeIconAction('trash', 'tipDelete', 'icon-btn-danger', function () {
      openConfirm(t('deleteTitle'), t('deleteBody', { name: k.name }), true, function () {
        return deleteKey(k);
      });
    }));
    return wrap;
  }

  function buildStatusPill(status) {
    var st = status || 'active';
    var pill = el('span', 'status-pill ' + st);
    pill.appendChild(el('span', 'dot dot-' + st));
    pill.appendChild(el('span', '', st));
    return pill;
  }

  function buildQuotaBlock(k) {
    var box = el('div', 'quota-cell');
    var used = (k.bytes_up || 0) + (k.bytes_down || 0);
    var limit = keyQuotaBytes(k);
    var top = el('div', 'quota-text mono');
    top.appendChild(el('span', '', formatBytes(used)));
    top.appendChild(el('span', 'quota-limit', limit > 0 ? '/ ' + formatBytes(limit) : t('unlimited')));
    box.appendChild(top);

    if (limit > 0) {
      var pct = Math.min(100, Math.round((used / limit) * 100));
      var track = el('div', 'prog-track');
      var fill = el('div', 'prog-fill' + (pct >= 100 ? ' full' : pct >= 80 ? ' warn' : ''));
      fill.style.width = pct + '%';
      track.appendChild(fill);
      box.appendChild(track);
    }
    return box;
  }

  function buildConnRateText(k) {
    var conns = String(k.active_conns || 0);
    if (k.max_conns && k.max_conns > 0) {
      conns += ' / ' + k.max_conns;
    }
    var rate = '—';
    if (k.rate_up_bps !== undefined || k.rate_down_bps !== undefined) {
      rate = '↑' + formatRate(k.rate_up_bps || 0) + ' ↓' + formatRate(k.rate_down_bps || 0);
    }
    return { conns: conns, rate: rate };
  }

  function renderKeys() {
    var tbody = $('keys-tbody');
    var cards = $('keys-cards');
    clearChildren(tbody);
    clearChildren(cards);

    var q = state.searchQuery.trim().toLowerCase();
    var filtered = state.keys.filter(function (k) {
      if (state.filterStatus !== 'all' && k.status !== state.filterStatus) return false;
      if (!q) return true;
      return (k.name || '').toLowerCase().indexOf(q) !== -1 ||
             (k.note || '').toLowerCase().indexOf(q) !== -1 ||
             (k.id || '').toLowerCase().indexOf(q) !== -1;
    });

    if (filtered.length === 0) {
      var trEmpty = document.createElement('tr');
      var tdEmpty = el('td', 'empty-cell', t('emptyKeys'));
      tdEmpty.colSpan = 6;
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);

      cards.appendChild(el('div', 'surface-box empty-cell', t('emptyKeys')));
      return;
    }

    filtered.forEach(function (k) {
      // Desktop table row
      var tr = document.createElement('tr');

      var tdName = document.createElement('td');
      tdName.appendChild(el('div', 'key-cell-name', k.name));
      var subText = (k.note ? k.note + ' · ' : '') + (k.id || '');
      tdName.appendChild(el('div', 'key-cell-sub mono', subText));
      tr.appendChild(tdName);

      var tdStatus = document.createElement('td');
      tdStatus.appendChild(buildStatusPill(k.status));
      tr.appendChild(tdStatus);

      var cr = buildConnRateText(k);
      var tdConn = document.createElement('td');
      var connStack = el('div', 'cell-stack mono');
      connStack.appendChild(el('span', '', cr.conns));
      connStack.appendChild(el('span', 'cell-muted', cr.rate));
      tdConn.appendChild(connStack);
      tr.appendChild(tdConn);

      var tdQuota = document.createElement('td');
      tdQuota.appendChild(buildQuotaBlock(k));
      tr.appendChild(tdQuota);

      var tdTime = document.createElement('td');
      var timeStack = el('div', 'cell-stack mono');
      timeStack.appendChild(el('span', '', k.expires_at ? formatShortTime(k.expires_at) : t('neverExp')));
      timeStack.appendChild(el('span', 'cell-muted', formatRelative(k.last_seen_at)));
      tdTime.appendChild(timeStack);
      tr.appendChild(tdTime);

      var tdAct = el('td', 'col-right');
      tdAct.appendChild(buildKeyActions(k));
      tr.appendChild(tdAct);

      tbody.appendChild(tr);

      // Mobile compact card
      var mc = el('article', 'key-mcard');
      var mcHead = el('div', 'key-mcard-head');
      var mcTitle = document.createElement('div');
      mcTitle.appendChild(el('div', 'key-cell-name', k.name));
      mcTitle.appendChild(el('div', 'key-cell-sub mono', subText));
      mcHead.appendChild(mcTitle);
      mcHead.appendChild(buildStatusPill(k.status));
      mc.appendChild(mcHead);

      var mcGrid = el('div', 'key-mcard-grid');
      mcGrid.appendChild(buildQuotaBlock(k));
      var mcRight = el('div', 'cell-stack mono');
      mcRight.appendChild(el('span', '', t('colConnRate') + ': ' + cr.conns));
      mcRight.appendChild(el('span', 'cell-muted', (k.expires_at ? formatShortTime(k.expires_at) : t('neverExp')) + ' · ' + formatRelative(k.last_seen_at)));
      mcGrid.appendChild(mcRight);
      mc.appendChild(mcGrid);

      var mcFoot = el('div', 'key-mcard-foot');
      mcFoot.appendChild(buildKeyActions(k));
      mc.appendChild(mcFoot);
      cards.appendChild(mc);
    });
  }

  function renderConnections() {
    var tbody = $('conns-tbody');
    clearChildren(tbody);
    if (!state.connections || state.connections.length === 0) {
      var trEmpty = document.createElement('tr');
      var tdEmpty = el('td', 'empty-cell', t('emptyConns'));
      tdEmpty.colSpan = 5;
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }

    state.connections.forEach(function (c) {
      var tr = document.createElement('tr');
      tr.appendChild(el('td', '', c.key_name || c.key_id || '—'));
      tr.appendChild(el('td', 'mono', c.remote_addr || '—'));

      var dur = '—';
      if (c.connected_at) {
        var sec = Math.max(0, Math.floor((Date.now() - new Date(c.connected_at).getTime()) / 1000));
        if (!isNaN(sec)) dur = formatDuration(sec);
      }
      tr.appendChild(el('td', 'mono', dur));
      tr.appendChild(el('td', 'mono', '↑ ' + formatBytes(c.bytes_up || 0) + ' · ↓ ' + formatBytes(c.bytes_down || 0)));

      var tdAct = el('td', 'col-right');
      tdAct.appendChild(makeIconAction('unplug', 'tipKick', 'icon-btn-danger', function () {
        kickConnection(c.conn_id);
      }));
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function renderAudit() {
    var tbody = $('audit-tbody');
    clearChildren(tbody);
    if (!state.audit || state.audit.length === 0) {
      var trEmpty = document.createElement('tr');
      var tdEmpty = el('td', 'empty-cell', t('emptyAudit'));
      tdEmpty.colSpan = 4;
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }

    state.audit.forEach(function (ev) {
      var tr = document.createElement('tr');
      tr.appendChild(el('td', 'mono cell-muted', formatShortTime(ev.timestamp)));

      var tdAct = document.createElement('td');
      tdAct.appendChild(el('span', 'action-tag mono', ev.action || '—'));
      tr.appendChild(tdAct);

      tr.appendChild(el('td', '', ev.target_name || ev.target_id || '—'));
      tr.appendChild(el('td', 'cell-muted', ev.detail || '—'));
      tbody.appendChild(tr);
    });
  }

  function kickedCount(res) {
    if (!res) return 0;
    if (res.kicked_conns !== undefined && res.kicked_conns !== null) return res.kicked_conns;
    if (res.kicked_sessions !== undefined && res.kicked_sessions !== null) return res.kicked_sessions;
    return 0;
  }

  async function disableKey(k) {
    try {
      var res = await apiFetch('/api/v1/keys/' + encodeURIComponent(k.id) + '/disable', { method: 'POST' });
      showToast(t('kickedToast', { n: kickedCount(res) }), 'success');
      refreshAll(true);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function enableKey(k) {
    try {
      await apiFetch('/api/v1/keys/' + encodeURIComponent(k.id) + '/enable', { method: 'POST' });
      showToast(t('enabledToast', { name: k.name }), 'success');
      refreshAll(true);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function rotateKey(k) {
    try {
      var res = await apiFetch('/api/v1/keys/' + encodeURIComponent(k.id) + '/rotate', { method: 'POST' });
      delete state.uriCache[k.id];
      showToast(t('rotateToast', { n: kickedCount(res) }), 'success');
      await refreshAll(true);
      if (res && res.export) {
        if (res.export.uri) state.uriCache[k.id] = res.export.uri;
        showExportData(k.id, (res.key && res.key.name) || k.name, res.export);
      } else {
        openExportModal(k.id, k.name);
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function revokeKey(k) {
    try {
      var res = await apiFetch('/api/v1/keys/' + encodeURIComponent(k.id) + '/revoke', { method: 'POST' });
      showToast(t('kickedToast', { n: kickedCount(res) }), 'success');
      refreshAll(true);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function deleteKey(k) {
    try {
      var res = await apiFetch('/api/v1/keys/' + encodeURIComponent(k.id), { method: 'DELETE' });
      delete state.uriCache[k.id];
      showToast(t('kickedToast', { n: kickedCount(res) }), 'success');
      refreshAll(true);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function kickConnection(connId) {
    try {
      await apiFetch('/api/v1/connections/' + encodeURIComponent(connId), { method: 'DELETE' });
      showToast(t('connKicked'), 'success');
      fetchConnections();
      refreshAll(true);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  /* ---------- Modals & Popover ---------- */
  function openModal(id) {
    $(id).classList.remove('hidden');
  }

  function closeModal(id) {
    $(id).classList.add('hidden');
  }

  function closeAllModals() {
    ['key-modal', 'export-modal', 'password-modal', 'confirm-modal'].forEach(closeModal);
  }

  function hasOpenModal() {
    return ['key-modal', 'export-modal', 'password-modal', 'confirm-modal'].some(function (id) {
      return !$(id).classList.contains('hidden');
    });
  }

  function closePopover() {
    $('deploy-popover').classList.add('hidden');
    $('status-capsule').setAttribute('aria-expanded', 'false');
  }

  function openConfirm(title, body, isDanger, cb) {
    $('confirm-modal-title').textContent = title;
    $('confirm-modal-body').textContent = body;
    var okBtn = $('confirm-modal-ok');
    okBtn.className = 'btn btn-sm ' + (isDanger ? 'btn-danger' : 'btn-primary');
    state.confirmCallback = cb;
    openModal('confirm-modal');
  }

  function openCreateKeyModal() {
    state.editingKeyId = null;
    $('key-form').reset();
    $('key-modal-title').textContent = t('createKeyTitle');
    $('key-submit').textContent = t('create');
    $('key-secret-field').classList.remove('hidden');
    $('key-reset-traffic-wrap').classList.add('hidden');
    $('custom-hours-field').classList.add('hidden');
    var keepOpt = $('key-expiry').querySelector('option[value="keep"]');
    if (keepOpt) keepOpt.classList.add('hidden');
    $('key-expiry').value = '0';
    openModal('key-modal');
    $('key-name').focus();
  }

  function openEditKeyModal(k) {
    state.editingKeyId = k.id;
    $('key-form').reset();
    $('key-modal-title').textContent = t('editKeyTitle');
    $('key-submit').textContent = t('save');
    $('key-name').value = k.name || '';
    $('key-note').value = k.note || '';
    var quota = keyQuotaBytes(k);
    $('key-quota').value = quota > 0 ? Number((quota / (1024 * 1024 * 1024)).toFixed(2)) : '';
    $('key-max-conns').value = k.max_conns > 0 ? String(k.max_conns) : '';
    $('key-secret-field').classList.add('hidden');
    $('key-reset-traffic-wrap').classList.remove('hidden');
    $('key-reset-traffic').checked = false;
    $('custom-hours-field').classList.add('hidden');
    var keepOpt = $('key-expiry').querySelector('option[value="keep"]');
    if (keepOpt) keepOpt.classList.remove('hidden');
    $('key-expiry').value = 'keep';
    openModal('key-modal');
    $('key-name').focus();
  }

  function showExportData(keyId, keyName, data) {
    state.exportKeyId = keyId;
    state.exportKeyName = data.name || keyName || keyId;
    state.exportData = data;
    state.exportTab = 'singbox';
    if (data && data.uri) {
      state.uriCache[keyId] = data.uri;
    }

    $('export-modal-title').textContent = state.exportKeyName;
    $('export-key-id').textContent = data.id || keyId;
    $('export-host').value = '';
    $('export-host').placeholder = data.server_host || 'auto';
    $('export-sni').value = '';
    $('export-sni').placeholder = data.sni || 'auto';

    renderExportDirect();
    renderExportTab();
    openModal('export-modal');
  }

  async function openExportModal(keyId, keyName) {
    try {
      var data = await apiFetch('/api/v1/keys/' + encodeURIComponent(keyId) + '/export');
      showExportData(keyId, keyName, data);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function refetchExportWithOverrides() {
    if (!state.exportKeyId) return;
    var params = [];
    var hostVal = $('export-host').value.trim();
    var sniVal = $('export-sni').value.trim();
    if (hostVal) params.push('host=' + encodeURIComponent(hostVal));
    if (sniVal) params.push('sni=' + encodeURIComponent(sniVal));
    var qs = params.length > 0 ? '?' + params.join('&') : '';
    try {
      var data = await apiFetch('/api/v1/keys/' + encodeURIComponent(state.exportKeyId) + '/export' + qs);
      state.exportData = data;
      if (!hostVal && !sniVal && data && data.uri) {
        state.uriCache[state.exportKeyId] = data.uri;
      }
      renderExportDirect();
      renderExportTab();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function formatConfigValue(val) {
    if (val === undefined || val === null || val === '') return '';
    return typeof val === 'string' ? val : JSON.stringify(val, null, 2);
  }

  function currentExportContent() {
    var d = state.exportData;
    if (!d) return '';
    if (state.exportTab === 'singbox') {
      return formatConfigValue(d.singbox) || t('formatUnsupported');
    }
    if (state.exportTab === 'mihomo') {
      return formatConfigValue(d.mihomo || d.mihomo_yaml) || t('formatUnsupported');
    }
    if (state.exportTab === 'shadowrocket') {
      return formatConfigValue(d.shadowrocket) || t('formatUnsupported');
    }
    if (state.exportTab === 'v2rayn') {
      return formatConfigValue(d.v2rayn) || t('formatUnsupported');
    }
    return d.uri || '';
  }

  function currentExportExtension() {
    if (state.exportTab === 'singbox' || state.exportTab === 'v2rayn') return '.json';
    if (state.exportTab === 'mihomo') return '.yaml';
    return '.txt';
  }

  function renderExportTab() {
    var tabs = document.querySelectorAll('[data-export-tab]');
    for (var i = 0; i < tabs.length; i++) {
      tabs[i].classList.toggle('active', tabs[i].getAttribute('data-export-tab') === state.exportTab);
    }
    $('export-code').textContent = currentExportContent();
  }

  function renderExportDirect() {
    var d = state.exportData;
    var uri = (d && d.uri) || '';
    var uriNode = $('export-uri-text');
    if (uriNode) {
      uriNode.textContent = uri || '—';
      uriNode.title = uri;
    }

    var box = $('export-qr-box');
    clearChildren(box);
    var svg = window.AnyTLSQR && uri && window.AnyTLSQR.renderSVG(uri);
    if (svg) {
      box.appendChild(svg);
    } else {
      box.appendChild(el('span', 'qr-empty', t('qrUnavailable')));
    }
  }

  function downloadCurrentExport() {
    var content = currentExportContent();
    if (!content) return;
    var safeName = (state.exportKeyName || 'anytls').replace(/[^a-zA-Z0-9._-]/g, '_');
    var filename = safeName + '-' + state.exportTab + currentExportExtension();
    var blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function bindEvents() {
    // Login
    $('login-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      var pwd = $('login-password').value;
      var errBox = $('login-error');
      errBox.classList.add('hidden');
      $('login-submit').disabled = true;
      try {
        var res = await apiFetch('/api/v1/auth/login', {
          method: 'POST',
          body: JSON.stringify({ password: pwd })
        });
        state.token = res.token || '';
        state.csrfToken = res.csrf_token || '';
        state.loginFails = 0;
        $('login-password').value = '';
        enterApp();
      } catch (err) {
        state.loginFails++;
        errBox.textContent = err.status === 429
          ? t('loginRateLimited')
          : t('loginFailedCount', { n: state.loginFails });
        errBox.classList.remove('hidden');
      } finally {
        $('login-submit').disabled = false;
      }
    });

    // Logout
    $('logout-btn').addEventListener('click', async function () {
      try {
        await apiFetch('/api/v1/auth/logout', { method: 'POST' });
      } catch (_) {}
      enterLogin();
    });

    // Topbar tabs
    $('main-tabs').addEventListener('click', function (e) {
      var btn = e.target.closest('[data-tab]');
      if (!btn) return;
      switchTab(btn.getAttribute('data-tab'));
    });

    // Deploy Popover
    $('status-capsule').addEventListener('click', function (e) {
      e.stopPropagation();
      var pop = $('deploy-popover');
      var opening = pop.classList.contains('hidden');
      pop.classList.toggle('hidden', !opening);
      this.setAttribute('aria-expanded', opening ? 'true' : 'false');
    });
    $('deploy-popover').addEventListener('click', function (e) { e.stopPropagation(); });
    document.addEventListener('click', closePopover);

    $('copy-ssh-btn').addEventListener('click', function () {
      copyText($('pop-ssh-cmd').textContent);
    });
    $('copy-caddy-btn').addEventListener('click', function () {
      copyText($('pop-caddy-cmd').textContent);
    });

    // Refresh
    $('refresh-btn').addEventListener('click', function () { refreshAll(false); });

    // Theme & Lang
    function toggleTheme() {
      state.theme = state.theme === 'dark' ? 'light' : 'dark';
      applyTheme();
    }
    function toggleLang() {
      state.lang = state.lang === 'zh' ? 'en' : 'zh';
      applyI18n();
    }
    $('theme-btn').addEventListener('click', toggleTheme);
    $('login-theme-btn').addEventListener('click', toggleTheme);
    $('lang-btn').addEventListener('click', toggleLang);
    $('login-lang-btn').addEventListener('click', toggleLang);

    // Search & Filters
    $('key-search').addEventListener('input', function () {
      state.searchQuery = this.value;
      renderKeys();
    });
    $('status-filters').addEventListener('click', function (e) {
      var btn = e.target.closest('[data-filter]');
      if (!btn) return;
      state.filterStatus = btn.getAttribute('data-filter');
      var pills = document.querySelectorAll('[data-filter]');
      for (var i = 0; i < pills.length; i++) {
        pills[i].classList.toggle('active', pills[i] === btn);
      }
      renderKeys();
    });

    // Create / Edit Key
    $('create-key-btn').addEventListener('click', openCreateKeyModal);
    $('key-expiry').addEventListener('change', function () {
      $('custom-hours-field').classList.toggle('hidden', this.value !== 'custom');
    });

    $('key-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      var name = $('key-name').value.trim();
      var note = $('key-note').value.trim();
      var expChoice = $('key-expiry').value;
      var quotaGiB = Number($('key-quota').value) || 0;
      var quotaBytes = quotaGiB > 0 ? Math.round(quotaGiB * 1024 * 1024 * 1024) : 0;
      var maxConns = Math.max(0, Math.floor(Number($('key-max-conns').value) || 0));

      $('key-submit').disabled = true;
      try {
        if (state.editingKeyId) {
          var patchBody = {
            name: name,
            note: note,
            quota_bytes: quotaBytes,
            traffic_limit_bytes: quotaBytes,
            max_conns: maxConns,
            reset_traffic: $('key-reset-traffic').checked
          };
          if (expChoice !== 'keep') {
            patchBody.expires_in_hours = expChoice === 'custom'
              ? (Number($('key-custom-hours').value) || 0)
              : (Number(expChoice) || 0);
          }
          await apiFetch('/api/v1/keys/' + encodeURIComponent(state.editingKeyId), {
            method: 'PATCH',
            body: JSON.stringify(patchBody)
          });
          delete state.uriCache[state.editingKeyId];
          closeModal('key-modal');
          showToast(t('savedToast', { name: name }), 'success');
          refreshAll(true);
        } else {
          var expiresInHours = expChoice === 'custom'
            ? (Number($('key-custom-hours').value) || 0)
            : (Number(expChoice) || 0);
          var res = await apiFetch('/api/v1/keys', {
            method: 'POST',
            body: JSON.stringify({
              name: name,
              note: note,
              secret: $('key-secret').value,
              expires_in_hours: expiresInHours,
              traffic_limit_bytes: quotaBytes,
              quota_bytes: quotaBytes,
              max_conns: maxConns
            })
          });
          closeModal('key-modal');
          await refreshAll(true);
          if (res && res.key && res.key.id) {
            openExportModal(res.key.id, res.key.name);
          }
        }
      } catch (err) {
        showToast(err.message, 'error');
      } finally {
        $('key-submit').disabled = false;
      }
    });

    // Import legacy :8443
    $('import-legacy-btn').addEventListener('click', async function () {
      try {
        var res = await apiFetch('/api/v1/keys/import-legacy', {
          method: 'POST',
          body: JSON.stringify({ name: 'legacy-default' })
        });
        var name = (res && res.key && res.key.name) || 'legacy-default';
        showToast(res.imported ? t('importCreated', { name: name }) : t('importExists', { name: name }), 'success');
        refreshAll(true);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    // Export modal controls
    document.querySelectorAll('[data-export-tab]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.exportTab = btn.getAttribute('data-export-tab');
        renderExportTab();
      });
    });

    function scheduleExportRefetch() {
      if (state.exportFetchTimer) clearTimeout(state.exportFetchTimer);
      state.exportFetchTimer = setTimeout(refetchExportWithOverrides, 300);
    }
    $('export-host').addEventListener('input', scheduleExportRefetch);
    $('export-sni').addEventListener('input', scheduleExportRefetch);

    function copyModalDirectURI() {
      var uri = (state.exportData && state.exportData.uri) || '';
      if (!uri) return;
      copyText(uri, t('copiedUri'), function () {
        flashIconCopied($('export-uri-copy-btn'), 'copy');
      });
    }
    $('export-uri-copy-btn').addEventListener('click', copyModalDirectURI);
    $('export-uri-text').addEventListener('click', copyModalDirectURI);

    $('export-copy-btn').addEventListener('click', function () {
      copyText(currentExportContent(), t('copiedConfig'));
    });
    $('export-download-btn').addEventListener('click', downloadCurrentExport);

    // Change Admin Password Modal
    $('password-btn').addEventListener('click', function () {
      $('password-form').reset();
      $('pwd-error').classList.add('hidden');
      openModal('password-modal');
      $('pwd-current').focus();
    });

    $('password-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      var cur = $('pwd-current').value;
      var nw = $('pwd-new').value;
      var cfm = $('pwd-confirm').value;
      var errBox = $('pwd-error');
      errBox.classList.add('hidden');

      if (nw.length < 12) {
        errBox.textContent = t('pwdTooShort');
        errBox.classList.remove('hidden');
        return;
      }
      if (nw !== cfm) {
        errBox.textContent = t('pwdMismatch');
        errBox.classList.remove('hidden');
        return;
      }

      $('pwd-submit').disabled = true;
      try {
        var res = await apiFetch('/api/v1/auth/password', {
          method: 'POST',
          body: JSON.stringify({ current_password: cur, new_password: nw })
        });
        if (res && res.token) state.token = res.token;
        if (res && res.csrf_token) state.csrfToken = res.csrf_token;
        closeModal('password-modal');
        showToast(t('pwdUpdated'), 'success');
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      } finally {
        $('pwd-submit').disabled = false;
      }
    });

    // Confirm Modal
    $('confirm-modal-ok').addEventListener('click', async function () {
      var cb = state.confirmCallback;
      state.confirmCallback = null;
      closeModal('confirm-modal');
      if (cb) await cb();
    });

    // Close modals
    document.querySelectorAll('[data-close-modal]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        closeModal(btn.getAttribute('data-close-modal'));
      });
    });
    document.querySelectorAll('.modal-backdrop').forEach(function (bd) {
      bd.addEventListener('click', function (e) {
        if (e.target === bd) bd.classList.add('hidden');
      });
    });

    // Global Keyboard Shortcuts (/, N, Escape)
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        if (hasOpenModal()) {
          closeAllModals();
        } else {
          closePopover();
        }
        return;
      }
      if ($('app-view').classList.contains('hidden') || hasOpenModal()) return;
      var tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : '';
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.metaKey || e.ctrlKey || e.altKey) {
        return;
      }
      if (e.key === '/') {
        e.preventDefault();
        if (state.activeTab !== 'keys') switchTab('keys');
        $('key-search').focus();
      } else if (e.key === 'n' || e.key === 'N') {
        e.preventDefault();
        openCreateKeyModal();
      }
    });
  }

  async function init() {
    applyI18n();
    bindEvents();
    try {
      var me = await apiFetch('/api/v1/auth/me');
      if (me && me.authenticated) {
        state.csrfToken = me.csrf_token || '';
        if (me.token) state.token = me.token;
        enterApp();
        return;
      }
    } catch (_) {}
    enterLogin();
  }

  init();
})();
