/* 自研面板扩展补丁（不修改原版业务组件逻辑）：
   - 拦截 Token 头用于扩展接口调用；
   - 隧道新增/编辑抽屉底部保留「流量配额限制」「客户端限速」「客户端最大连接数」扩展输入项；
   - 隧道列表 p2p/secret 行提供「接入提示」浮层与一键复制访问端命令模板。 */
(function () {
  if (window.__ownTunnelPatchInstalled) return;
  window.__ownTunnelPatchInstalled = true;
  window.__ownToken = '';
  window.__ownTunFields = null;

  var origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.setRequestHeader = function (k, v) {
    try {
      if (String(k).toLowerCase() === 'token' && v) window.__ownToken = String(v);
    } catch (e) {}
    return origSetHeader.apply(this, arguments);
  };

  function postSetLimit(id, rate, maxc) {
    try {
      var x = new XMLHttpRequest();
      x.open('POST', '/api/client/setlimit', true);
      x.setRequestHeader('Content-Type', 'application/json');
      if (window.__ownToken) x.setRequestHeader('Token', window.__ownToken);
      x.send(JSON.stringify({ Id: Number(id), RateLimit: Number(rate || 0), MaxConn: Number(maxc || 0) }));
    } catch (e) {}
  }

  var origOpen = XMLHttpRequest.prototype.open;
  var origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method, url) {
    this.__ownM = String(method || '').toUpperCase();
    this.__ownU = String(url || '');
    return origOpen.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function (body) {
    try {
      var u = this.__ownU || '';
      if (this.__ownM === 'POST' && (u.indexOf('/api/tunnel/add') >= 0 || u.indexOf('/api/tunnel/edit') >= 0)) {
        var o = JSON.parse(body || '{}');
        var f = window.__ownTunFields || {};
        if (f.flowSet) o.FlowLimit = Number(f.FlowLimit || 0);
        var rate = Number(f.ClientRateLimit || 0);
        var mc = Number(f.ClientMaxConn || 0);
        var cid = Number(o.ClientId || 0);
        body = JSON.stringify(o);
        if (cid > 0 && (rate > 0 || mc > 0)) {
          (function (c_id, r, m) { setTimeout(function () { postSetLimit(c_id, r, m); }, 800); })(cid, rate, mc);
        }
      }
    } catch (e) {}
    return origSend.apply(this, arguments);
  };

  var origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function (input, init) {
      try {
        var u = typeof input === 'string' ? input : (input && input.url) || '';
        if (init && init.headers && init.headers.Token) window.__ownToken = String(init.headers.Token);
        if (init && String(init.method || '').toUpperCase() === 'POST' &&
            (u.indexOf('/api/tunnel/add') >= 0 || u.indexOf('/api/tunnel/edit') >= 0) && init.body) {
          var o = JSON.parse(init.body);
          var f = window.__ownTunFields || {};
          if (f.flowSet) o.FlowLimit = Number(f.FlowLimit || 0);
          init = Object.assign({}, init, { body: JSON.stringify(o) });
        }
      } catch (e) {}
      return origFetch.call(this, input, init);
    };
  }

  function isTunnelModal(m) {
    var t = m.innerText || '';
    return t.indexOf('socks5') >= 0 || t.indexOf('Socks5') >= 0 || t.indexOf('目标') >= 0 || t.indexOf('隧道代理') >= 0;
  }

  function makeRow(labelText, placeholder, val, onChange) {
    var wrap = document.createElement('div');
    wrap.style.cssText = 'display:flex;align-items:center;margin:10px 16px;clear:both;';
    var lb = document.createElement('span');
    lb.textContent = labelText;
    lb.style.cssText = 'width:170px;color:inherit;opacity:0.85;font-size:13px;flex-shrink:0;';
    var input = document.createElement('input');
    input.className = 'ant-input';
    input.type = 'number';
    input.placeholder = placeholder;
    input.value = val;
    input.style.cssText = 'flex:1;height:32px;border:1px solid #d9d9d9;border-radius:4px;padding:0 8px;';
    input.addEventListener('input', function () { onChange(Number(input.value || 0)); });
    wrap.appendChild(lb);
    wrap.appendChild(input);
    return wrap;
  }

  function scanModals() {
    try {
      var modals = document.querySelectorAll('.ant-modal, .ant-drawer');
      modals.forEach(function (m) {
        if (m.classList.contains('ant-drawer')) {
          var now = m.classList.contains('ant-drawer-open') ? '1' : '0';
          if (now !== (m.getAttribute('data-own-was-open') || '0')) {
            m.setAttribute('data-own-was-open', now);
            if (now === '1') window.__ownTunFields = { FlowLimit: 0, ClientRateLimit: 0, ClientMaxConn: 0, flowSet: false };
          }
        }
        if (!isTunnelModal(m)) return;
        if (m.querySelector('[data-own-tunnel-ext="1"]')) return;
        var body = m.querySelector('.ant-modal-body') || m.querySelector('.ant-drawer-body');
        if (!body) return;
        window.__ownTunFields = { FlowLimit: 0, ClientRateLimit: 0, ClientMaxConn: 0, flowSet: false };
        var box = document.createElement('div');
        box.setAttribute('data-own-tunnel-ext', '1');
        box.style.cssText = 'border-top:1px dashed #e8e8e8;margin-top:10px;padding-top:6px;width:100%;';
        box.appendChild(makeRow('流量配额限制(字节,0不限)', '0 表示不限', '0', function (v) { window.__ownTunFields.FlowLimit = v; window.__ownTunFields.flowSet = true; }));
        box.appendChild(makeRow('客户端限速(KB/s,0不限)', '0 表示不限', '0', function (v) { window.__ownTunFields.ClientRateLimit = v; }));
        box.appendChild(makeRow('客户端最大连接数(0不限)', '0 表示不限', '0', function (v) { window.__ownTunFields.ClientMaxConn = v; }));
        body.appendChild(box);
      });
    } catch (e) {}
  }

  function closeCmdModal() {
    var old = document.querySelector('[data-own-cmd-modal]');
    if (old && old.parentNode) old.parentNode.removeChild(old);
  }

  function showCmdModal(mode) {
    closeCmdModal();
    var host = location.hostname || '192.168.5.130';
    var text;
    if (mode === 'p2p') {
      text = '1. 在你本机（访问端）运行 npc 访问端工具：\n' +
             './npc -server=' + host + ':<tcp监听器端口> -vkey=<该tcp监听器的Vkey> -type=tcp -local_type=p2p -password=<隧道密码> -target=<目标IP:端口> -local_port=2000\n\n' +
             '2. 运行后访问你本机的 127.0.0.1:2000，流量会优先通过 UDP 打洞直连被控内网目标（打洞失败自动回退服务端中转）。\n\n' +
             '3. 前提：服务端已配置 p2p_ip / p2p_port 开启协调器（当前 8083 已常驻开启 UDP 26000–26002）。';
    } else {
      text = '私密隧道（secret）访问方式：\n' +
             '使用支持 sert 协议的访问端在加密握手后发送 sert + MD5(密码) 连接 tcp 监听器（' + host + ':<tcp监听器端口>），服务端将把连接转发到该隧道的目标地址。';
    }
    var mask = document.createElement('div');
    mask.setAttribute('data-own-cmd-modal', '1');
    mask.style.cssText = 'position:fixed;left:0;top:0;right:0;bottom:0;background:rgba(0,0,0,0.45);z-index:99999;display:flex;align-items:center;justify-content:center;';
    var panel = document.createElement('div');
    panel.style.cssText = 'background:#fff;color:#222;border-radius:8px;padding:20px 24px;width:720px;max-width:90vw;box-shadow:0 6px 24px rgba(0,0,0,0.2);';
    var title = document.createElement('div');
    title.textContent = (mode === 'p2p' ? 'P2P打洞隧道' : '私密隧道') + ' 接入说明';
    title.style.cssText = 'font-size:16px;font-weight:600;margin-bottom:12px;';
    var pre = document.createElement('pre');
    pre.textContent = text;
    pre.style.cssText = 'white-space:pre-wrap;background:#f6f8fa;padding:12px;border-radius:6px;font-size:12.5px;line-height:1.6;user-select:text;';
    var btnRow = document.createElement('div');
    btnRow.style.cssText = 'text-align:right;margin-top:12px;';
    var cp = document.createElement('button');
    cp.textContent = '复制命令模板';
    cp.style.cssText = 'margin-right:10px;padding:5px 14px;border:1px solid #1890ff;background:#1890ff;color:#fff;border-radius:4px;cursor:pointer;';
    cp.addEventListener('click', function () {
      try {
        var cmd = './npc -server=' + host + ':<tcp监听器端口> -vkey=<监听器Vkey> -type=tcp -local_type=p2p -password=<隧道密码> -target=<目标IP:端口> -local_port=2000';
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(cmd);
        cp.textContent = '已复制模板';
      } catch (e) {}
    });
    var cl = document.createElement('button');
    cl.textContent = '关闭';
    cl.style.cssText = 'padding:5px 14px;border:1px solid #d9d9d9;background:#fff;color:#333;border-radius:4px;cursor:pointer;';
    cl.addEventListener('click', closeCmdModal);
    btnRow.appendChild(cp);
    btnRow.appendChild(cl);
    panel.appendChild(title); panel.appendChild(pre); panel.appendChild(btnRow);
    mask.appendChild(panel);
    mask.addEventListener('click', function (ev) { if (ev.target === mask) closeCmdModal(); });
    document.body.appendChild(mask);
  }

  function scanTunnelRows() {
    try {
      var tds = document.querySelectorAll('td');
      tds.forEach(function (td) {
        var mode = (td.innerText || '').trim().toLowerCase();
        if (mode !== 'p2p' && mode !== 'secret') return;
        var tr = td.parentElement;
        if (!tr || tr.querySelector('[data-own-p2p-cmd]')) return;
        var lastTd = tr.querySelector('td:last-child');
        var btn = document.createElement('a');
        btn.setAttribute('data-own-p2p-cmd', '1');
        btn.textContent = '接入提示';
        btn.style.cssText = 'cursor:pointer;color:#1890ff;margin-left:8px;font-size:12px;white-space:nowrap;';
        btn.addEventListener('click', function (ev) { ev.preventDefault(); ev.stopPropagation(); showCmdModal(mode); });
        (lastTd || tr).appendChild(btn);
      });
    } catch (e) {}
  }

  function scheduleScan() {
    if (window.__ownScanScheduled) return;
    window.__ownScanScheduled = true;
    var raf = window.requestAnimationFrame || function (cb) { return setTimeout(cb, 16); };
    raf(function () { window.__ownScanScheduled = false; scanModals(); scanTunnelRows(); });
  }
  function startWatch() {
    scanModals();
    scanTunnelRows();
    try {
      var mo = new MutationObserver(function (muts) {
        for (var i = 0; i < muts.length; i++) {
          if ((muts[i].addedNodes && muts[i].addedNodes.length) || muts[i].type === 'attributes') { scheduleScan(); return; }
        }
      });
      mo.observe(document.documentElement || document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['class'] });
    } catch (e) {}
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', startWatch);
  } else {
    startWatch();
  }
})();
