// الدخول بـ QR: الكمبيوتر يعرض الرمز ويراقب موافقة الموبايل
(function () {
  'use strict';
  var startBtn = document.getElementById('qr-start');
  if (!startBtn) { return; }
  var panel = document.getElementById('qr-panel');
  var box = document.getElementById('qr-box');
  var num = document.getElementById('qr-num');
  var statusEl = document.getElementById('qr-status');
  var timerEl = document.getElementById('qr-timer');
  var cancelBtn = document.getElementById('qr-cancel');
  var pollTimer = null, tickTimer = null, secret = null, deadline = 0, busy = false;

  function post(url, body) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': window.csrfToken() },
      body: JSON.stringify(body || {})
    }).then(function (r) { return r.json().catch(function () { return {}; }); });
  }
  function stop() {
    clearInterval(pollTimer); clearInterval(tickTimer);
    pollTimer = tickTimer = null; secret = null; busy = false;
  }
  function end(msg) {
    stop();
    box.textContent = ''; num.textContent = '';
    timerEl.textContent = '';
    statusEl.textContent = msg;
    startBtn.classList.remove('hidden');
    startBtn.disabled = false;
  }
  function render(svg) {
    box.textContent = '';
    var doc = new DOMParser().parseFromString(svg, 'image/svg+xml');
    var node = doc.documentElement;
    if (node && node.nodeName.toLowerCase() === 'svg') {
      var w = parseFloat(node.getAttribute('width')) || 246, h = parseFloat(node.getAttribute('height')) || 246;
      node.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
      node.removeAttribute('width'); node.removeAttribute('height');
      box.appendChild(document.importNode(node, true));
    }
  }
  function tick() {
    var left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
    timerEl.textContent = Math.floor(left / 60) + ':' + (left % 60 < 10 ? '0' : '') + (left % 60);
    if (left <= 0) { end(startBtn.getAttribute('data-msg-expired')); }
  }
  function poll() {
    if (!secret || busy) { return; }
    busy = true;
    post('/qr/poll', { poll_secret: secret }).then(function (res) {
      busy = false;
      if (!secret) { return; }
      if (res.status === 'ok') { stop(); window.location.href = res.redirect; }
      else if (res.status === 'denied') { end(startBtn.getAttribute('data-msg-denied')); }
      else if (res.status === 'expired') { end(startBtn.getAttribute('data-msg-expired')); }
    }).catch(function () { busy = false; });
  }

  function start() {
    startBtn.disabled = true;
    post('/qr/start').then(function (res) {
      if (!res.ok) { throw new Error('fail'); }
      secret = res.poll_secret;
      render(res.svg);
      num.textContent = res.code;
      statusEl.textContent = 'بانتظار الموبايل...';
      deadline = Date.now() + res.expires_in * 1000;
      panel.classList.remove('hidden');
      startBtn.classList.add('hidden');
      tick();
      tickTimer = setInterval(tick, 1000);
      pollTimer = setInterval(poll, 2000);
    }).catch(function () {
      startBtn.disabled = false;
      statusEl.textContent = startBtn.getAttribute('data-msg-fail');
      panel.classList.remove('hidden');
    });
  }
  startBtn.addEventListener('click', start);
  cancelBtn.addEventListener('click', function () { stop(); panel.classList.add('hidden'); startBtn.classList.remove('hidden'); startBtn.disabled = false; });
})();
