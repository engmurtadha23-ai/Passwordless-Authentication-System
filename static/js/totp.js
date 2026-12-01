// عرض رموز TOTP: نطلب الرمز من السيرفر ونحدّثه عند انتهاء الفترة
(function () {
  'use strict';
  var items = Array.prototype.slice.call(document.querySelectorAll('.totp-item'));

  function group(code) { return code.length === 6 ? code.slice(0, 3) + ' ' + code.slice(3) : code; }

  function refresh(el) {
    window.postJSON(el.dataset.url).then(function (r) {
      if (!r.ok) { el.querySelector('.totp-code').textContent = 'خطأ'; return; }
      el.dataset.code = r.code;
      el.dataset.remaining = r.remaining;
      el.dataset.period = r.period;
      el.querySelector('.totp-code').textContent = group(r.code);
      paint(el);
    });
  }

  function paint(el) {
    var rem = parseInt(el.dataset.remaining, 10), per = parseInt(el.dataset.period, 10) || 30;
    var bar = el.querySelector('.totp-bar');
    bar.style.width = Math.max(0, rem / per * 100) + '%';
    bar.style.background = rem <= 5 ? '#dc2626' : '#2563eb';
  }

  items.forEach(function (el) {
    refresh(el);
    el.querySelector('[data-copy]').addEventListener('click', function (e) {
      var code = el.dataset.code;
      if (code && navigator.clipboard) navigator.clipboard.writeText(code);
      e.target.textContent = 'تم';
      setTimeout(function () { e.target.textContent = 'نسخ'; }, 1200);
    });
  });

  setInterval(function () {
    items.forEach(function (el) {
      if (!el.dataset.remaining) return;
      var rem = parseInt(el.dataset.remaining, 10) - 1;
      el.dataset.remaining = rem;
      if (rem <= 0) refresh(el); else paint(el);
    });
  }, 1000);
})();
