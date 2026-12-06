// أدوات مشتركة لكل الصفحات
(function () {
  'use strict';

  window.csrfToken = function () {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.content : '';
  };

  window.postJSON = function (url) {
    return fetch(url, {
      method: 'POST',
      headers: { 'X-CSRFToken': window.csrfToken() },
      credentials: 'same-origin'
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        data._status = r.status;
        return data;
      });
    });
  };

  // زر الرجوع (مفيد بوضع التطبيق حيث ما يوجد زر رجوع بالمتصفح)
  var back = document.getElementById('back-btn');
  if (back) {
    if (window.history.length <= 1) back.classList.add('hidden');
    back.addEventListener('click', function () { window.history.back(); });
  }

  // القائمة الجانبية: تُفتح بزر ☰ وتُغلق بالضغط خارجها أو Esc أو اختيار صفحة
  var menuBtn = document.getElementById('menu-btn');
  var side = document.getElementById('side');
  if (menuBtn && side) {
    var setOpen = function (open) {
      document.body.classList.toggle('side-open', open);
      menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open) { var first = side.querySelector('.side-link'); if (first) first.focus(); } else if (document.activeElement && side.contains(document.activeElement)) { menuBtn.focus(); }
    };
    menuBtn.addEventListener('click', function () { setOpen(!document.body.classList.contains('side-open')); });
    document.getElementById('scrim').addEventListener('click', function () { setOpen(false); });
    document.getElementById('side-close').addEventListener('click', function () { setOpen(false); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') setOpen(false); });
    side.addEventListener('click', function (e) { if (e.target.closest('a')) setOpen(false); });
  }

  // تأكيد قبل إرسال نماذج الحذف
  document.addEventListener('submit', function (e) {
    var msg = e.target.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  // أزرار إظهار/إخفاء حقل كلمة المرور
  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-toggle-target]');
    if (!btn) return;
    var input = document.getElementById(btn.getAttribute('data-toggle-target'));
    if (!input) return;
    var show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.textContent = show ? 'إخفاء' : 'إظهار';
  });
  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
    navigator.serviceWorker.register('/sw.js').catch(function () {});
  }
})();
