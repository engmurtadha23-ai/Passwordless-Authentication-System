// الوضع الليلي: يتبع إعداد الجهاز افتراضياً، ويحفظ اختيار المستخدم بالمتصفح
(function () {
  'use strict';
  var root = document.documentElement;

  function saved() { try { return localStorage.getItem('theme'); } catch (e) { return null; } }
  function system() {
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  function apply(t) {
    root.setAttribute('data-theme', t);
    var b = document.getElementById('theme-toggle');
    if (b) {
      b.textContent = t === 'dark' ? '\u2600' : '\u263E';
      b.setAttribute('title', t === 'dark' ? 'الوضع الفاتح' : 'الوضع الليلي');
    }
  }

  apply(saved() || system());

  document.addEventListener('DOMContentLoaded', function () {
    apply(root.getAttribute('data-theme'));
    var b = document.getElementById('theme-toggle');
    if (!b) return;
    b.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem('theme', next); } catch (e) { /* يتجاهل */ }
      apply(next);
    });
  });
})();
