// تفاعل صفحة الخزنة: بحث، تصنيف، عرض/نسخ كلمة المرور، فحص التسريب
(function () {
  'use strict';

  var HIDE_AFTER_MS = 15000;
  var CLIPBOARD_CLEAR_MS = 30000;
  var MASK = '••••••••••';

  // ---------- بحث وتصفية ----------
  var search = document.getElementById('search');
  var filter = document.getElementById('category-filter');
  var cards = Array.prototype.slice.call(document.querySelectorAll('.entry'));
  var noResults = document.getElementById('no-results');

  function applyFilter() {
    var q = (search.value || '').trim().toLowerCase();
    var cat = filter.value;
    var shown = 0;
    cards.forEach(function (c) {
      var ok = (!q || c.dataset.name.indexOf(q) !== -1 || c.dataset.user.indexOf(q) !== -1) &&
               (!cat || c.dataset.category === cat);
      c.classList.toggle('hidden', !ok);
      if (ok) shown++;
    });
    if (noResults) noResults.classList.toggle('hidden', shown > 0 || cards.length === 0);
  }
  if (search) search.addEventListener('input', applyFilter);
  if (filter) filter.addEventListener('change', applyFilter);

  // ---------- أدوات ----------
  function flash(btn, text) {
    var old = btn.dataset.label || btn.textContent;
    btn.dataset.label = old;
    btn.textContent = text;
    setTimeout(function () { btn.textContent = old; }, 1500);
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return Promise.reject(new Error('clipboard unavailable'));
  }

  function fetchPassword(id) {
    return window.postJSON('/reveal/' + id).then(function (d) {
      if (!d.password) throw new Error(d.error || 'failed');
      return d.password;
    });
  }

  // ---------- أزرار البطاقات ----------
  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-action]');
    if (!btn) return;
    var card = btn.closest('.entry');
    var id = card.dataset.id;
    var action = btn.dataset.action;

    if (action === 'copy-user') {
      copyText(btn.dataset.value).then(function () { flash(btn, 'تم'); });
    }

    if (action === 'reveal') {
      var span = card.querySelector('.pw-value');
      if (span.dataset.shown === '1') {
        span.textContent = MASK; span.dataset.shown = '0'; btn.textContent = 'عرض';
        return;
      }
      fetchPassword(id).then(function (pw) {
        span.textContent = pw; span.dataset.shown = '1'; btn.textContent = 'إخفاء';
        setTimeout(function () {
          if (span.dataset.shown === '1') {
            span.textContent = MASK; span.dataset.shown = '0'; btn.textContent = 'عرض';
          }
        }, HIDE_AFTER_MS);
      }).catch(function (err) { alert('تعذر عرض كلمة المرور: ' + err.message); });
    }

    if (action === 'copy-pass') {
      fetchPassword(id).then(function (pw) {
        return copyText(pw).then(function () {
          flash(btn, 'تم (تُمسح بعد 30ث)');
          setTimeout(function () { copyText(' ').catch(function () {}); }, CLIPBOARD_CLEAR_MS);
        });
      }).catch(function () { alert('تعذر النسخ.'); });
    }

    if (action === 'breach') {
      var box = card.querySelector('.breach');
      box.className = 'breach error';
      box.textContent = 'جاري الفحص...';
      btn.disabled = true;
      window.postJSON('/check-breach/' + id).then(function (d) {
        if (d.status === 'safe') {
          box.className = 'breach safe';
          box.textContent = 'كلمة المرور سليمة: ما ظهرت بأي تسريب معروف.';
        } else if (d.status === 'leaked') {
          box.className = 'breach leaked';
          box.textContent = 'تحذير! ظهرت هذي الكلمة ' + Number(d.count).toLocaleString('en-US') +
            ' مرة بتسريبات. غيّرها فوراً.';
        } else {
          box.className = 'breach error';
          box.textContent = d.message || d.error || 'تعذر الفحص.';
        }
      }).catch(function () {
        box.className = 'breach error';
        box.textContent = 'تعذر الاتصال بالخادم.';
      }).then(function () { btn.disabled = false; });
    }
  });
})();
