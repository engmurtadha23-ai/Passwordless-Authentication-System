// مقياس قوة كلمة المرور (يُربط بأي حقل فيه data-strength-for)
(function () {
  'use strict';

  var COMMON = ['password', '12345678', '123456789', 'qwerty', 'qwertyui', 'iloveyou', 'admin123',
    'letmein', 'welcome', 'abc12345', 'password1', '11111111', '00000000', 'iraq1234', 'baghdad'];

  function score(pw) {
    if (!pw) return { level: -1, text: '' };
    var s = 0;
    if (pw.length >= 8) s++;
    if (pw.length >= 12) s++;
    if (pw.length >= 16) s++;
    var classes = 0;
    if (/[a-z]/.test(pw)) classes++;
    if (/[A-Z]/.test(pw)) classes++;
    if (/[0-9]/.test(pw)) classes++;
    if (/[^A-Za-z0-9]/.test(pw)) classes++;
    if (classes >= 3) s++;
    if (classes === 4 && pw.length >= 12) s++;
    if (/^(.)\1+$/.test(pw) || /(.)\1{3,}/.test(pw)) s -= 1;
    var low = pw.toLowerCase();
    if (COMMON.some(function (c) { return low.indexOf(c) !== -1; })) s = Math.min(s, 1);
    if (pw.length < 8) s = Math.min(s, 1);
    s = Math.max(0, Math.min(4, s - (s > 0 ? 1 : 0) + (s >= 5 ? 1 : 0)));
    var names = ['ضعيفة جداً', 'ضعيفة', 'متوسطة', 'قوية', 'قوية جداً'];
    return { level: s, text: names[s] };
  }

  window.passwordStrength = score;

  document.querySelectorAll('[data-strength-for]').forEach(function (input) {
    var bar = document.getElementById(input.getAttribute('data-strength-for'));
    var label = document.getElementById(input.getAttribute('data-strength-for') + '-label');
    function update() {
      var r = score(input.value);
      if (bar) bar.className = r.level >= 0 ? 's' + r.level : '';
      if (label && r.level >= 0) label.textContent = 'قوة كلمة المرور: ' + r.text;
      if (label && r.level < 0) label.textContent = input.id === 'password' && !document.getElementById('gen-btn') ? '8 أحرف على الأقل' : '';
    }
    input.addEventListener('input', update);
    update();
  });
})();
