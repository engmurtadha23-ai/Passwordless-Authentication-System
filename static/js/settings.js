(function () {
  var input = document.getElementById('avatar-input');
  if (!input) return;
  var pick = document.getElementById('avatar-pick');
  var save = document.getElementById('avatar-save');
  var preview = document.getElementById('avatar-preview');
  pick.addEventListener('click', function () { input.click(); });
  input.addEventListener('change', function () {
    var f = input.files && input.files[0];
    if (!f) return;
    preview.src = URL.createObjectURL(f);
    save.classList.remove('hidden');
  });
})();
