// "Show password": the option stays hidden without JS. Fields go back to
// hidden text before the form is sent.
(function () {
  "use strict";
  document.querySelectorAll("[data-show-password]").forEach(function (box) {
    var form = box.form, fields = form.querySelectorAll('input[type="password"]');
    function set(show) { fields.forEach(function (f) { f.type = show ? "text" : "password"; }); }
    box.checked = false;
    box.closest("label").hidden = false;
    box.addEventListener("change", function () { set(box.checked); });
    form.addEventListener("submit", function () { set(false); });
  });
})();
