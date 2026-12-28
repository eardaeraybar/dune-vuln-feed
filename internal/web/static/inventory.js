// Inventory page: live filter of the listed items, file name and drag state
// on the drop zone.
(function () {
  "use strict";
  var filter = document.getElementById("inv-filter");
  var table = document.getElementById("inv-table");
  var none = document.getElementById("inv-none");
  if (filter && table) {
    var rows = Array.prototype.slice.call(table.querySelectorAll("tbody tr[data-q]"));
    filter.addEventListener("input", function () {
      var q = filter.value.trim().toLowerCase();
      var shown = 0;
      rows.forEach(function (r) {
        var hit = !q || r.getAttribute("data-q").indexOf(q) >= 0;
        r.hidden = !hit;
        if (hit) shown++;
      });
      if (none) none.hidden = shown > 0 || rows.length === 0;
    });
  }
  var file = document.getElementById("inv-file");
  var label = document.getElementById("inv-file-name");
  if (file && label) {
    var zone = file.closest(".dropzone");
    file.addEventListener("change", function () {
      label.textContent = file.files.length ? file.files[0].name : "Choose a file or drop it here";
      zone.classList.toggle("has-file", file.files.length > 0);
    });
    ["dragenter", "dragover"].forEach(function (t) {
      zone.addEventListener(t, function () { zone.classList.add("drag"); });
    });
    ["dragleave", "drop"].forEach(function (t) {
      zone.addEventListener(t, function () { zone.classList.remove("drag"); });
    });
  }
})();
