// Account menu: close on outside click and Escape. Without JS the
// <details> element still opens and closes on its own.
(function () {
  "use strict";
  var dd = document.querySelector("details.user-dd");
  if (!dd) return;
  document.addEventListener("click", function (e) {
    if (dd.open && !dd.contains(e.target)) dd.open = false;
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && dd.open) {
      dd.open = false;
      dd.querySelector("summary").focus();
    }
  });
})();

// List filters: on small screens the extra fields start folded unless a
// filter is applied, so results come first.
(function () {
  "use strict";
  if (!window.matchMedia || !window.matchMedia("(max-width: 720px)").matches) return;
  document.querySelectorAll("details.fb-more:not([data-active])").forEach(function (d) { d.open = false; });
})();
