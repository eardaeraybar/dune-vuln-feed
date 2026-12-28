// Alert form: templates, channel-specific URL hints and a live summary.
// Progressive enhancement only: the form works the same without it.
(function () {
  "use strict";
  var form = document.getElementById("alert-form");
  if (!form) return;
  document.documentElement.classList.add("js");

  var presets = {
    exploited: { name: "Exploited in the wild", events: ["high_risk_added", "kev_added", "exploited_in_wild"] },
    critical: { name: "Critical with public exploit", min_cvss: "9", require_exploit: true, events: ["poc_published", "exp_published", "high_risk_added"] },
    edge: {
      name: "Edge devices",
      vendors: "paloaltonetworks, fortinet, citrix, ivanti, f5, cisco, sonicwall, juniper",
      events: ["high_risk_added", "kev_added", "exploited_in_wild", "exp_published"]
    }
  };

  function field(name) { return form.elements[name]; }
  function checked(name) {
    return Array.prototype.filter.call(form.querySelectorAll('input[name="' + name + '"]'), function (i) { return i.checked; });
  }
  function setRadio(name, value) {
    form.querySelectorAll('input[name="' + name + '"]').forEach(function (i) { i.checked = i.value === value; });
  }
  function labelOf(input) {
    var span = input.parentNode.querySelector("strong") || input.parentNode.querySelector("span");
    return span ? span.textContent.trim() : input.value;
  }

  form.querySelectorAll("[data-preset]").forEach(function (b) {
    b.addEventListener("click", function () {
      var p = presets[b.getAttribute("data-preset")];
      form.querySelectorAll("[data-preset]").forEach(function (x) { x.classList.toggle("on", x === b); });
      if (!field("name").value || form.dataset.presetName === field("name").value) {
        field("name").value = p.name;
        form.dataset.presetName = p.name;
      }
      field("vendors").value = p.vendors || "";
      setRadio("min_cvss", p.min_cvss || "");
      field("require_exploit").checked = !!p.require_exploit;
      form.querySelectorAll('input[name="event_types"]').forEach(function (i) { i.checked = p.events.indexOf(i.value) >= 0; });
      update();
    });
  });

  var target = document.getElementById("target");
  var hint = document.getElementById("target-hint");
  function channelHints() {
    var c = checked("channel")[0];
    if (!c) return;
    target.placeholder = target.getAttribute("data-" + c.value) || target.placeholder;
    hint.textContent = hint.getAttribute("data-" + c.value) || hint.textContent;
  }

  function list(name) {
    return field(name).value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
  }
  function set(id, text) { document.getElementById(id).textContent = text; }
  function update() {
    set("sum-name", field("name").value.trim() || "Untitled Alert");
    var watch = (field("inventory") && field("inventory").checked ? ["My inventory"] : []).concat(list("vendors"))
      .concat(list("products"))
      .concat(list("keywords").map(function (k) { return "\u201c" + k + "\u201d"; }));
    set("sum-watch", watch.length ? watch.join(", ") : "Every CVE");
    var cond = [];
    var cvss = checked("min_cvss")[0], epss = parseFloat(field("min_epss_pct").value);
    if (cvss && cvss.value) cond.push("CVSS " + labelOf(cvss));
    form.querySelectorAll("#epss-levels button").forEach(function (b) {
      var on = b.getAttribute("data-pct") === "" ? field("min_epss_pct").value === "" : parseFloat(b.getAttribute("data-pct")) === epss;
      b.classList.toggle("on", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    if (epss > 0) cond.push("EPSS \u2265 " + epss + "%");
    if (field("kev_only").checked) cond.push("in CISA KEV");
    if (field("require_exploit").checked) cond.push("public PoC or exploit");
    list("exclude").forEach(function (x) { cond.push("not \u201c" + x + "\u201d"); });
    set("sum-cond", cond.length ? cond.join(" · ") : "No extra conditions");
    var ev = checked("event_types");
    set("sum-events", ev.length ? ev.map(function (i) { return i.parentNode.textContent.trim(); }).join(", ") : "All except \u201cNew CVE\u201d");
    var ch = checked("channel")[0], fr = checked("frequency")[0];
    set("sum-send", (ch ? labelOf(ch) : "—") + " · " + (fr ? labelOf(fr).toLowerCase() : ""));
  }

  // EPSS levels are shortcuts for the percentage field, which is what is sent.
  form.querySelectorAll("#epss-levels button").forEach(function (b) {
    b.addEventListener("click", function () {
      field("min_epss_pct").value = b.getAttribute("data-pct");
      update();
    });
  });

  form.addEventListener("input", update);
  form.addEventListener("change", function (e) {
    if (e.target.name === "channel") channelHints();
    update();
  });
  channelHints();
  update();

  // Suggestions for the comma-separated vendor and product fields: the
  // datalist offers the typed prefix completed with known names.
  ["vendors", "products"].forEach(function (name) {
    var input = form.querySelector('input[name="' + name + '"]');
    var list = input && document.getElementById(input.getAttribute("list"));
    if (!list) return;
    var names = Array.prototype.map.call(list.options, function (o) { return o.value; });
    function suggest() {
      var parts = input.value.split(",");
      var term = parts.pop().trim().toLowerCase().replace(/ /g, "_");
      var head = parts.map(function (p) { return p.trim(); }).filter(Boolean);
      var prefix = head.length ? head.join(", ") + ", " : "";
      while (list.firstChild) list.removeChild(list.firstChild);
      if (!term) return;
      var starts = [], inside = [];
      for (var i = 0; i < names.length && starts.length < 20; i++) {
        var n = names[i];
        if (head.indexOf(n) >= 0) continue;
        if (n.indexOf(term) === 0) starts.push(n);
        else if (inside.length < 20 && n.indexOf(term) > 0) inside.push(n);
      }
      starts.concat(inside).slice(0, 20).forEach(function (n) {
        var o = document.createElement("option");
        o.value = prefix + n;
        list.appendChild(o);
      });
    }
    input.addEventListener("input", suggest);
    suggest();
  });
})();
