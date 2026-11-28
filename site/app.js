// Progressive enhancement: copy buttons and live numbers from stats.json (copied next to the page at
// deploy time). The page is complete and readable without this script.
(function () {
  "use strict";

  document.querySelectorAll("button.copy").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = document.getElementById(btn.getAttribute("data-copy"));
      if (!target || !navigator.clipboard) return;
      navigator.clipboard.writeText(target.textContent.trim()).then(function () {
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = "Copy"; }, 1500);
      }, function () {});
    });
  });

  function text(el, value) { if (el) el.textContent = value; }
  function fmt(n) { return Number(n).toLocaleString("en-US"); }

  function ago(iso) {
    var hours = Math.round((Date.now() - new Date(iso).getTime()) / 36e5);
    if (hours < 1) return "less than an hour ago";
    if (hours < 48) return hours + " hours ago";
    return Math.round(hours / 24) + " days ago";
  }

  fetch("stats.json", { cache: "no-cache" })
    .then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    })
    .then(function (stats) {
      text(document.querySelector('[data-stat="default"]'), fmt(stats.lists["default"].entries));
      text(document.querySelector('[data-stat="strict"]'), fmt(stats.lists.strict.entries));
      text(document.querySelector('[data-stat="sources"]'), String(stats.sources.length));
      text(document.querySelector('[data-stat="built"]'), new Date(stats.generated).toISOString().slice(0, 10));
      text(document.getElementById("built-ago"), ago(stats.generated));

      Object.keys(stats.lists).forEach(function (key) {
        var el = document.querySelector('[data-key="' + key + '"] [data-entries]');
        text(el, fmt(stats.lists[key].entries));
      });

      // Built with textContent so nothing from the data is ever parsed as HTML.
      var body = document.getElementById("source-rows");
      body.textContent = "";
      stats.sources.forEach(function (s) {
        var tr = document.createElement("tr");
        var cat = document.createElement("td");
        cat.textContent = s.category;
        var name = document.createElement("td");
        var a = document.createElement("a");
        a.textContent = s.name;
        if (/^https:\/\//.test(s.home)) a.href = s.home;
        name.appendChild(a);
        var rules = document.createElement("td");
        rules.className = "num";
        rules.textContent = fmt(s.exact + s.domain_rules);
        var lic = document.createElement("td");
        lic.textContent = s.license;
        tr.append(cat, name, rules, lic);
        body.appendChild(tr);
      });
    })
    .catch(function () {
      var body = document.getElementById("source-rows");
      body.textContent = "";
      var tr = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = "Live numbers are not available right now. See ATTRIBUTION.md in the repository for the sources.";
      tr.appendChild(td);
      body.appendChild(tr);
    });
})();
