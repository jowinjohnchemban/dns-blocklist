// Draws the analytics dashboard from stats.json (latest build) and history.json (rolling history).
// Every value is written with textContent / DOM calls, never innerHTML, so data cannot inject markup.
(function () {
  "use strict";

  var NS = "http://www.w3.org/2000/svg";
  var LIST_COLORS = { default: "c1", strict: "c2", ads: "c3", malware: "c4", trackers: "c5", analytics: "c6" };
  var ORDER = ["default", "strict", "ads", "malware", "trackers", "analytics"];

  function $(id) { return document.getElementById(id); }
  function fmt(n) { return Number(n).toLocaleString("en-US"); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function svg(tag, attrs) {
    var e = document.createElementNS(NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    return e;
  }
  function getJSON(url) {
    return fetch(url, { cache: "no-cache" }).then(function (r) {
      if (!r.ok) throw new Error(url + " HTTP " + r.status);
      return r.json();
    });
  }
  function human(bytes) {
    return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + " MB" : Math.round(bytes / 1024) + " KB";
  }

  // Horizontal bars: rows = [{label, value, segment?, note?}] where segment is a darker part of value.
  function bars(container, rows, colorClass) {
    container.textContent = "";
    var max = Math.max.apply(null, rows.map(function (r) { return r.value; }).concat([1]));
    rows.forEach(function (r) {
      var row = el("div", "bar-row");
      row.appendChild(el("span", "bar-label", r.label));
      var track = el("span", "bar-track");
      var fill = el("span", "bar-fill " + (r.cls || colorClass || "c1"));
      fill.style.width = (100 * r.value / max).toFixed(2) + "%";
      if (r.segment) {
        var inner = el("span", "bar-seg");
        inner.style.width = (100 * r.segment / r.value).toFixed(2) + "%";
        fill.appendChild(inner);
      }
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("span", "bar-value", fmt(r.value) + (r.note ? " " + r.note : "")));
      container.appendChild(row);
    });
  }

  function stackedBars(container, rows) {
    container.textContent = "";
    var max = Math.max.apply(null, rows.map(function (r) { return r.a + r.b; }).concat([1]));
    rows.forEach(function (r) {
      var row = el("div", "bar-row");
      row.appendChild(el("span", "bar-label", r.label));
      var track = el("span", "bar-track");
      var a = el("span", "bar-fill c1");
      a.style.width = (100 * r.a / max) + "%";
      var b = el("span", "bar-fill c3");
      b.style.width = (100 * r.b / max) + "%";
      track.style.display = "flex";
      track.append(a, b);
      row.appendChild(track);
      row.appendChild(el("span", "bar-value", fmt(r.a) + " + " + fmt(r.b)));
      container.appendChild(row);
    });
    var legend = el("p", "legend");
    legend.append(el("span", "sq c1"), " whole-domain ", el("span", "sq c3"), " exact");
    container.appendChild(legend);
  }

  // Line chart of entries per list across builds.
  function trend(container, note, builds) {
    container.textContent = "";
    if (builds.length < 2) {
      note.textContent = "History is still being collected: a trend appears after the second published build" +
        (builds.length === 1 ? " (1 build so far)." : ".");
      return;
    }
    var W = 640, H = 220, L = 52, R = 12, T = 12, B = 26;
    var keys = ORDER.filter(function (k) { return builds[0].lists[k]; });
    var all = [];
    builds.forEach(function (b) { keys.forEach(function (k) { if (b.lists[k]) all.push(b.lists[k].entries); }); });
    var lo = Math.min.apply(null, all), hi = Math.max.apply(null, all);
    var pad = (hi - lo) * 0.1 || hi * 0.1 || 1;
    lo = Math.max(0, lo - pad); hi += pad;
    function x(i) { return L + (W - L - R) * i / (builds.length - 1); }
    function y(v) { return T + (H - T - B) * (1 - (v - lo) / (hi - lo)); }

    var s = svg("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Entries per list over time" });
    for (var g = 0; g <= 4; g++) {
      var gv = lo + (hi - lo) * g / 4, gy = y(gv);
      s.appendChild(svg("line", { x1: L, x2: W - R, y1: gy, y2: gy, class: "grid" }));
      var t = svg("text", { x: L - 6, y: gy + 4, "text-anchor": "end", class: "axis" });
      t.textContent = Math.round(gv / 1000) + "k";
      s.appendChild(t);
    }
    [0, builds.length - 1].forEach(function (i) {
      var t = svg("text", { x: x(i), y: H - 6, "text-anchor": i === 0 ? "start" : "end", class: "axis" });
      t.textContent = builds[i].generated.slice(0, 10);
      s.appendChild(t);
    });
    keys.forEach(function (k) {
      var pts = builds.filter(function (b) { return b.lists[k]; }).map(function (b, i) {
        return x(i).toFixed(1) + "," + y(b.lists[k].entries).toFixed(1);
      });
      s.appendChild(svg("polyline", { points: pts.join(" "), class: "line " + LIST_COLORS[k], fill: "none" }));
    });
    container.appendChild(s);
    var legend = el("p", "legend");
    keys.forEach(function (k) { legend.append(el("span", "sq " + LIST_COLORS[k]), " " + k + "  "); });
    container.appendChild(legend);
    note.textContent = builds.length + " published builds.";
  }

  function render(stats, history) {
    var lists = stats.lists, v = stats.validation || {}, pop = v.popular || {};

    // Status line
    var ageH = Math.round((Date.now() - new Date(stats.generated).getTime()) / 36e5);
    $("built-line").textContent = "Latest published build " + stats.generated.replace("T", " ").replace("Z", " UTC") +
      " (" + (ageH < 48 ? ageH + " h ago" : Math.round(ageH / 24) + " days ago") + ")";
    $("gates-pill").textContent = "GATES · ALL PASSED";
    $("gates-pill").className = "pill ok";

    // KPIs
    function kpi(name, value) { var e = document.querySelector('[data-kpi="' + name + '"]'); if (e) e.textContent = value; }
    kpi("default", fmt(lists["default"].entries));
    kpi("strict", fmt(lists.strict.entries));
    kpi("sources", String(stats.sources.length));
    kpi("popular", pop.blocked !== undefined ? fmt(pop.blocked) : "n/a");
    var sub = document.querySelector('[data-kpi-sub="popular"]');
    if (sub && pop.checked) sub.textContent = "of " + fmt(pop.checked) + " popular names checked";
    kpi("suspects", pop.suspects !== undefined ? fmt(pop.suspects) : "n/a");
    kpi("resolvers", pop.resolvers ? String(pop.resolvers.length) : "n/a");

    // Composition
    bars($("composition"), ORDER.filter(function (k) { return lists[k]; }).map(function (k) {
      return { label: k, value: lists[k].entries, cls: LIST_COLORS[k] };
    }));

    // Sources
    bars($("sources"), stats.sources.slice().sort(function (a, b) {
      return (b.exact + b.domain_rules) - (a.exact + a.domain_rules);
    }).map(function (s) {
      return { label: s.name, value: s.exact + s.domain_rules, segment: s.unique, note: s.unique !== undefined ? "(" + fmt(s.unique) + " unique)" : "" };
    }), "c1");

    // Rule types
    stackedBars($("ruletypes"), ORDER.filter(function (k) { return lists[k]; }).map(function (k) {
      return { label: k, a: lists[k].domain_rules, b: lists[k].exact_entries };
    }));

    // TLDs
    var select = $("tld-list");
    select.textContent = "";
    ORDER.filter(function (k) { return lists[k] && lists[k].top_tlds; }).forEach(function (k) {
      var o = el("option", "", k); o.value = k; select.appendChild(o);
    });
    function drawTlds() {
      var l = lists[select.value];
      bars($("tlds"), (l && l.top_tlds || []).map(function (t) { return { label: "." + t.tld, value: t.count }; }), "c4");
    }
    select.value = lists.malware && lists.malware.top_tlds ? "malware" : select.value;
    select.addEventListener("change", drawTlds);
    drawTlds();

    // Gates table
    var rows = [
      ["Protected names never blocked", "pass"],
      ["No source shrank sharply", "pass"],
      ["Public suffixes dropped", (v.public_suffixes_dropped || []).length ? (v.public_suffixes_dropped.join(", ")) : "none needed"],
      ["Popular names blocked / reviewed", pop.blocked !== undefined ? fmt(pop.blocked) + " / " + fmt(pop.reviewed) : "n/a"],
      ["Names checked with second opinions", pop.oracle_checked !== undefined ? fmt(pop.oracle_checked) : "n/a"],
      ["Review suspects", pop.suspects !== undefined ? fmt(pop.suspects) : "n/a"],
      ["Resolvers used", pop.resolvers && pop.resolvers.length ? pop.resolvers.join(", ") : "none"],
      ["Output parses back to the checked rules", "pass"]
    ];
    var tbody = $("gates").querySelector("tbody");
    tbody.textContent = "";
    rows.forEach(function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", "", r[0]));
      var td = el("td", r[1] === "pass" ? "okcell" : "", r[1] === "pass" ? "PASS" : r[1]);
      tr.appendChild(td);
      tbody.appendChild(tr);
    });

    // Files
    var fbody = $("files").querySelector("tbody");
    fbody.textContent = "";
    ORDER.filter(function (k) { return lists[k]; }).forEach(function (k) {
      var tr = el("tr");
      tr.appendChild(el("td", "", k));
      tr.appendChild(el("td", "num", fmt(lists[k].entries)));
      ["adblock", "rpz", "hosts", "domains", "csv"].forEach(function (f) {
        tr.appendChild(el("td", "num", lists[k].formats[f] ? human(lists[k].formats[f].size_bytes) : "–"));
      });
      fbody.appendChild(tr);
    });

    trend($("trend"), $("trend-note"), history.builds || []);
    pipeline(history.runs || []);
  }

  function pipeline(runs) {
    var box = $("runs"), pill = $("pipeline-pill");
    box.textContent = "";
    if (!runs.length) {
      $("runs-note").textContent = "No run history yet.";
      pill.textContent = "PIPELINE · NO DATA";
      return;
    }
    var finished = runs.filter(function (r) { return r.result === "success" || r.result === "failure"; });
    var ok = finished.filter(function (r) { return r.result === "success"; }).length;
    runs.forEach(function (r) {
      var cls = r.result === "success" ? "ok" : r.result === "failure" ? "bad" : "other";
      var sq = el("span", "sq " + cls);
      sq.title = r.at.slice(0, 16).replace("T", " ") + " · " + r.result + " · " + r.event;
      box.appendChild(sq);
    });
    var rate = finished.length ? Math.round(100 * ok / finished.length) : 0;
    $("runs-note").textContent = ok + " of " + finished.length + " recent runs succeeded (" + rate + "%). " +
      "A failed run publishes nothing; it is a gate or a source doing its job.";
    var last = finished[finished.length - 1];
    var healthy = last && last.result === "success";
    pill.textContent = "PIPELINE · " + (healthy ? "HEALTHY" : "LAST RUN FAILED");
    pill.className = "pill " + (healthy ? "ok" : "bad");
  }

  Promise.all([
    getJSON("stats.json"),
    getJSON("history.json").catch(function () { return { builds: [], runs: [] }; })
  ]).then(function (r) { render(r[0], r[1]); }).catch(function () {
    $("built-line").textContent = "No published build yet, or the data is unavailable. Check back after the next build.";
  });
})();
