/* Vulnora UI layer. Runs next to main.js and keeps every element id it needs. */
(function () {
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  function setTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("vulnora-theme", t); } catch (e) {}
  }
  var saved = "dark";
  try { saved = localStorage.getItem("vulnora-theme") || "dark"; } catch (e) {}
  setTheme(saved);

  function countUp(el, to) {
    var start = null;
    function step(t) {
      start = start || t;
      var p = Math.min((t - start) / 1200, 1);
      el.textContent = Math.round(to * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  function boxes(sel, skipId) {
    return $$(sel + " input[type=checkbox]").filter(function (i) { return i.id !== skipId; }).length;
  }

  document.addEventListener("DOMContentLoaded", function () {
    // logos and favicon
    var fav = $("link[rel*=icon]");
    if (fav) fav.href = "/img/vulnora-mark.svg";
    $$("img[src*=owasp]").forEach(function (i) { i.src = "/img/vulnora-mark.svg"; });
    var rt = $("#rtlogo");
    if (rt) { rt.src = "/img/vulnora-banner.jpg"; rt.className += " blend"; }
    var brand = $(".navbar-brand");
    if (brand) brand.insertAdjacentHTML("afterbegin", '<img src="/img/vulnora-mark.svg" alt="">');

    // fix duplicate ids and wrong labels from the original form
    var dup = $$("[id=thread_per_host]");
    if (dup[1]) { dup[1].id = "parallel_host_scan"; }
    if (dup[0] && dup[0].previousElementSibling) dup[0].previousElementSibling.textContent = "Threads per host";
    if (dup[1] && dup[1].previousElementSibling) dup[1].previousElementSibling.textContent = "Parallel hosts";
    var to = $("#timeout");
    if (to && to.previousElementSibling) to.previousElementSibling.textContent = "Timeout (s)";

    // home page
    var home = $("#home");
    if (home) {
      var mods = boxes("#selected_modules", "all"), profs = boxes("#profiles", "all_profiles"), langs = $$("#languages option").length;
      var stats = [[mods, "scan modules"], [profs, "profiles"], [langs, "report languages"]]
        .filter(function (s) { return s[0] > 0; })
        .map(function (s) { return '<div class="stat"><b data-n="' + s[0] + '">0</b><span>' + s[1] + "</span></div>"; }).join("");
      home.innerHTML =
        '<section class="hero"><div><h1>Scan your own systems. Find the weak spots first.</h1>' +
        "<p>Vulnora maps open ports and subdomains, checks for known vulnerabilities and weak configurations, and turns the results into reports you can compare over time.</p>" +
        '<div class="hero-cta"><button class="btn btn-primary" data-go="new_scan_btn">Start a scan</button>' +
        '<button class="btn btn-default" data-go="tutorial_btn">Take the tour</button></div>' +
        '<div class="stats">' + stats + "</div></div>" +
        '<div class="hero-art"><img class="blend" src="/img/vulnora-logo.jpg" alt="Vulnora"></div></section>' +
        '<div class="feats">' +
        "<div class=\"feat\"><h4>Discover</h4><p>Port scans, subdomains, service and WAF detection.</p></div>" +
        "<div class=\"feat\"><h4>Check</h4><p>CVE checks, missing security headers, TLS and certificate problems.</p></div>" +
        "<div class=\"feat\"><h4>Test logins</h4><p>Password checks for FTP, SSH, SMB, SMTP and more. Use only where you have permission.</p></div>" +
        "<div class=\"feat\"><h4>Report</h4><p>HTML, JSON and CSV output, graphs, and side-by-side scan comparison.</p></div></div>" +
        '<p class="credit">Vulnora is built on <a href="https://github.com/OWASP/Nettacker" target="_blank" rel="noopener">OWASP Nettacker</a> (Apache-2.0). Scan only systems you own or have written permission to test.</p>';
      $$("[data-go]", home).forEach(function (b) {
        b.addEventListener("click", function () { var t = $("#" + b.getAttribute("data-go")); if (t) t.click(); });
      });
      $$("[data-n]", home).forEach(function (el) { countUp(el, +el.getAttribute("data-n")); });
    }

    // highlight the active section button
    var navBtns = $$(".navbar .btn");
    navBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        if (b.id === "tutorial_btn" || b.id === "logout_btn" || b.id === "send_session") return;
        navBtns.forEach(function (x) { x.classList.remove("is-active"); });
        b.classList.add("is-active");
      });
    });

    // theme toggle
    var tg = document.createElement("button");
    tg.className = "theme-toggle"; tg.title = "Switch dark/light theme"; tg.textContent = "\u25D0";
    tg.addEventListener("click", function () {
      setTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
    });
    document.body.appendChild(tg);
  });
})();

/* show how many profiles / scan methods are selected */
document.addEventListener("DOMContentLoaded", function () {
  [["#profiles", "all_profiles"], ["#selected_modules", "all"]].forEach(function (p) {
    var box = document.querySelector(p[0]);
    var group = box && box.closest(".form-group");
    var h = group && group.previousElementSibling;
    if (!h || h.tagName !== "H3") return;
    var badge = document.createElement("span");
    badge.className = "v-count";
    h.appendChild(badge);
    function update() {
      var n = Array.prototype.filter.call(box.querySelectorAll("input:checked"), function (i) { return i.id !== p[1]; }).length;
      badge.textContent = n ? n + " selected" : "";
    }
    ["change", "click"].forEach(function (ev) { box.addEventListener(ev, function () { setTimeout(update, 50); }); });
  });
});
