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
        '<p class="credit">Vulnora is a creation of Chintan Parmar & Krish Patel. Scan only systems you own or have written permission to test. <a href="/terms.html">Terms of Use</a></p>';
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

/* ===== accounts: sign in / sign up / my API key ===== */
(function () {
  function call(path, method, body) {
    return fetch(path, {
      method: method || "GET", credentials: "same-origin",
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { return { ok: r.ok, j: j }; });
    });
  }
  function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html) e.innerHTML = html; return e; }
  function q(sel, root) { return (root || document).querySelector(sel); }
  var modal = null;
  function close() { if (modal) { modal.remove(); modal = null; } }
  function open(title, body) {
    close();
    modal = el("div", "v-modal");
    var card = el("div", "v-card", '<button class="v-x" aria-label="Close">&times;</button><h3 class="v-title"></h3>');
    q(".v-title", card).textContent = title;
    card.appendChild(body); modal.appendChild(card);
    modal.addEventListener("click", function (e) { if (e.target === modal) close(); });
    q(".v-x", card).onclick = close;
    document.body.appendChild(modal);
  }
  function copyBtn(text) {
    var b = el("button", "btn btn-default", "Copy"); b.type = "button";
    b.onclick = function () { navigator.clipboard.writeText(text); b.textContent = "Copied"; };
    return b;
  }
  function keyBox(key) {
    var wrap = el("div", "v-new");
    var box = el("div", "v-key"); box.textContent = key;
    wrap.appendChild(box);
    wrap.appendChild(el("p", "v-warn", "Save this key now. It is shown only once, and we store only a scrambled copy."));
    wrap.appendChild(copyBtn(key));
    return wrap;
  }
  function addResend(email, errEl) {
    if (errEl.parentNode.querySelector(".v-resend")) return;
    var b = el("button", "btn btn-default v-resend", "Resend the email"); b.type = "button";
    b.style.marginBottom = "10px";
    b.onclick = function () {
      b.disabled = true;
      call("/account/resend", "POST", { email: email }).then(function (r) {
        b.textContent = r.ok ? "Sent. Check your inbox." : (r.j.msg || "Please try again later.");
      });
    };
    errEl.insertAdjacentElement("afterend", b);
  }
  function checkEmail(email) {
    var body = el("div");
    body.appendChild(el("p", "v-mut", "We sent a confirmation link to <b></b>. Open it to finish creating your account. The link works for 24 hours."));
    q("b", body).textContent = email;
    var again = el("button", "btn btn-default", "Resend the email"); again.type = "button";
    again.onclick = function () {
      again.disabled = true;
      call("/account/resend", "POST", { email: email }).then(function () { again.textContent = "Sent again"; });
    };
    body.appendChild(again);
    open("Check your email", body);
  }
  function welcome(key) {
    var body = el("div");
    body.appendChild(el("p", "v-mut", "Your account is ready and you are signed in. Here is your personal API key for scripts and tools:"));
    body.appendChild(keyBox(key));
    var go = el("button", "btn btn-primary", "Start scanning"); go.type = "button";
    go.style.cssText = "width:100%;margin-top:14px;padding:10px";
    go.onclick = function () { location.reload(); };
    body.appendChild(go);
    open("Your API key", body);
  }
  function authModal(mode) {
    var body = el("div");
    body.innerHTML =
      '<div class="v-tabs"><button type="button" data-m="in">Sign in</button><button type="button" data-m="up">Sign up</button></div>' +
      '<form class="v-form"><input type="email" name="email" placeholder="you@example.com" autocomplete="email" required>' +
      '<input type="password" name="password" placeholder="Password (min 8 characters)" minlength="8" required>' +
      '<label class="v-terms"><input type="checkbox" name="terms"> <span>I agree to the <a href="/terms.html" target="_blank" rel="noopener">Terms of Use</a></span></label>' +
      '<p class="v-err"></p><button type="submit" class="btn btn-primary v-go"></button></form>' +
      '<details class="v-adv"><summary>I already have an API key</summary>' +
      '<div class="v-row"><input class="v-keyin" placeholder="vln_..."><button type="button" class="btn btn-default v-usekey">Use key</button></div></details>';
    open("Welcome to Vulnora", body);
    var form = q("form", body), err = q(".v-err", body), go = q(".v-go", body);
    function setMode(m) {
      mode = m;
      Array.prototype.forEach.call(body.querySelectorAll("[data-m]"), function (b) { b.classList.toggle("on", b.getAttribute("data-m") === m); });
      go.textContent = m === "up" ? "Create account" : "Sign in";
      form.password.autocomplete = m === "up" ? "new-password" : "current-password";
      form.querySelector(".v-terms").style.display = m === "up" ? "" : "none";
      err.textContent = "";
    }
    Array.prototype.forEach.call(body.querySelectorAll("[data-m]"), function (b) { b.onclick = function () { setMode(b.getAttribute("data-m")); }; });
    setMode(mode);
    form.addEventListener("submit", function (e) {
      e.preventDefault(); err.textContent = ""; go.disabled = true;
      call("/account/" + (mode === "up" ? "register" : "login"), "POST", { email: form.email.value, password: form.password.value, accept_terms: form.terms.checked })
        .then(function (r) {
          go.disabled = false;
          if (!r.ok) {
            err.textContent = r.j.msg || "Something went wrong.";
            if (/confirm your email/i.test(err.textContent)) addResend(form.email.value, err);
            return;
          }
          if (r.j.verify_sent) checkEmail(form.email.value); else if (r.j.api_key) welcome(r.j.api_key); else location.reload();
        }).catch(function () { go.disabled = false; err.textContent = "Cannot reach the server."; });
    });
    q(".v-usekey", body).onclick = function () {
      var k = q(".v-keyin", body).value.trim();
      if (!k) return;
      call("/session/set?key=" + encodeURIComponent(k)).then(function (r) {
        if (r.ok) location.reload(); else err.textContent = "That API key is not valid.";
      });
    };
  }
  function keyPanel() {
    var body = el("div");
    open("My API Key", body);
    function draw() {
      call("/account/me").then(function (r) {
        if (!r.ok) { close(); return; }
        body.innerHTML = "";
        if (r.j.is_admin) { body.appendChild(el("p", "v-mut", "You are signed in with the admin key.")); return; }
        var who = el("p", "v-mut", "Signed in as <b></b>"); q("b", who).textContent = r.j.email; body.appendChild(who);
        var st = el("div", "v-key");
        st.textContent = r.j.has_key ? r.j.key_prefix + "..." + "  (created " + new Date(r.j.key_created_at).toLocaleDateString() + ")" : "You have no active key.";
        body.appendChild(st);
        var row = el("div", "v-row");
        var gen = el("button", "btn btn-primary", r.j.has_key ? "Regenerate key" : "Generate key"); gen.type = "button";
        gen.onclick = function () {
          call("/account/key", "POST", {}).then(function (g) {
            if (!g.ok) return;
            draw2(g.j.api_key);
          });
        };
        row.appendChild(gen);
        if (r.j.has_key) {
          var rev = el("button", "btn btn-default", "Revoke"); rev.type = "button";
          rev.onclick = function () { if (confirm("Revoke your key? Anything using it will stop working.")) call("/account/key", "DELETE").then(draw); };
          row.appendChild(rev);
        }
        body.appendChild(row);
        var use = el("p", "v-mut", "Use it in scripts:<br><code></code>");
        q("code", use).textContent = 'curl -k -X POST "https://' + location.host + '/new/scan" -d "key=YOUR_KEY" -d "targets=example.com" -d "selected_modules=port_scan" -d "report_path_filename=report.html"';
        use.style.marginTop = "16px";
        body.appendChild(use);
        body.appendChild(el("p", "v-mut", "You are already signed in, so the website works without typing the key."));
      });
    }
    function draw2(key) {
      draw();
      setTimeout(function () { body.insertBefore(keyBox(key), body.children[2] || null); }, 250);
    }
    draw();
  }
  function render() {
    var bar = q(".navbar-collapse");
    if (!bar) return;
    var box = q(".v-auth") || bar.appendChild(el("div", "v-auth"));
    call("/account/me").then(function (r) {
      box.innerHTML = "";
      function add(label, cls, fn) { var b = el("button", "btn " + cls, label); b.type = "button"; b.onclick = fn; box.appendChild(b); }
      if (r.ok) {
        var who = el("span", "v-who"); who.textContent = r.j.is_admin ? "Admin" : r.j.email; box.appendChild(who);
        add("My API Key", "btn-default", keyPanel);
        if (!r.j.is_admin) { add("My Sites", "btn-default", function () { window.vulnoraSites(); }); window.vulnoraRestrict(); }
        add("Sign out", "btn-default", function () { call("/account/logout", "POST").then(function () { location.reload(); }); });
      } else {
        add("Sign in", "btn-default", function () { authModal("in"); });
        add("Sign up", "btn-primary", function () { authModal("up"); });
      }
    });
  }
  document.addEventListener("DOMContentLoaded", render);
})();

/* ===== normal users: My Sites panel, hidden options, readable scan errors ===== */
(function () {
  function call(path, method, body) {
    return fetch(path, { method: method || "GET", credentials: "same-origin",
      headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { return { ok: r.ok, j: j }; }); });
  }
  function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html) e.innerHTML = html; return e; }
  var modal = null;
  function close() { if (modal) { modal.remove(); modal = null; } }

  window.vulnoraSites = function () {
    close();
    modal = el("div", "v-modal");
    var card = el("div", "v-card", '<button class="v-x" aria-label="Close">&times;</button><h3 class="v-title">My Sites</h3>');
    var body = el("div"); card.appendChild(body); modal.appendChild(card);
    modal.addEventListener("click", function (e) { if (e.target === modal) close(); });
    card.querySelector(".v-x").onclick = close;
    document.body.appendChild(modal);

    function msg(t) { var m = body.querySelector(".v-err"); if (m) m.textContent = t || ""; }
    function draw(j) {
      body.innerHTML = "";
      var pct = Math.min(100, Math.round(100 * (j.scans_today || 0) / (j.daily_limit || 1)));
      body.appendChild(el("p", "v-mut", "Scans today: <b>" + (j.scans_today || 0) + "</b> of " + j.daily_limit + " (resets at midnight UTC)"));
      body.appendChild(el("div", "v-bar", '<i style="width:' + pct + '%"></i>'));
      body.appendChild(el("p", "v-mut", "You can scan only sites you own. Add a site, then prove it is yours."));
      var row = el("div", "v-row", '<input class="v-site-in" placeholder="mysite.com"><button type="button" class="btn btn-primary">Add</button>');
      body.appendChild(row); body.appendChild(el("p", "v-err"));
      row.querySelector("button").onclick = function () {
        call("/account/sites", "POST", { host: row.querySelector("input").value }).then(function (r) { if (r.ok) draw(r.j); else msg(r.j.msg); });
      };
      (j.sites || []).forEach(function (s) {
        var box = el("div", "v-site");
        var head = el("div", "v-site-head"); head.appendChild(el("span")); head.firstChild.textContent = s.host;
        head.appendChild(el("span", "v-badge" + (s.verified ? " ok" : ""), s.verified ? "Verified" : "Not verified"));
        box.appendChild(head);
        if (!s.verified) {
          var st = el("div", "v-steps", "1. Create a text file that contains only this token:<br><code></code><br>2. Make it available at <code></code><br>");
          var codes = st.querySelectorAll("code"); codes[0].textContent = s.token; codes[1].textContent = s.file_url;
          var vb = el("button", "btn btn-primary", "Verify"); vb.type = "button"; vb.style.marginTop = "10px";
          vb.onclick = function () {
            vb.disabled = true;
            call("/account/sites/verify", "POST", { host: s.host }).then(function (r) {
              call("/account/sites").then(function (l) { if (l.ok) draw(l.j); msg(r.ok ? r.j.message : r.j.msg); });
            });
          };
          st.appendChild(vb); box.appendChild(st);
        }
        body.appendChild(box);
      });
    }
    call("/account/sites").then(function (r) { if (r.ok) draw(r.j); else close(); });
  };

  window.vulnoraRestrict = function () {
    ["#crawler_btn_ul", "#compare_btn_ul"].forEach(function (s) { var e = document.querySelector(s); if (e) e.classList.add("v-hide"); });
    var f = document.getElementById("targets_list_file"); if (f && f.closest("label")) f.closest("label").classList.add("v-hide");
    var s = document.getElementById("scan_options"); if (s) { s.classList.add("v-hide"); if (s.previousElementSibling) s.previousElementSibling.classList.add("v-hide"); }
    var sp = document.getElementById("socks_proxy"); if (sp && sp.closest(".col-md-6")) sp.closest(".col-md-6").classList.add("v-hide");
    Array.prototype.forEach.call(document.querySelectorAll("#selected_modules input"), function (i) {
      if (/(_brute$)|(^|_)dos(_|$)|bruteforce/.test(i.id) && i.closest("label")) i.closest("label").classList.add("v-hide");
    });
  };

  document.addEventListener("DOMContentLoaded", function () {
    var em = document.getElementById("error_msg");
    if (!em) return;
    new MutationObserver(function () {
      try { var j = JSON.parse(em.textContent); if (j && j.msg) em.textContent = j.msg; } catch (e) {}
    }).observe(em, { childList: true, characterData: true, subtree: true });
  });
})();
