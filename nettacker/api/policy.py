"""Rules that apply to normal (non-admin) users before a scan starts."""
import os
import re
import secrets

from nettacker.api import accounts
from nettacker.core.app import Nettacker

E = accounts.AccountError
MAX_TARGETS = 5
BLOCK_RE = re.compile(r"(_brute$)|(^|_)dos(_|$)|bruteforce")
_names = []


def _module_names():
    if not _names:
        _names.extend(sorted(set(Nettacker.load_modules().keys()) - {"all"}))
    return _names


def _truthy(v):
    return str(v or "").strip().lower() in {"1", "true", "yes", "on"}


def enforce(form, email):
    """Check and rewrite the scan form for a normal user. Raises AccountError with a readable message."""
    if form.get("targets_list"):
        raise E("Uploading a targets file is not available. Add your sites one by one.")
    if _truthy(form.get("scan_ip_range")) or _truthy(form.get("scan_subdomains")):
        raise E("IP ranges and subdomain scanning are not available. Scan your verified sites directly.")
    if str(form.get("socks_proxy") or "").strip():
        raise E("A custom proxy is not available.")

    hosts = []
    for part in re.split(r"[,\s]+", str(form.get("targets") or "")):
        h = accounts.normalize_host(part)
        if h and h not in hosts:
            hosts.append(h)
    if not hosts:
        raise E("Add at least one target.")
    if len(hosts) > MAX_TARGETS:
        raise E("You can scan up to %d sites at once." % MAX_TARGETS)
    for h in hosts:
        if not accounts.HOST_RE.match(h):
            raise E("'%s' is not a domain name. Only verified domain names can be scanned." % h)
        if not accounts.site_is_verified_now(email, h):
            raise E("Verify that you own %s first. Open My Sites, add it and follow the steps." % h)
    form["targets"] = ",".join(hosts)

    names = _module_names()
    wanted = [m.strip() for m in str(form.get("selected_modules") or "").split(",") if m.strip()]
    if "all" in wanted:
        wanted = list(names)
    try:
        profiles = Nettacker.load_profiles()
    except Exception:
        profiles = {}
    for p in [x.strip() for x in str(form.get("profiles") or "").split(",") if x.strip()]:
        val = profiles.get(p) if isinstance(profiles, dict) else None
        if isinstance(val, dict):
            val = list(val.keys())
        if isinstance(val, (list, tuple, set)):
            wanted += [m for m in val if isinstance(m, str)]
    final = []
    for m in wanted:
        if m in names and not BLOCK_RE.search(m) and m not in final:
            final.append(m)
    if not final:
        raise E("Pick at least one allowed scan method.")
    form["selected_modules"] = ",".join(final)
    form.pop("profiles", None)

    for key, cap in (("thread_per_host", 50), ("parallel_host_scan", 5), ("retries", 5), ("timeout", 30)):
        try:
            if int(form.get(key)) > cap:
                form[key] = str(cap)
        except (TypeError, ValueError):
            pass

    base = os.path.basename(str(form.get("report_path_filename") or "")) or "report.html"
    form["report_path_filename"] = "u%s_%s_%s" % (accounts.user_uid(email), secrets.token_hex(3), base)

    accounts.count_scan(email)
