"""Vulnora accounts: sign-up, sign-in and personal API keys (SQLite)."""
import hashlib
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path

from itsdangerous import BadData, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

DATA_DIR = Path(os.environ.get("VULNORA_DATA_DIR") or (Path.home() / ".vulnora"))
DB_PATH = DATA_DIR / "vulnora.db"
SESSION_DAYS = 7
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")

_lock = threading.Lock()
_attempts = {}
_secret_cache = []
_DUMMY_HASH = generate_password_hash("not-a-real-password")


class AccountError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def _db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS users (email TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, created_at TEXT NOT NULL)")
    cols = [r[1] for r in c.execute("PRAGMA table_info(users)")]
    if "verified" not in cols:
        c.execute("ALTER TABLE users ADD COLUMN verified INTEGER NOT NULL DEFAULT 1")
    if "terms_at" not in cols:
        c.execute("ALTER TABLE users ADD COLUMN terms_at TEXT")
    c.execute(
        "CREATE TABLE IF NOT EXISTS api_keys (key_hash TEXT PRIMARY KEY, email TEXT NOT NULL,"
        " prefix TEXT NOT NULL, created_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)"
    )
    c.execute("CREATE TABLE IF NOT EXISTS kv (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
    return c


def _hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _now():
    return datetime.utcnow().isoformat() + "Z"


def _serializer():
    if not _secret_cache:
        c = _db()
        try:
            c.execute("INSERT OR IGNORE INTO kv VALUES ('session_secret', ?)", (secrets.token_hex(32),))
            _secret_cache.append(c.execute("SELECT value FROM kv WHERE name='session_secret'").fetchone()[0])
        finally:
            c.close()
    return URLSafeTimedSerializer(_secret_cache[0], salt="vulnora-session")


def _throttle(bucket, limit, window):
    now = time.time()
    with _lock:
        if len(_attempts) > 10000:
            _attempts.clear()
        hits = [t for t in _attempts.get(bucket, []) if now - t < window]
        if len(hits) >= limit:
            _attempts[bucket] = hits
            raise AccountError("Too many attempts. Please try again later.", 429)
        hits.append(now)
        _attempts[bucket] = hits


def register(email, password, ip):
    email = str(email or "").strip().lower()
    password = str(password or "")
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise AccountError("Please enter a valid email address.")
    if len(password) < 8:
        raise AccountError("Password must be at least 8 characters.")
    if len(password) > 128:
        raise AccountError("Password is too long (max 128 characters).")
    _throttle("register:" + str(ip), 5, 3600)
    c = _db()
    try:
        try:
            c.execute("INSERT INTO users VALUES (?,?,?)", (email, generate_password_hash(password), _now()))
        except sqlite3.IntegrityError:
            raise AccountError("An account with this email already exists.", 409)
    finally:
        c.close()
    return email, create_key(email)


def authenticate(email, password, ip):
    email = str(email or "").strip().lower()
    password = str(password or "")
    _throttle("login-ip:" + str(ip), 30, 600)
    _throttle("login:" + email, 8, 600)
    c = _db()
    try:
        row = c.execute("SELECT pw_hash FROM users WHERE email=?", (email,)).fetchone()
    finally:
        c.close()
    ok = check_password_hash(row[0] if row else _DUMMY_HASH, password)
    if not row or not ok:
        raise AccountError("Wrong email or password.", 401)
    return email


def _user_exists(email):
    c = _db()
    try:
        return c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone() is not None
    finally:
        c.close()


def make_session(email):
    return _serializer().dumps({"e": email})


def user_from_session(token):
    if not token:
        return None
    try:
        data = _serializer().loads(token, max_age=SESSION_DAYS * 86400)
    except BadData:
        return None
    email = data.get("e") if isinstance(data, dict) else None
    return email if email and _user_exists(email) else None


def create_key(email):
    """New personal key. The plain key is returned once; only its hash is stored."""
    key = "vln_" + secrets.token_urlsafe(32)
    c = _db()
    try:
        c.execute("BEGIN IMMEDIATE")
        c.execute("UPDATE api_keys SET revoked=1 WHERE email=? AND revoked=0", (email,))
        c.execute("INSERT INTO api_keys VALUES (?,?,?,?,0)", (_hash(key), email, key[:8], _now()))
        c.execute("COMMIT")
    finally:
        c.close()
    return key


def revoke_key(email):
    c = _db()
    try:
        return c.execute("UPDATE api_keys SET revoked=1 WHERE email=? AND revoked=0", (email,)).rowcount > 0
    finally:
        c.close()


def user_from_api_key(key):
    if not isinstance(key, str) or not key.startswith("vln_") or len(key) > 200:
        return None
    c = _db()
    try:
        row = c.execute("SELECT email FROM api_keys WHERE key_hash=? AND revoked=0", (_hash(key),)).fetchone()
        return row[0] if row else None
    finally:
        c.close()


def key_status(email):
    c = _db()
    try:
        k = c.execute("SELECT prefix, created_at FROM api_keys WHERE email=? AND revoked=0", (email,)).fetchone()
        return {"has_key": bool(k), "key_prefix": k[0] if k else None, "key_created_at": k[1] if k else None}
    finally:
        c.close()


# ===== step 4: sites (ownership proof), daily limit, per-user id =====
import hmac
import ipaddress
import socket
import urllib.request
from urllib.parse import urlparse

DAILY_SCANS = int(os.environ.get("VULNORA_DAILY_SCANS", "20"))
MAX_SITES = 10
VERIFY_PATH = "/.well-known/vulnora-verify.txt"
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _db_ext():
    c = _db()
    c.execute(
        "CREATE TABLE IF NOT EXISTS sites (email TEXT NOT NULL, host TEXT NOT NULL, token TEXT NOT NULL,"
        " verified_at TEXT, PRIMARY KEY (email, host))"
    )
    c.execute(
        "CREATE TABLE IF NOT EXISTS usage (email TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL,"
        " PRIMARY KEY (email, day))"
    )
    return c


def user_uid(email):
    """Private, unguessable tag for this user (used in their report file names)."""
    _serializer()
    return hmac.new(_secret_cache[0].encode(), ("uid:" + email).encode(), hashlib.sha256).hexdigest()[:12]


def normalize_host(raw):
    t = str(raw or "").strip().lower()
    t = (urlparse(t).hostname or "") if "://" in t else t.split("/")[0].split(":")[0]
    return t.rstrip(".")


def host_is_public(host):
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    return all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)


def check_token_file(host, token):
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request("%s://%s%s" % (scheme, host, VERIFY_PATH), headers={"User-Agent": "Vulnora-verify"})
            with _opener.open(req, timeout=10) as r:
                if r.status == 200 and token in r.read(2048).decode("utf-8", "ignore"):
                    return True
        except Exception:
            continue
    return False


def _site(host, token, verified):
    return {"host": host, "verified": bool(verified), "token": token, "file_url": "https://%s%s" % (host, VERIFY_PATH)}


def site_add(email, raw):
    host = normalize_host(raw)
    if not HOST_RE.match(host):
        raise AccountError("Enter a domain name like mysite.com (IP addresses are not allowed).")
    _throttle("siteadd:" + email, 30, 3600)
    c = _db_ext()
    try:
        if c.execute("SELECT 1 FROM sites WHERE email=? AND host=?", (email, host)).fetchone():
            return
        if c.execute("SELECT COUNT(*) FROM sites WHERE email=?", (email,)).fetchone()[0] >= MAX_SITES:
            raise AccountError("You can add up to %d sites." % MAX_SITES)
        c.execute("INSERT INTO sites VALUES (?,?,?,NULL)", (email, host, "vulnora-verify-" + secrets.token_hex(16)))
    finally:
        c.close()


def site_list(email):
    c = _db_ext()
    try:
        return [_site(h, t, v) for h, t, v in c.execute("SELECT host, token, verified_at FROM sites WHERE email=? ORDER BY host", (email,))]
    finally:
        c.close()


def site_verify(email, raw):
    host = normalize_host(raw)
    _throttle("verify:" + email, 20, 3600)
    c = _db_ext()
    try:
        row = c.execute("SELECT token FROM sites WHERE email=? AND host=?", (email, host)).fetchone()
    finally:
        c.close()
    if not row:
        raise AccountError("Add the site first.", 404)
    if not host_is_public(host):
        raise AccountError("That name does not point to a public internet address.")
    ok = check_token_file(host, row[0])
    if ok:
        c = _db_ext()
        try:
            c.execute("UPDATE sites SET verified_at=? WHERE email=? AND host=?", (_now(), email, host))
        finally:
            c.close()
    return {"host": host, "verified": ok,
            "message": "Verified." if ok else "Token file not found yet. Check the address and the exact token, then try again."}


def site_is_verified_now(email, host):
    """True only if the site was verified before AND the token file is still there right now."""
    c = _db_ext()
    try:
        row = c.execute("SELECT token, verified_at FROM sites WHERE email=? AND host=?", (email, host)).fetchone()
    finally:
        c.close()
    return bool(row and row[1] and host_is_public(host) and check_token_file(host, row[0]))


def usage(email):
    c = _db_ext()
    try:
        row = c.execute("SELECT count FROM usage WHERE email=? AND day=?", (email, datetime.utcnow().strftime("%Y-%m-%d"))).fetchone()
        return {"scans_today": row[0] if row else 0, "daily_limit": DAILY_SCANS}
    finally:
        c.close()


def count_scan(email):
    day = datetime.utcnow().strftime("%Y-%m-%d")
    c = _db_ext()
    try:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT count FROM usage WHERE email=? AND day=?", (email, day)).fetchone()
        if (row[0] if row else 0) >= DAILY_SCANS:
            c.execute("ROLLBACK")
            raise AccountError("Daily scan limit reached (%d per day). Try again tomorrow (UTC)." % DAILY_SCANS, 429)
        c.execute("INSERT INTO usage VALUES (?,?,1) ON CONFLICT(email, day) DO UPDATE SET count=count+1", (email, day))
        c.execute("COMMIT")
    finally:
        c.close()


# ===== public launch: email confirmation, terms, mail (these definitions replace the earlier ones) =====
import smtplib
from email.message import EmailMessage


def _public_url():
    return (os.environ.get("VULNORA_PUBLIC_URL") or "https://localhost:5000").rstrip("/")


def _mail_ready():
    url = _public_url()
    return bool(os.environ.get("VULNORA_SMTP_HOST")) or "localhost" in url or "127.0.0.1" in url


def _send_mail(to, subject, text):
    host = os.environ.get("VULNORA_SMTP_HOST")
    if not host:
        print("[vulnora] Email is not configured. Message for %s:\n%s" % (to, text), flush=True)
        return
    port = int(os.environ.get("VULNORA_SMTP_PORT", "587"))
    user = os.environ.get("VULNORA_SMTP_USER")
    sender = os.environ.get("VULNORA_MAIL_FROM") or user
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, sender, to
    msg.set_content(text)
    try:
        if port == 465:
            s = smtplib.SMTP_SSL(host, port, timeout=15)
        else:
            s = smtplib.SMTP(host, port, timeout=15)
            s.starttls()
        with s:
            if user:
                s.login(user, os.environ.get("VULNORA_SMTP_PASS", ""))
            s.send_message(msg)
    except Exception as exc:
        print("[vulnora] could not send email to %s: %s" % (to, exc), flush=True)


def _verify_serializer():
    _serializer()
    return URLSafeTimedSerializer(_secret_cache[0], salt="vulnora-verify-email")


def send_verification(email):
    link = "%s/account/verify?token=%s" % (_public_url(), _verify_serializer().dumps({"e": email}))
    text = (
        "Welcome to Vulnora.\n\nConfirm your email to finish creating your account:\n%s\n\n"
        "The link works for 24 hours. If you did not sign up, you can ignore this email.\n" % link
    )
    threading.Thread(target=_send_mail, args=(email, "Confirm your Vulnora account", text), daemon=True).start()


def register(email, password, ip, accept_terms=False):
    email = str(email or "").strip().lower()
    password = str(password or "")
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise AccountError("Please enter a valid email address.")
    if len(password) < 8:
        raise AccountError("Password must be at least 8 characters.")
    if len(password) > 128:
        raise AccountError("Password is too long (max 128 characters).")
    if not accept_terms:
        raise AccountError("Please accept the Terms of Use to create an account.")
    if not _mail_ready():
        raise AccountError("Sign-ups are temporarily unavailable (email is not set up on this server).", 503)
    _throttle("register:" + str(ip), 5, 3600)
    c = _db()
    try:
        try:
            c.execute(
                "INSERT INTO users (email, pw_hash, created_at, verified, terms_at) VALUES (?,?,?,0,?)",
                (email, generate_password_hash(password), _now(), _now()),
            )
        except sqlite3.IntegrityError:
            raise AccountError("An account with this email already exists.", 409)
    finally:
        c.close()
    send_verification(email)
    return email


def authenticate(email, password, ip):
    email = str(email or "").strip().lower()
    password = str(password or "")
    _throttle("login-ip:" + str(ip), 30, 600)
    _throttle("login:" + email, 8, 600)
    c = _db()
    try:
        row = c.execute("SELECT pw_hash, verified FROM users WHERE email=?", (email,)).fetchone()
    finally:
        c.close()
    ok = check_password_hash(row[0] if row else _DUMMY_HASH, password)
    if not row or not ok:
        raise AccountError("Wrong email or password.", 401)
    if not row[1]:
        raise AccountError("Please confirm your email first. Use the link we sent you.", 403)
    return email


def _user_exists(email):
    c = _db()
    try:
        return c.execute("SELECT 1 FROM users WHERE email=? AND verified=1", (email,)).fetchone() is not None
    finally:
        c.close()


def verify_email(token):
    bad = AccountError("This link is invalid or has expired. Sign in to get a new one.", 400)
    try:
        data = _verify_serializer().loads(str(token or ""), max_age=86400)
    except BadData:
        raise bad
    email = data.get("e") if isinstance(data, dict) else None
    c = _db()
    try:
        if not email or c.execute("UPDATE users SET verified=1 WHERE email=?", (email,)).rowcount == 0:
            raise bad
    finally:
        c.close()
    return email


def resend(email, ip):
    email = str(email or "").strip().lower()
    _throttle("resend-ip:" + str(ip), 10, 3600)
    _throttle("resend:" + email, 3, 3600)
    c = _db()
    try:
        row = c.execute("SELECT verified FROM users WHERE email=?", (email,)).fetchone()
    finally:
        c.close()
    if row and not row[0]:
        send_verification(email)
