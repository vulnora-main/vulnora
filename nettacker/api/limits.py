"""Caps on how many scans run at the same time (normal users only)."""
import os
import threading

MAX_TOTAL = int(os.environ.get("VULNORA_MAX_RUNNING", "4"))
MAX_PER_USER = int(os.environ.get("VULNORA_MAX_PER_USER", "1"))
_lock = threading.Lock()
_total = 0
_per = {}


def check(user):
    """A readable message if this user cannot start a scan right now, otherwise None."""
    with _lock:
        if _per.get(user, 0) >= MAX_PER_USER:
            return "You already have a scan running. Wait for it to finish, then start the next one."
        if _total >= MAX_TOTAL:
            return "The server is busy with other scans. Please try again in a few minutes."
    return None


def acquire(user):
    global _total
    with _lock:
        if _total >= MAX_TOTAL or _per.get(user, 0) >= MAX_PER_USER:
            return False
        _total += 1
        _per[user] = _per.get(user, 0) + 1
        return True


def run_then_release(user, fn):
    global _total
    try:
        fn()
    finally:
        with _lock:
            _total -= 1
            _per[user] = max(0, _per.get(user, 1) - 1)
