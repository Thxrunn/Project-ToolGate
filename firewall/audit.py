"""Append-only log in which each entry includes the hash of the one before."""
import hashlib
import json
import time
from pathlib import Path

START = "0" * 64


def _hash(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def summarise(args):
    """Never copy file contents or request bodies into the log."""
    out = {}
    for k, v in args.items():
        v = str(v)
        if k in ("content", "body"):
            v = f"<{len(v)} chars sha256:{hashlib.sha256(v.encode(errors="replace")).hexdigest()[:12]}>"
        elif k == "url":
            v = v.split("?")[0].split("#")[0]
        out[k] = v[:300]
    return out


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)
        if self.path.exists() and not verify(self.path):
            raise ValueError("existing audit log fails verification")
        lines = self.path.read_text().splitlines() if self.path.exists() else []
        self.last = json.loads(lines[-1])["hash"] if lines else START

    def write(self, **fields):
        entry = {"time": time.time(), "prev": self.last, **fields}
        entry["hash"] = _hash(entry)
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        self.last = entry["hash"]


def verify(path):
    prev = START
    try:
        for line in Path(path).read_text().splitlines():
            entry = json.loads(line)
            claimed = entry.pop("hash")
            if entry["prev"] != prev or _hash(entry) != claimed:
                return False
            prev = claimed
    except (ValueError, KeyError, TypeError):
        return False
    return True
