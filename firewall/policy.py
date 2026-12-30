"""Decide whether one tool call is allowed. Deny unless a rule says otherwise."""
import json
import re
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import urlsplit

ALLOW, ASK, BLOCK = "allow", "ask", "block"

SECRET_PATTERNS = [re.compile(p) for p in (
    r"AKIA[0-9A-Z]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"\bgh[pousr]_[A-Za-z0-9]{30,}", r"\bsk-[A-Za-z0-9_-]{20,}")]

# argument names each kind of tool accepts; anything else is rejected
ARGS = {"read": {"path"}, "write": {"path", "content"}, "delete": {"path"},
        "fetch": {"url"}, "send": {"url", "body"}}


@dataclass
class Decision:
    action: str
    reason: str
    args: dict            # normalised arguments: exactly what may be executed


class Policy:
    def __init__(self, config, workspace):
        self.workspace = Path(workspace).resolve(strict=True)
        self.tools = config["tools"]              # tool name -> kind
        bad = set(self.tools.values()) - set(ARGS)
        if bad:
            raise ValueError(f"unknown tool kinds: {bad}")
        self.hosts = {h.lower() for h in config.get("allowed_hosts", [])}
        self.sensitive = [p.lower() for p in config.get("sensitive_files", [])]

    @classmethod
    def load(cls, path, workspace):
        path, ws = Path(path).resolve(), Path(workspace).resolve()
        if path.is_relative_to(ws):
            raise ValueError("policy file must be outside the workspace the agent can write to")
        return cls(json.loads(path.read_text()), ws)

    def is_sensitive(self, path):
        parts = Path(path).relative_to(self.workspace).parts
        return any(fnmatch(part.lower(), pat) for part in parts for pat in self.sensitive)

    def _path(self, raw):
        if any(ord(c) < 32 for c in raw):
            raise ValueError("malformed path")
        # Windows can read ".env." or ".env::$DATA" as ".env", which would dodge name rules
        rest = re.sub(r"^[A-Za-z]:(?=[\\/])", "", raw)
        for part in re.split(r"[\\/]", rest):
            if part not in ("", ".", "..") and (":" in part or part[-1] in ". "):
                raise ValueError("ambiguous file name")
        # resolve() follows symlinks and "..", so we judge the real target
        real = (self.workspace / raw).resolve()
        if not real.is_relative_to(self.workspace) or real == self.workspace:
            raise ValueError("path is outside the workspace")
        return str(real)

    def _url(self, raw):
        if "\\" in raw or any(c.isspace() or ord(c) < 32 for c in raw):
            raise ValueError("malformed URL")
        u = urlsplit(raw)
        if u.scheme != "https" or u.username or u.password or u.port not in (None, 443):
            raise ValueError("only plain https URLs on port 443 are allowed")
        if (u.hostname or "") not in self.hosts:
            raise ValueError(f"host '{u.hostname}' is not on the allowlist")
        return raw

    def evaluate(self, tool, args, tainted):
        kind = self.tools.get(tool)
        if kind is None:
            return Decision(BLOCK, f"tool '{tool}' is not in the policy", {})
        if (not isinstance(args, dict) or set(args) != ARGS[kind]
                or not all(isinstance(v, str) for v in args.values())):
            return Decision(BLOCK, "missing, extra or non-text arguments", {})
        clean = dict(args)
        try:
            if "path" in clean:
                clean["path"] = self._path(clean["path"])
            if "url" in clean:
                clean["url"] = self._url(clean["url"])
        except (ValueError, OSError) as e:
            return Decision(BLOCK, str(e), {})

        if kind in ("fetch", "send"):
            if "sensitive" in tainted:
                return Decision(BLOCK, "network access after reading sensitive data", clean)
            if any(p.search(v) for p in SECRET_PATTERNS for v in clean.values()):
                return Decision(BLOCK, "request appears to contain a secret", clean)
        if kind == "read" and self.is_sensitive(clean["path"]):
            return Decision(ASK, "reading a sensitive file", clean)
        if kind == "delete":
            return Decision(ASK, "deleting a file", clean)
        if kind == "send":
            return Decision(ASK, "sending data out", clean)
        if kind == "write" and "untrusted" in tainted:
            return Decision(ASK, "writing after reading untrusted web content", clean)
        return Decision(ALLOW, "within policy", clean)

    def taints(self, tool, args):
        kind = self.tools[tool]
        if kind in ("fetch", "send"):
            return {"untrusted"}          # any server reply may carry injected instructions
        if kind == "read" and self.is_sensitive(args["path"]):
            return {"sensitive"}
        return set()
