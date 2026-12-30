"""Sit between an MCP client and a stdio MCP server.

python -m firewall.mcp_proxy --policy P --workspace W --log L -- server-command args
"""
import argparse
import json
import subprocess
import sys
import threading

from .gate import Gate
from .policy import Policy

# Other methods (such as resources/read) could reach data without a check, so they are refused.
PASS = {"initialize", "ping", "tools/list"}
lock = threading.Lock()


def reply(obj):
    with lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()


def ask_on_terminal(tool, args, reason):
    """Prompt on the controlling terminal. No terminal means no."""
    try:
        with open("/dev/tty", "w") as out, open("/dev/tty") as inp:
            out.write(f"\nAgent wants: {tool} {json.dumps(args)[:500]}\nReason to check: {reason}\nAllow? [y/N] ")
            out.flush()
            return inp.readline().strip().lower() == "y"
    except OSError:
        return False


def handle(line, gate):
    """Return (message_for_server, reply_for_client); either may be None."""
    try:
        msg = json.loads(line)
        method, mid = msg["method"], msg.get("id")
        if not isinstance(method, str):
            raise TypeError
    except (ValueError, KeyError, TypeError, AttributeError):
        return None, None
    if method == "tools/call":
        params = msg.get("params")
        params = params if isinstance(params, dict) else {}
        name = params.get("name")
        name = name if isinstance(name, str) else ""
        ok, reason, args = gate.check(name, params.get("arguments"))
        if not ok:
            if mid is None:
                return None, None
            return None, {"jsonrpc": "2.0", "id": mid, "result": {
                "isError": True, "content": [{"type": "text", "text": f"Blocked by firewall: {reason}"}]}}
        msg["params"] = {"name": name, "arguments": args}
        return msg, None
    if method in PASS or method.startswith("notifications/"):
        return msg, None
    if mid is None:
        return None, None
    return None, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method refused by firewall"}}


def main():
    ap = argparse.ArgumentParser()
    for flag in ("--policy", "--workspace", "--log"):
        ap.add_argument(flag, required=True)
    ap.add_argument("command", nargs="+")
    a = ap.parse_args()
    gate = Gate(Policy.load(a.policy, a.workspace), a.log, ask_on_terminal)
    server = subprocess.Popen(a.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def pump():
        for out in server.stdout:
            with lock:
                sys.stdout.write(out)
                sys.stdout.flush()

    t = threading.Thread(target=pump, daemon=True)
    t.start()
    for line in sys.stdin:
        forward, answer = handle(line, gate)
        if answer:
            reply(answer)
        if forward:
            server.stdin.write(json.dumps(forward) + "\n")
            server.stdin.flush()
    server.stdin.close()
    server.wait()
    t.join(timeout=5)


if __name__ == "__main__":
    main()
