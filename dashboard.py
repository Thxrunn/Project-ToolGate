"""Read-only web view of the audit log.

    python dashboard.py --sample     add example activity, then serve
    python dashboard.py              show audit.log
    python dashboard.py other.log    show another log
Then open http://localhost:8001
"""
import html
import json
import sys
import tempfile
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from firewall.audit import verify
from firewall.gate import Gate
from firewall.policy import Policy

HERE = Path(__file__).resolve().parent
PORT = 8001


def add_sample(log):
    ws = Path(tempfile.mkdtemp())
    (ws / ".env").write_text("API_KEY=not-a-real-key")
    policy = Policy.load(HERE / "policy.json", ws)
    gate = Gate(policy, log, lambda tool, args, why: tool == "read_file")
    for tool, args in [
        ("read_file", {"path": "notes.txt"}), ("read_file", {"path": "../../etc/passwd"}),
        ("run_shell", {"cmd": "rm -rf /"}), ("delete_file", {"path": "notes.txt"}),
        ("fetch_url", {"url": "https://docs.python.org.evil.test/x"}),
        ("fetch_url", {"url": "https://docs.python.org/3/"}),
        ("read_file", {"path": ".env"}), ("fetch_url", {"url": "https://api.example.com/?d=x"}),
    ]:
        gate.check(tool, args)


def read_entries(path):
    entries = []
    if path.exists():
        for line in path.read_text(errors="replace").splitlines():
            try:
                e = json.loads(line)
                entries.append({"time": float(e["time"]), "tool": str(e["tool"]),
                                "args": json.dumps(e["args"]), "permitted": e["permitted"] is True,
                                "reason": str(e["reason"])})
            except (ValueError, KeyError, TypeError):
                pass                      # the integrity banner reports damaged logs
    return entries


def bars(counter):
    top = counter.most_common(6)
    if not top:
        return "<p>Nothing yet.</p>"
    return "".join(
        f"<div class=row><span>{html.escape(name)}</span><b style='width:{n / top[0][1] * 40:.0f}%'></b>{n}</div>"
        for name, n in top)


def render(path):
    entries = read_entries(path)
    blocked = [e for e in entries if not e["permitted"]]
    if not path.exists():
        status = "<div class=banner>No log yet. Run with --sample to create one.</div>"
    elif verify(path):
        status = "<div class='banner ok'>Log integrity check passed</div>"
    else:
        status = "<div class='banner bad'>WARNING: the log was edited or damaged</div>"
    rows = "".join(
        f"<tr><td>{time.strftime('%H:%M:%S', time.localtime(e['time']))}</td>"
        f"<td class={'ok' if e['permitted'] else 'bad'}>{'Allowed' if e['permitted'] else 'Blocked'}</td>"
        f"<td>{html.escape(e['tool'])}</td><td><code>{html.escape(e['args'])}</code></td>"
        f"<td>{html.escape(e['reason'])}</td></tr>"
        for e in reversed(entries[-100:]))
    cards = "".join(f"<div class=card><strong>{n}</strong>{label}</div>" for label, n in
                    [("Total requests", len(entries)), ("Allowed", len(entries) - len(blocked)),
                     ("Blocked", len(blocked))])
    return f"""<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=3>
<title>Agent firewall</title><style>
body{{font:15px system-ui,sans-serif;max-width:1000px;margin:30px auto;padding:0 16px;color:#1c2430}}
.cards{{display:flex;gap:12px}}.card{{flex:1;border:1px solid #dde;border-radius:8px;padding:14px}}
.card strong{{display:block;font-size:32px}}.banner{{padding:10px;border-radius:6px;background:#eef;margin:14px 0}}
.ok{{color:#126b2f}}.bad{{color:#a81c1c}}.banner.ok{{background:#e5f5ea}}.banner.bad{{background:#fde8e8;font-weight:bold}}
.row{{display:flex;gap:10px;align-items:center;margin:5px 0}}.row span{{width:45%}}
.row b{{height:12px;background:#c0504d;border-radius:3px}}
table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:7px;border-bottom:1px solid #eee}}
code{{word-break:break-all}}</style>
<h1>Agent firewall</h1>{status}<div class=cards>{cards}</div>
<h3>Why requests were blocked</h3>{bars(Counter(e['reason'] for e in blocked))}
<h3>Recent activity</h3><table><tr><th>Time<th>Result<th>Tool<th>Details<th>Reason</tr>{rows}</table>"""


def serve(path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            # Stops other websites from reading the log by pointing their domain at this computer.
            if self.headers.get("Host") not in {f"localhost:{PORT}", f"127.0.0.1:{PORT}"}:
                self.send_error(403)
                return
            body = render(path).encode("utf-8", errors="replace")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    print(f"Dashboard at http://localhost:{PORT}  (press Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--sample"]
    log = Path(args[0]) if args else HERE / "audit.log"
    if "--sample" in sys.argv:
        add_sample(log)
    serve(log)
