import json
import subprocess
import sys
from pathlib import Path

import pytest

from firewall.audit import verify
from firewall.gate import Gate
from firewall.mcp_proxy import handle
from firewall.policy import Policy

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def env(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.txt").write_text("hi")
    (ws / ".env").write_text("K=1")
    (tmp_path / "outside.txt").write_text("private")
    policy = Policy.load(ROOT / "policy.json", ws)
    return ws, policy, tmp_path


def gate(env, approve=False):
    return Gate(env[1], env[2] / "log", lambda *a: approve)


@pytest.mark.parametrize("path", ["../outside.txt", "/etc/passwd", "sub/../../outside.txt", ".", "a\0b"])
def test_paths_outside_or_malformed_are_blocked(env, path):
    assert not gate(env, approve=True).check("read_file", {"path": path})[0]


def link_or_skip(link, target):
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("this system does not allow creating symlinks")


def test_symlink_escape_is_blocked(env):
    link_or_skip(env[0] / "link", env[2] / "outside.txt")
    assert not gate(env, approve=True).check("read_file", {"path": "link"})[0]


def test_innocent_name_linking_to_secret_still_counts_as_sensitive(env):
    link_or_skip(env[0] / "readme", env[0] / ".env")
    assert not gate(env).check("read_file", {"path": "readme"})[0]


@pytest.mark.parametrize("path", [".env.", ".env ", ".env::$DATA", "a.txt:hidden", "a\nb"])
def test_ambiguous_file_names_are_blocked(env, path):
    assert not gate(env, approve=True).check("read_file", {"path": path})[0]


@pytest.mark.parametrize("url", [
    "http://api.example.com/", "https://evil.test/", "https://api.example.com.evil.test/",
    "https://api.example.com@evil.test/", "https://evil.test\\@api.example.com/",
    "https://api.example.com:8443/", "file:///etc/passwd", "https://[bad"])
def test_bad_urls_are_blocked(env, url):
    assert not gate(env, approve=True).check("fetch_url", {"url": url})[0]


def test_unknown_tool_and_extra_arguments_are_blocked(env):
    g = gate(env, approve=True)
    assert not g.check("run_shell", {"cmd": "ls"})[0]
    assert not g.check("read_file", {"path": "a.txt", "follow": "yes"})[0]
    assert not g.check("read_file", None)[0]


def test_no_network_after_sensitive_read_even_with_approval(env):
    g = gate(env, approve=True)
    assert g.check("read_file", {"path": ".env"})[0]
    assert not g.check("fetch_url", {"url": "https://api.example.com/"})[0]
    assert not g.check("send_data", {"url": "https://api.example.com/", "body": "x"})[0]


def test_write_needs_approval_after_web_content(env):
    g = gate(env)
    assert g.check("write_file", {"path": "b", "content": "x"})[0]
    assert g.check("fetch_url", {"url": "https://api.example.com/"})[0]
    assert not g.check("write_file", {"path": "b", "content": "x"})[0]


def test_secret_in_request_is_blocked(env):
    url = "https://api.example.com/?k=AKIA" + "A" * 16
    assert not gate(env, approve=True).check("fetch_url", {"url": url})[0]


def test_log_detects_edits_and_omits_content(env):
    g = gate(env)
    g.check("write_file", {"path": "b", "content": "TOPSECRET"})
    g.check("delete_file", {"path": "a.txt"})
    log = env[2] / "log"
    assert verify(log) and "TOPSECRET" not in log.read_text()
    log.write_text(log.read_text().replace('"permitted": false', '"permitted": true'))
    assert not verify(log)


def test_log_and_policy_cannot_live_in_workspace(env):
    with pytest.raises(ValueError):
        Gate(env[1], env[0] / "log")
    (env[0] / "p.json").write_text((ROOT / "policy.json").read_text())
    with pytest.raises(ValueError):
        Policy.load(env[0] / "p.json", env[0])


@pytest.mark.parametrize("line", ["[]", "junk", "5", '{"id":1}', '{"method":5}'])
def test_proxy_drops_malformed_messages(env, line):
    assert handle(line, gate(env)) == (None, None)


def test_proxy_refuses_other_methods(env):
    forward, answer = handle('{"jsonrpc":"2.0","id":1,"method":"resources/read"}', gate(env))
    assert forward is None and "error" in answer


def test_proxy_end_to_end(env):
    echo = env[2] / "echo.py"    # stand-in server: reports what reached it
    echo.write_text("import sys\nfor l in sys.stdin: print(l, end='', flush=True)\n")
    calls = [{"jsonrpc": "2.0", "id": n, "method": "tools/call",
              "params": {"name": "read_file", "arguments": {"path": p}}}
             for n, p in [(1, "a.txt"), (2, "../outside.txt")]]
    out = subprocess.run(
        [sys.executable, "-m", "firewall.mcp_proxy", "--policy", str(ROOT / "policy.json"),
         "--workspace", str(env[0]), "--log", str(env[2] / "log"), "--", sys.executable, str(echo)],
        input="".join(json.dumps(c) + "\n" for c in calls), capture_output=True, text=True,
        cwd=ROOT, timeout=30)
    got = {m["id"]: m for m in map(json.loads, out.stdout.splitlines())}
    assert got[1]["params"]["arguments"]["path"] == str(env[0].resolve() / "a.txt")
    assert got[2]["result"]["isError"]
