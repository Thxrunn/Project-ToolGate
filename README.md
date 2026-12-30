# Agent firewall

A policy gate between an AI agent and its tools. Anything not allowed by the policy is refused.

## Try it (Python 3.9+, no packages needed to run)
    python demo.py
    pip install pytest && python -m pytest

## Rules
- Only tools listed in policy.json, with exactly the expected arguments.
- Files: only inside the workspace, judged after following symlinks.
- Network: https to listed hosts only.
- A person must approve deletes, sends and sensitive-file reads. No answer means no.
- After a sensitive read, all network access is blocked for that session.
- After web content is read, file writes need approval.
- Every decision goes to a hash-chained log. Contents and bodies are not stored.

## Use with an MCP server (macOS or Linux for approval prompts)
    python -m firewall.mcp_proxy --policy /path/outside/DIR/policy.json --workspace DIR --log FILE -- SERVER COMMAND
Keep policy.json outside DIR. Tool names and argument names in the policy must match your server's:
read/delete use `path`; write uses `path`, `content`; fetch uses `url`; send uses `url`, `body`.
Without a terminal (many desktop apps), anything needing approval is refused.

## Limits
- It only controls calls that pass through it. An agent with its own shell or network bypasses it.
  Use a sandbox or container as well.
- A file can change between the check and its use; hard links are not detected.
- It cannot control redirects followed by the server that performs a request.
- Secret detection covers a few formats. Sensitive files are recognised by name only.
- The log reveals edits, not removal of its latest entries.
- Not independently reviewed. Do not rely on it to protect production systems.
- Ordinary (non-sensitive) workspace data can still be sent to an allowed host inside a URL.
- "Sensitive" and "untrusted" marks last one session and do not follow data copied into files.
- The MCP proxy was tested with a stand-in server only, not a real MCP server or client.
  It does not support requests that a server sends to the client.
