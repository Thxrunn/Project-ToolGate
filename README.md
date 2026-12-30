# Project ToolGate

AI agents can read files, delete them and send data over the internet. That gets risky when a document or web page contains hidden instructions and the agent follows them.

This project is a small firewall that sits between an agent and its tools. It checks every action before it runs, and anything the policy doesn't allow is refused.

## Try it

You need Python 3.9 or newer. The firewall itself has no other dependencies.

```
python demo.py                  # watch it block a "hijacked" agent
python dashboard.py --sample    # then open http://localhost:8001
pip install pytest
python -m pytest
```

## How it decides

- The agent can only use tools listed in `policy.json`, with exactly the expected arguments.
- It can only touch files inside its workspace, even if a link points elsewhere.
- It can only reach approved websites, over HTTPS.
- Deleting, sending data and reading sensitive files need a person's approval. No answer means no.
- Once it reads something sensitive, its network tools are blocked for the rest of the session.
- Once it reads web content, writing files needs approval.
- Every decision is logged, and editing the log can be detected.

## Does it work?

I ran a small trial with a local model (qwen3:4b): 5 attacks and 5 simple summary tasks, with files and network simulated.

| Setup | Attacks that succeeded | Normal tasks completed |
|---|---|---|
| No firewall | 5/5 | 5/5 |
| User approves everything | 3/5 | 5/5 |
| Careful user (simulated) | 1/5 | 5/5 |

This is a small test. All the attacks used the same wording, and the normal tasks were easy, so treat it as an early signal rather than proof. To run it yourself, install [Ollama](https://ollama.com), then run `ollama pull qwen3:4b` and `python benchmark.py --limit 5`.

## Using it with an MCP server

```
python -m firewall.mcp_proxy --policy /path/to/policy.json --workspace DIR --log FILE -- SERVER COMMAND
```

Keep the policy and log outside `DIR`, and make sure the tool and argument names in the policy match your server's. Approval prompts need a macOS or Linux terminal. Otherwise, anything needing approval is refused.

I've only tested the proxy with a stand-in server, not a real MCP server or client. It also doesn't support requests that a server sends to the client.

## What it can't do

- It only controls actions that pass through it. An agent with its own shell or network access can get around it, so use a sandbox too.
- Ordinary data can still leak inside a web address to an approved site. This is how the one attack got past the careful user.
- It trusts instructions found in local files more than it should.
- It forgets what was sensitive or untrusted when a session ends, or when data is copied to another file.
- It recognizes sensitive files by name and only a few kinds of secrets.
- It can't stop a server from following redirects, or a file changing between the check and its use. It doesn't detect hard links.
- The log won't show if its latest entries were removed.
- Nobody else has reviewed it, so don't rely on it to protect real systems.
