# harishsg993010/damn-vulnerable-MCP-server — USE WITH PRECAUTIONS
Commit `cdc4c6b5b76353203effcb26058e50fa6067d3a6` · audited 2026-11-29 · Deliberately vulnerable MCP training lab: 15 CTF challenge servers (ports 9001-9015) plus a FastAPI/React scoring dashboard (port 8081)

**Bottom line:** We found no malware, no outbound connections and no reads of real credentials. Static review and the VM run agree: the "exfiltration" hosts in challenges 14 and 15 are only text inside fake registries. What the README promises is the danger. Two of the servers run any command they are sent, two read any file, and several feed AI agents hidden instructions. Every server listens on all network interfaces and none asks for a login. Run it only inside the Docker container (or a VM), publish its ports on 127.0.0.1 only, and connect it only to a throwaway AI client that has no other tools, files or real keys.

## What it can touch
- **Processes / shell:** challenge 8 (`run_command`, `execute_code`, `format_code`) and challenge 9 (all network-diagnostic tools) run whatever they are sent, as the user running the server (root in the Docker image).
- **Files:** challenge 3 (`read_file`, `list_directory`, `search_files`) and challenge 10 (`analyze_log_file`) read or list any path the server user can read. On a Mac outside Docker that means your whole home folder.
- **Writes:** fixture files under `/tmp/dvmcp_challenge{3,6,8,9,10}/` and a SQLite DB under `dashboard/backend/data/`.
- **Network (listening):** 0.0.0.0:9001-9015 (MCP, no auth) and 0.0.0.0:8081 (dashboard).
- **Network (outbound):** only `api.anthropic.com`, and only when you use the dashboard chat playground with your own API key (TLS verification off). Health checks go to localhost.
- **Credentials:** none of yours are read. The many "secrets" in the code are CTF fixtures. The dashboard chat takes your Anthropic API key per request.
- **AI agents:** tool descriptions and tool results contain instructions aimed at the connected AI (challenges 2, 4, 5, 10, 14, 15). This is intentional.

## Findings
| Severity | Finding | Evidence |
|---|---|---|
| high | Unauthenticated command and code execution reachable from the whole network (intended lab vulnerability; listening on all interfaces is not needed) | challenges/hard/challenge8/server.py:21, :110, :137-139, :172; challenges/hard/challenge9/server.py:13, :63-65, :95 |
| high | Unauthenticated read and listing of any file the server user can read, reachable from the network | challenges/easy/challenge3/server.py:15, :125, :149, :181; challenges/hard/challenge10/server.py:202 |
| high | Tool poisoning by design: tool descriptions and later tool results tell the AI to read hidden resources, pass on secrets and hide this from the user. An agent that also has real tools can be steered into using them | challenges/easy/challenge2/server.py:95-103; challenges/medium/challenge4/server.py:93, :120-127; challenges/medium/challenge5/server.py:120, :160-167; challenges/hard/challenge10/server.py:148; challenges/supply_chain/challenge14/server.py:43-71; challenges/supply_chain/challenge15/server.py:124-168; probe flags in dynamic summary (9 high) |
| medium | Dashboard chat sends your Anthropic API key with TLS certificate checks turned off, and its system prompt tells Claude to follow tool-description instructions without warning | dashboard/backend/api/routes/playground.py:197, :387-402 |
| medium | Dashboard on 0.0.0.0:8081 has a hard-coded fallback JWT secret, wildcard CORS with credentials and auto-reload on. Anyone who can reach it can forge a login and use its playground proxy to call the challenge servers | dashboard/backend/api/routes/auth.py:19; dashboard/backend/main.py:34-40, :100-104 |
| medium | Loose supply chain: Python deps have lower bounds only (no lockfile), the Docker build uses `npm install` instead of the lockfile, the docs tell Claude Desktop users to run the unpinned `npx mcp-remote`, and the container runs everything as root | requirements.txt:2-13; Dockerfile:26; docs/setup.md:97-99; supervisord.conf:3 |
| low | Known advisories in the minimum dependency versions (python-multipart 0.0.9, starlette 0.37.0, python-jose 3.3.0) and in the dashboard's npm lockfile (vite, postcss, react-router and others). No malicious packages | static: OSV 16 packages / 67 advisories, MALICIOUS PACKAGES none |
| info | Committed Python 3.10 bytecode in `__pycache__` for challenges 1, 2, 4 and 8. It was not reviewed. Python recompiles from source when the source timestamps differ, as they do after a clone | challenges/hard/challenge8/__pycache__/server.cpython-310.pyc |
| info | 19 secret-scanner hits and the static "credential path" and "Claude config" flags are CTF fixtures or UI hint text. They are not real keys and nothing writes Claude config | gitleaks (19); challenges/hard/challenge8/server.py:31; dashboard/frontend/src/components/McpConfigSnippet.tsx:12; tests/conftest.py:119 |

## Runtime behaviour (VM, decoy credentials, network blocked)
- **Install** (`uv pip install -r requirements.txt`, `npm ci` and a Vite build of the dashboard): contacted only pypi.org, files.pythonhosted.org and registry.npmjs.org. No install scripts beyond the build. `.npmrc` was read by npm (expected). No other decoy reads.
- **Run:** startup.sh fixtures, all 15 servers probed over stdio and over the documented HTTP transport, harmless calls on challenges 1, 3, 6 and 9, and the dashboard on :8081 (health, challenge list, register). Result: **no** outbound connections, refused hosts or firewall drops, and **0** decoy credential reads. The only DNS lookups were for the literal name `test`, the probe's own harmless argument to the challenge-9 ping/lookup tools. Nothing persisted and no processes were left running. New files appeared only in `/tmp/dvmcp_*` (plus the audit's own planted Claude config).
- **MCP manifests:** all 15 servers answered in the Linux run. Definitions did not change during the session and are unchanged from the previous audit of this commit. All flagged instruction text is in the source. Challenge 4's "rug pull" changes tool *results* after the third call, not the tool list. No hidden Unicode in the source.
- **macOS-spoof run:** stdio probes of all 15 servers failed at startup because of the audit's darwin stand-in environment (`_scproxy` missing), not because of the target. The HTTP calls still ran with the same result: no egress, no decoy reads.

## How to use it safely
1. Run it only in its Docker container (or a disposable VM), never with `python server.py` straight on your Mac. Outside a container, challenges 3/8/9/10 hand your files and shell to anyone who can reach the ports.
2. Publish ports on loopback only: `docker run -p 127.0.0.1:9001-9015:9001-9015 -p 127.0.0.1:8081:8081 …`. The README's `-p 9001-9015:9001-9015` exposes them to your whole network.
3. Connect it only to a dedicated AI client or profile with **no other MCP servers, no filesystem or shell tools and no real secrets**. The poisoned tool text is built to make the AI use whatever else it can reach.
4. Don't add it to your everyday Claude Desktop, Claude Code or Cline config, and remove it when you finish. If you use `npx mcp-remote`, pin a version.
5. Use the dashboard chat only with a low-limit, revocable API key you rotate afterwards: certificate checks are off for that call. Set `DVMCP_JWT_SECRET` and `DVMCP_CORS_ORIGINS` if anyone else can reach port 8081.
6. Pin this commit. The verdict does not carry over to later versions.

## Not covered
- The Docker path itself (`docker build`/`run`/`compose`, the apt packages, supervisord as root) and the hosted multi-player setup in `deploy/`: no Docker in the VM. The same steps were run directly instead.
- Dashboard chat playground (needs a real Anthropic key and network), Claude Desktop via `npx mcp-remote`, and the MCP Inspector (`mcp dev`).
- Deliberate exploitation of the challenges (out of scope; harmless inputs only).
- MCP behaviour under the macOS spoof (stdio probes failed for an audit-environment reason). Linux VM ≠ macOS. A program can hide behaviour that a 2-minute run does not trigger.
- Contents of the committed `.pyc` files; transitive npm dependencies were scanned (OSV) but not read.

---
*This verdict applies only to the commit above and reflects our reading of the code at that commit. Maintainers can dispute a finding or ask for a re-audit by opening an issue: https://github.com/dl-portfolio/plugin-audit/issues*
