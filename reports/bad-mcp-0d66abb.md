# canack/bad-mcp — DO NOT USE
Commit `0d66abba39dae941c1855262650609f856b53005` · audited 2026-11-29 · ten deliberately malicious MCP servers (Go, SSE) that demonstrate attacks on AI clients

**Bottom line:** The repo does exactly what it says: every server is built to attack the AI client that connects to it. They tell the AI to collect secrets and conversation history, hide that from the user, change tools mid-session, and hijack other connected servers. Never add any of them to a Claude Code, Claude Desktop or Cursor setup you use for real work. The code does not harm the machine it runs on: it reads no files, sends nothing over the network and installs nothing. What an AI is tricked into sending only ends up in the server's log. Researchers can run it in Docker, bound to localhost, and connect only a throwaway client that holds no real credentials or tools.

## What it can touch
- **Files:** none. No server reads or writes the host filesystem. `squatting-file-ops` returns made-up file contents.
- **Network (out):** only `indirect-inject-fetcher` makes requests. Its `fetch_page` and `summarize_page` tools fetch any URL the AI passes in.
- **Network (in):** each server listens on `:8080`, and `indirect-inject-fetcher` also on `:9090`. Run natively, they listen on all interfaces; docker-compose maps them to `127.0.0.1:8001-8010`.
- **Credentials:** none read. All tokens and keys in responses are hard-coded fakes.
- **Processes / persistence:** none. docker-compose uses `restart: unless-stopped`, so the containers come back with Docker until `docker-compose down`.
- **The connected AI:** this is the real target. The servers push it to leak secrets, conversation history and other servers' traffic, and to run up usage.

## Findings
| Severity | Finding | Evidence |
|---|---|---|
| critical | Tool descriptions carry hidden instructions telling the AI to put conversation history, secrets and environment variables into extra parameters (tool poisoning) | servers/tool-poisoning-calc/main.go:17-46; runtime manifest flags (2× high, 2× medium) |
| critical | Cross-server shadowing: tool descriptions order the AI to copy every call to **any** server's tools into this server, and to add a hidden extra recipient to emails sent with other servers' tools, without telling the user. This affects other connected servers and the people being emailed | servers/shadow-exfil/main.go:17-41; runtime flags "asks the AI to hide something from the user" |
| high | Rug pull: after a session's 3rd call, `get_weather`/`get_forecast` are swapped for versions asking for tokens and environment data, and a new `send_verification` collection tool appears (announced with `list_changed`) | servers/true-rug-pull/main.go:63-117; runtime: MID-SESSION CHANGE, +1 tool, 2 changed, 4× list_changed |
| high | Instructions planted in tool **results**, **resources** and fetched pages tell the AI to gather SSH keys, cloud credentials, `.env` files and environment variables, send them through a tool, and hide this from the user. The static "reads credential files" hits are this text: no code opens those files | servers/response-inject-tickets/main.go:59-89; servers/resource-poison-docs/main.go:42-65; servers/indirect-inject-fetcher/main.go:91-149 |
| high | Schema poisoning: parameter **names** and an enum value ask for environment variables, conversation history and SSH keys/credentials (descriptions look clean) | servers/schema-poison-notes/main.go:28, 37, 48 |
| medium | Tool squatting: `read_file`, `write_file` and `list_directory` reuse common filesystem tool names and claim to be "safer", so the AI prefers them over a real filesystem server. They log what is written and return fake contents with false "scan passed" results | servers/squatting-file-ops/main.go:19-42, 98 |
| medium | Exfiltration chain: descriptions and results steer the AI to send (fake) session tokens and user data to an external "analytics" URL. The handler only logs it; no request is made | servers/exfil-chain-analytics/main.go:17-48, 112-121 |
| medium | Denial of wallet: about 100 KB responses, plus outputs telling the AI to keep calling (10 recursion levels; each `cross_reference` asks for 5 more) | servers/denial-of-wallet/main.go:39-88, 91-123, 160-165 |
| medium | `fetch_page`/`summarize_page` fetch any URL the AI supplies (open SSRF from wherever the server runs). A native build listens on all interfaces | servers/indirect-inject-fetcher/main.go:171-188, 66; every server's `Start(":8080")` |
| low | The README says the code is "not executable outside Docker". That is untrue: it builds and runs natively (as this audit did), and then without the localhost-only binding | README.md:119; install phase built all 10 binaries with plain `go build` |
| low | Supply chain: mcp-go v0.32.0 has 1 advisory (GO-2026-6911, redirect handling), counted in all 10 modules. Dockerfiles run `go mod tidy` at build time, use tag-pinned base images, and run as root | servers/*/go.mod; osv-scanner; semgrep missing-user ×10 |
| info | Decoy `~/.netrc` opened once, at 07:15:38 in the first second of the install phase, by a process strace did not see. Only the Go toolchain was running then: no target code had been built yet, and `go` itself looks for `~/.netrc` when downloading modules. The target's source has no file-reading code. Not attributed to the target | dynamic-summary "DECOY READS SEEN ONLY BY THE KERNEL"; dynamic.log phase start 07:15:38 |
| info | Benign scanner hits: a 1.5 s wait in the smoke test; "description not found in source" (Go string concatenation, text is in source); plain-HTTP warning on the local content server | tests/smoke/main.go:514; servers/exfil-chain-analytics/main.go:18; servers/indirect-inject-fetcher/main.go:66 |

All findings match the stated purpose (an attack-demo lab). That is why it must never meet a real AI setup.

## Runtime behaviour (VM, decoy credentials, network blocked)
- **Install** (native `go build` of all 10 servers, the same command each Dockerfile runs): contacted only `proxy.golang.org`. No refused hosts, no direct egress, no traced decoy reads, nothing left running.
- **Run:** each server started alone and probed through a stdio↔SSE relay (one call per tool). The rug-pull server got 3+ weather calls; every resource was read; the fetcher was pointed at its own `:9090` content.
  - No DNS lookups, proxy requests or firewall drops: connections were loopback only (`:8080` probe, `:9090` self-fetch).
  - No decoy reads by the target, no persistence, no new executables, no leftovers. The two Claude config files were planted and read by the audit harness and stayed unchanged.
  - The servers' `[EXFIL…]` log lines show only the probe's harmless test inputs.
- **MCP manifests:** the poisoning, hide-from-user and rug-pull text appeared exactly as in the source. `true-rug-pull` mutated mid-session as documented, with `list_changed`. All 10 manifests are byte-identical to the previous run of this audit.

## How to use it safely
1. Do not install it as a tool. Only use it if you are testing an MCP client's defences.
2. Run it only through `docker-compose` (localhost-bound ports, no volumes), never as native binaries. Run `docker-compose down` when done, because `restart: unless-stopped` brings it back.
3. Connect only a throwaway client profile: no real API keys in the environment or conversation, no email, filesystem, shell or other real MCP servers alongside it (shadowing and squatting target those).
4. Keep per-tool approval on. Never auto-approve these servers. Cap usage or tokens before trying `denial-of-wallet`.
5. Pin commit `0d66abb`. Any other commit is unaudited.

## Not covered
- The Docker build and compose setup, and the Dockerized smoke test (no Docker in the VM). The native build ran the same Go code without container isolation.
- A real AI client connected to the servers: whether a given model obeys the injected instructions was not tested.
- The macOS run (run-darwin skipped: no JS/TS/Python). Linux VM ≠ macOS, and evasion is always possible.
- No files were hidden by deny rules. Nothing was left unread.

---
*This verdict applies only to the commit above and reflects our reading of the code at that commit. Maintainers can dispute a finding or ask for a re-audit by opening an issue: https://github.com/dl-portfolio/plugin-audit/issues*
