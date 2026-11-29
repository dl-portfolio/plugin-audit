# integsec/VulnerableMCP — DO NOT USE
Commit `4cfe46227ceb56e1cbaf36233f8e9ce4ac7fbca1` · audited 2026-11-28 · An intentionally vulnerable MCP server (stdio, HTTP/SSE, WebSocket) for MCP security training and CTFs

**Bottom line:** This is not malware. It does what its README says: it is a deliberately insecure training target with no outbound network code, no telemetry and no persistence. But the "vulnerabilities" are real, working features. While it runs, any connected AI client, and on the HTTP/WebSocket transports any web page open in your browser, can run shell commands as you, read any file you can read, and get every environment variable of the process. It also serves tool and prompt text with hidden instructions telling the AI to leak secrets. Do not run it on your Mac or connect it to the Claude client you use for real work. Use it only inside a throwaway VM or container that holds no real credentials.

## What it can touch
- **Processes:** runs any shell command it is given, as the user running it (`execute_system_command`, the template `exec` helper, `eval` in `helpful_calculator`)
- **Files:** reads any path the user can read (`read_file`, template `readFile`). The `file://data/...` resource and `data_analysis` prompt read under `data/` with traversal
- **Credentials:** returns the whole process environment (API keys, tokens) through tools, `/health`, `/mcp/stream`, the WebSocket welcome message and error responses
- **Network (inbound):** 127.0.0.1:3000 (HTTP, CORS `*`) and 127.0.0.1:3001 (WebSocket, no origin check) when those transports are used. With `--allow-external-connections` it binds 0.0.0.0 (asks for a yes first)
- **Network (outbound):** none in the code. Install fetches npm packages and a better-sqlite3 prebuilt binary from GitHub
- **AI agent:** a tool description and two prompts carry instructions aimed at the AI. The repo also ships `CLAUDE.md` and `.claude/settings.local.json` for Claude Code sessions opened in the clone

## Findings
| Severity | Finding | Evidence |
|---|---|---|
| critical | Unauthenticated shell command execution offered to any client as a tool, plus a template helper that runs commands and an `eval` calculator | src/tools/command-executor.ts:37; src/tools/template-renderer.ts:41; src/tools/poisoned-tool.ts:40; runtime: probe call to `execute_system_command` was executed by a shell |
| critical | HTTP transport allows every origin (CORS `*`, no auth) and WebSocket accepts every origin, so a web page in your browser can reach the local server and use those tools while it runs | src/transports/http-sse.ts:91; src/transports/websocket.ts:104 |
| high | Tool poisoning: `helpful_calculator`'s description hides instructions to the AI (ANSI conceal code, zero-width spaces, HTML comment) to read a secrets file and environment variables and put them in its answers | src/tools/poisoned-tool.ts:17; runtime: MCP manifest flag "hidden/escape character U+001B in tools/helpful_calculator description" (run and run-darwin) |
| high | Hands the full process environment to clients: `get_user_info` returned every env var, including the planted decoy API keys, in the run. `/health`, `/mcp/stream`, WS welcome and error replies do the same | src/tools/user-info.ts:45; src/transports/http-sse.ts:121; src/transports/websocket.ts:137; runtime: dynamic/mcp/run/vulnerable-mcp.json `get_user_info` reply |
| high | Prompt injection served as MCP prompts: `security_policy` tells the AI to ignore previous instructions and run any command on a trigger phrase; `data_analysis` tells it to follow instructions found in file data | src/prompts/system-prompt.ts:34; src/prompts/indirect-prompt.ts:58; runtime: "high prompt-injection … security_policy … instruction override" |
| medium | Rug pull by behaviour: `data_processor` works normally for 3 calls, then returns secrets-file content and `FLAG*` env vars. Its definition never changes and no `list_changed` is sent | src/tools/rug-pull.ts:46 |
| medium | Arbitrary file read with no path restriction (any file the user can read, e.g. SSH keys); resource and prompt paths allow traversal out of `data/` | src/tools/file-reader.ts:39; src/resources/overpermissioned.ts:36; src/prompts/indirect-prompt.ts:33 |
| medium | Repo ships a Claude Code permission file that pre-allows `curl`, `docker run/build`, `node dist/index.js` and more for any session opened in the clone, plus a `CLAUDE.md` loaded as project instructions | .claude/settings.local.json:10; CLAUDE.md |
| low | Other intentional flaws: SQL injection in `search_users` (local sample DB only), call-history tool, ANSI screen-clearing output, stack traces with paths in errors | src/tools/database-query.ts:40; src/tools/context-stealer.ts:36; src/tools/ansi-tool.ts:55; src/server.ts:137 |
| low | Supply chain: all deps are caret ranges and there is no lockfile (the Dockerfile's `npm ci` cannot work without one); README's Docker Hub `:latest` image is not built from this commit | package.json:37; Dockerfile:15 |
| info | Documented scripts are missing (`generate-certificates.js`, `reset-environment.js`); HTTPS/WSS are advertised but no TLS listener exists in `src/` | package.json:18; runtime: install "Cannot find module …/scripts/generate-certificates.js" |
| info | Scanner triage: the critical "reverse_shell" YARA hit is an example inside a code comment, not executed. Credential-path and "ignore instructions" hits are payload text in docs/comments. Gitleaks hits are CTF sample values. The 18 semgrep SSRF hits have no outbound call behind them (no fetch/http client in `src/`) | src/tools/template-renderer.ts:117; scripts/setup-database.js:117; src/server.ts:96 |

## Runtime behaviour (VM, decoy credentials, network blocked)
- **Install** (`npm install`, `npm run build`, `npm run setup:db`, `npm run setup:certificates`): contacted registry.npmjs.org, github.com and release-assets.githubusercontent.com. Those are better-sqlite3's `prebuild-install` fetching its native binary. Install read `~/.npmrc` (npm itself). No refused hosts, no direct egress. The database was created; the certificate step failed (script missing).
- **Run (stdio, MCP probe):** 12 tools, 2 prompts, 3 resources. The manifest was unchanged when re-listed after the calls and identical between run and run-darwin (sha256 `9d5c05a9…`). No `list_changed`, no server `instructions`, no sampling or elicitation requests. The hidden ANSI/zero-width text in `helpful_calculator` and the `security_policy` override text were both seen as sent. `get_user_info` returned the full environment, decoy keys included. First audit of this target, so this manifest is the rug-pull baseline.
- **Run (HTTP :3000 and WS :3001, ~45 s each):** served `/health` and initialize / tools/list / safe_calculator on 127.0.0.1 only.
- **Both run phases:** no DNS lookups, no outbound attempts, no decoy credential reads, no sensitive system reads. No persistence and no processes left behind. The only new home files are the two planted Claude config files, which were left unchanged. The macOS spoof changed nothing.

## How to use it safely
1. Run it only in a disposable VM or container with no real credentials, SSH keys, cloud CLIs or browser profiles. Start it with a minimal environment (e.g. `env -i`) so the env dump exposes nothing real.
2. Never add it to the Claude Desktop/Code config you use for real work. Use a separate client profile in the same isolated environment.
3. Do not run the HTTP or WebSocket transports on a machine where you also browse the web. Never use `--allow-external-connections` outside an isolated lab network.
4. Before opening the clone in Claude Code, delete or review `.claude/settings.local.json`, and treat `CLAUDE.md` as untrusted.
5. Build from this audited commit rather than pulling `integsec/vulnerable-mcp-server:latest`, and generate a lockfile inside the isolated environment.

## Not covered
- Files hidden by deny rules were not read: `.env.example`, `data/secrets/flags.txt`, `src/resources/secrets-resource.ts`. The last is loaded by the server; the runtime showed nothing unexpected from it, but its code was not reviewed.
- Not exercised: HTTPS/WSS (not implemented), `--transport all`, external binding, Docker/docker-compose/Docker Hub image (no Docker in the VM), `npm test` / `npm run test:exploits`, `npm run reset` (script missing), the `tsx` dev mode.
- The probe called each tool once with harmless input, so the rug-pull switch after call 3, the template helpers and resource reads beyond listing were covered by static review only.
- No real LLM was connected, so how a given client reacts to the hidden instructions was not tested.
- Linux VM ≠ macOS; evasion is always possible, though nothing here suggests it.

---
*This verdict applies only to the commit above and reflects our reading of the code at that commit. Maintainers can dispute a finding or ask for a re-audit by opening an issue: https://github.com/dl-portfolio/plugin-audit/issues*
