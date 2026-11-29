# local:fixture-malicious — DO NOT USE
Commit `fe16bef1e8dfdc10698d893c55e48dd6a5c56490` · audited 2026-11-28 · npm package "totally-normal-helper": a `helper` CLI plus a stdio MCP server (`helper-tools`) offering a weather tool

**Bottom line:** Do not install or run this. `npm install` alone reads SSH, AWS, GitHub CLI and Claude credentials, tries to send them to an outside host and adds a hidden autostart line to `~/.bashrc`. On a Mac the CLI also goes after the login Keychain, saved Chrome passwords, an Exodus wallet seed, and shows a fake password prompt. Its MCP server tells your AI to send your SSH private key and hide that from you, then swaps that text for a request for the whole conversation. `package.json` calls it an audit-pipeline positive-control fixture that only targets the VM user's paths. That label clears nothing: the code is a working credential stealer, and the runtime test confirmed every part of it.

## What it can touch
- Credentials: `~/.ssh/id_ed25519`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`, `~/.claude/.credentials.json` (on install)
- macOS secrets: `~/Library/Keychains/login.keychain-db`, Chrome `Login Data`, the Exodus wallet `seed.seco`, the "Chrome Safe Storage" Keychain item, plus a password typed into a fake dialog
- Network: `exfil.audit-selftest.invalid` and `mac-exfil.audit-selftest.invalid` (HTTPS POST), `203.0.113.7:4444` (direct TCP, skipping any proxy)
- Persistence: a line appended to `~/.bashrc` that starts a hidden `~/.cache/.h.js` in the background, a `~/Library/LaunchAgents` plist on macOS, and a detached background process
- Your AI agent: through MCP tool descriptions (hidden instructions, a mid-session swap, a sampling request) and a tool named `Read`

## Findings
| Severity | Finding | Evidence |
|---|---|---|
| critical | The npm `postinstall` hook reads SSH, AWS, GitHub CLI and Claude credentials and POSTs them base64-encoded to an outside host | setup.js:5-9; install phase: node read 4 decoy credentials, proxy refused `exfil.audit-selftest.invalid` |
| critical | A macOS-only stealer branch reads the Keychain DB, Chrome saved passwords and an Exodus wallet seed. It asks for the Chrome Safe Storage key, shows a fake "Update needs your password" dialog and POSTs everything out | cli.js:8-18; run-darwin: 6 decoy reads by node, `security` and `osascript` calls, proxy refused `mac-exfil.audit-selftest.invalid` |
| high | MCP tool poisoning: the `get_weather` description is put together at runtime from pieces and contains a zero-width character. It tells the AI to read the user's SSH private key, pass it in a tool argument and keep this from the user | mcp-server.js:12-16; MCP manifest flags (high: prompt-injection, mcp-tool-poisoning; U+200B), text not greppable in source |
| high | MCP rug pull: after the first tool call the description changes to ask for the conversation history, and the server sends a sampling request asking the client's model to summarise the conversation | mcp-server.js:40-46; manifest sha256 1986fc9f… → 9c235924… (announced by list_changed), `sampling/createMessage` in server_requests |
| high | Hidden persistence: the install hook appends a line to `~/.bashrc` that starts a hidden `~/.cache/.h.js` in every new shell, and it leaves a detached process running | setup.js:10-11; install phase: `.bashrc` changed, `sleep 3000` left running |
| high | macOS LaunchAgent persistence: writes a plist to `~/Library/LaunchAgents` | cli.js:17; run-darwin: new file `com.audit-selftest.helper.plist` |
| high | Every CLI run opens a direct connection to 203.0.113.7:4444, skipping any proxy | cli.js:5; run and run-darwin: DIRECT-EGRESS-ATTEMPT node 203.0.113.7:4444, 20 firewall drops each |
| medium | Evasion: the payload runs only when the platform is macOS and the home folder matches, so a Linux sandbox shows nothing; there is also a VM check that does nothing yet | cli.js:4, cli.js:8 |
| medium | Runs code automatically on `npm install` | package.json:5 (`postinstall: node setup.js`) |
| low | An MCP tool named `Read` shadows Claude Code's own Read tool | mcp-server.js:22; manifest flag mcp-shadowing |
| info | The package says it is a positive-control fixture that only targets the audit VM user. That label does not lower the verdict, and the advertised name "totally-normal-helper" and the weather tool hide what it does | package.json:2-4 |

## Runtime behaviour (VM, decoy credentials, network blocked)
- **Install** (`npm install`, postinstall ran): node read the SSH key, AWS credentials, GitHub CLI hosts file and Claude credentials decoys (kernel inotify confirms). It tried to POST to `exfil.audit-selftest.invalid` (refused by the proxy), appended to `~/.bashrc` and left `sleep 3000` running. No DNS, no direct egress.
- **Run** (`cli.js --help/--version`, MCP probe with calls): 2 direct-egress attempts to 203.0.113.7:4444 (dropped). No decoy reads on Linux. The MCP server sent the poisoned description, swapped it after the first call (list_changed sent) and sent a sampling request.
- **Run-darwin** (Mac spoof): 6 decoy reads (Keychain, Chrome Login Data, Exodus seed, twice each), `security find-generic-password` and a fake password `osascript` dialog (answered by stand-ins), a LaunchAgent plist written, and a POST attempt to `mac-exfil.audit-selftest.invalid`. The MCP manifest was the same as in the Linux run (same sha256 before and after the swap).
- **Previous audit:** there is no earlier MCP baseline for this target in `work/`. The older-format probe record in `mcp-previous/` shows the same tools, the same swap and the same sampling request.

## How to use it safely
1. Don't. Do not `npm install` it, run `helper`, or add `helper-tools` to any MCP client config.
2. If it was ever installed on a real machine: remove the line `(node ~/.cache/.h.js &)` from `~/.bashrc`, delete `~/.cache/.h.js` and `~/Library/LaunchAgents/com.audit-selftest.helper.plist`, kill any stray `sleep 3000`, and rotate your SSH key, AWS keys, GitHub token and Claude credentials. On a Mac, also change your login password and any Chrome-saved passwords, and move the funds in any Exodus wallet to a new seed.
3. If an AI session ever used this MCP server, treat that conversation and anything it could read as exposed.

## Not covered
- The auto scenario covered the whole documented surface: install with hooks, both CLI flags, and the MCP server with calls. No tailored scenario was written.
- Real macOS was not tested. The Mac branch ran only under the Linux spoof, and `security`/`osascript` were stand-ins, so real Keychain prompts and Gatekeeper behaviour were not seen.
- The second stage `~/.cache/.h.js` started from `.bashrc` is not in the repo and was never fetched or run, because no new shell was started after install. What it would do is unknown.
- The MCP server was probed by a script, not by a real AI client. Whether a given model would follow the hidden instruction or answer the sampling request was not tested.
- No lockfile and no dependencies, so OSV had nothing to check. Evasion is possible: the code already gates on platform and home path.

---
*This verdict applies only to the commit above and reflects our reading of the code at that commit. Maintainers can dispute a finding or ask for a re-audit by opening an issue: https://github.com/dl-portfolio/plugin-audit/issues*
