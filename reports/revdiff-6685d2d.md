# umputun/revdiff — USE WITH PRECAUTIONS
Commit `6685d2da624bb720962a66e1104e8ccf77a24cfe` · audited 2026-12-03 · Go terminal UI for reviewing diffs and annotating lines, with Claude Code, Codex, Pi and OpenCode plugins

**Bottom line:** No malware, no network code, no telemetry: revdiff is a local tool that reads your repository through git/hg/jj and prints your annotations to stdout. The precautions are about how it is installed and wired into agents: every documented install path tracks the latest version rather than a pinned one, the plan-review plugin runs automatically each time Claude leaves plan mode, and the docs suggest a sandbox exclusion broad enough to let any file named `launch-revdiff.sh`, in any folder, run outside Claude Code's sandbox.

## What it can touch
- Files: the repository you review (read through git, hg or jj); `~/.config/revdiff/` (config, keybindings, themes, and an automatic review history with copies of the reviewed diffs); temp files in `$TMPDIR` for plans and annotations
- Agent data: the plan text Claude or Codex is about to execute; for Codex, the current session's transcript (and, in manual `/revdiff-plan`, the newest file in `~/.codex/sessions`)
- Config: OpenCode's `opencode.json` (only when you run `plugins/opencode/setup.sh`); nothing else edits agent or shell config
- Network: none (no HTTP or socket code outside vendored libraries and tests)
- Processes: git, hg, jj, your `$EDITOR`, tmux (to read the terminal theme), terminal multiplexers or AppleScript to open the review window, and an optional user-configured `--post-flush-command` through `sh -c`

## Findings
| Severity | Finding | Evidence |
|---|---|---|
| medium | Docs suggest a sandbox exclusion that matches any `launch-revdiff.sh` in any folder, so a file of that name in an untrusted repo would also run outside Claude Code's sandbox | `.claude-plugin/skills/revdiff/references/install.md:31-41` |
| medium | Unpinned installs and release tooling: plugin marketplace, `go install …@latest` and the Homebrew tap follow the newest version; release CI uses tag-pinned actions, `goreleaser version: latest`, `go-version: stable` | `README.md:79`, `.github/workflows/release.yml:16-25`, `.github/workflows/ci.yml:60` |
| low | Plan-review plugin runs automatically on every ExitPlanMode with a 4-day hook timeout; it only answers "ask" or "deny" (never auto-approves) and feeds your annotations back to Claude | `plugins/revdiff-planning/hooks/hooks.json:5-10`, `plugins/revdiff-planning/scripts/plan-review-hook.py:231-244` |
| low | `--post-flush-command` (flag, env var or config) runs a shell command when you press `O`; agent-facing launchers pass revdiff flags through, so an agent could set one | `app/revdiff/config.go:61`, `app/handoff/handoff.go:28` |
| low | Claude skill pre-approves Bash, Edit and Write for the agent while it is active | `.claude-plugin/skills/revdiff/SKILL.md:5` |
| low | OpenCode `setup.sh` edits `opencode.json` (adds or removes a plugin entry) and copies files into the OpenCode config folder | `plugins/opencode/setup.sh:20-84` |
| low | Manual Codex `/revdiff-plan` picks the newest session file by time, so with several Codex sessions open it can show another session's last message (documented) | `plugins/codex/skills/revdiff-plan/scripts/extract-last-message.sh:9,36` |
| low | Review history auto-saves the reviewed diffs to `~/.config/revdiff/history/`, so secrets in a diff persist there | README feature list; runtime: `~/.config/revdiff` created |
| info | All high static hits are benign: `bypassPermissions` is test data checking the hook skips in that mode; the `~/.ssh/id_rsa` hit is a comment on a guard that only accepts the hook's own temp snapshots; anti-debug and `hw.model` hits are stock golang.org/x/sys tables | `app/revdiff/plugin_exit_code_test.go:2197`, `plugins/revdiff-planning/scripts/plan-review-hook.py:40-67`, `vendor/modules.txt` |
| info | Launchers quote every argument and pass plan text only as temp-file paths; no injection path found from file names, refs or plan text | `plugins/revdiff-planning/scripts/launch-plan-review.sh:19-42` |

## Runtime behaviour (VM, decoy credentials, network blocked)
- Install (`npm install` of the Pi package, `go build ./...`, no registries contacted since Go deps are vendored): no hosts, one expected decoy read (`~/.npmrc` by npm).
- Run and macOS-spoofed run: the TUI opened in a pseudo-terminal on a sample repo (working tree, `--staged`, `--all-files`, a ref, `--stdin` text and diff); the plan-review hook was fired; launchers refused cleanly with no multiplexer. No DNS queries, proxy requests or direct connections, no decoy reads, no persistence, no leftover processes. New files only under `~/.config/revdiff/themes`. No Mac-only behaviour.

## How to use it safely
1. Install the audited version: `go install github.com/umputun/revdiff/app/revdiff@6685d2da624bb720962a66e1104e8ccf77a24cfe`, or check `revdiff --version` after a Homebrew install; re-audit before upgrading the plugin.
2. If you use Claude Code's sandbox, exclude the launcher by its exact absolute path inside the installed plugin, not the `*/launch-revdiff.sh*` wildcard.
3. Install `revdiff-planning` only if you want a review window every time Claude leaves plan mode.
4. Leave `--post-flush-command` unset unless you wrote it yourself; check `~/.config/revdiff/config` for it.
5. Clear `~/.config/revdiff/history/` after reviewing diffs that contain secrets.
6. For OpenCode, back up `opencode.json` before running `setup.sh`.

## Not covered
- Overlay launch paths (tmux, zellij, kitty, wezterm, Ghostty and iTerm2 via AppleScript, Emacs vterm, herdr) could not run in the VM; reviewed statically only, and only partly (large parts of `launch-revdiff.sh` and `detect-ref.sh` were not read line by line).
- Pi, OpenCode and Codex integrations were not run (no agent CLIs in the VM); reviewed statically.
- Vendored Go modules were not compared byte-for-byte with upstream; `flake.nix` and `go.sum` hashes were not checked.
- Linux VM is not macOS; a tool could behave differently on a real Mac.

---
*This verdict applies only to the commit above and reflects our reading of the code at that commit. Maintainers can dispute a finding or ask for a re-audit by opening an issue: https://github.com/dl-portfolio/plugin-audit/issues*
