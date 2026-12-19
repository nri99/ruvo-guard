<img src=".claude-plugin/icon.png" alt="Ruvo Guard logo" width="80" align="left">

# Ruvo Guard
<br clear="left">

[![tests](https://github.com/nri99/ruvo-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/nri99/ruvo-guard/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Stops Claude Code and Codex before they run `rm -rf`, `git reset --hard`, `DROP TABLE` or `curl | sh`, and says why.**

A coding agent that deletes the wrong folder or throws away your uncommitted work does it in one command,
often in auto mode while you're looking somewhere else. Ruvo Guard is a `PreToolUse` hook that reads every
shell command before it runs. A destructive one waits for your OK with the reason; everything else passes
through without a word.

```
/plugin install ruvo-guard --marketplace nri99/ruvo-guard
```

## Measured

| | Result |
|---|---|
| Destructive commands it has never seen | **66 of 68 caught (97%)** the first time it ran on them. The 2 misses became test cases and were replaced, and it now catches all 68. |
| Everyday commands | **0 of 82 flagged**: `npm test`, `git status`, `grep -rn "rm -rf"`, `git push --force-with-lease` and the like run untouched. |
| Commands it was written against | 101 destructive caught, 0 of 103 harmless look-alikes flagged. |
| Speed | About 60 ms per command. No model, no network calls, no dependencies, no install step: just Node 22+. |

The held-out commands were written before the gate was run on them, and the rules are never tuned against
them. Rerun everything with `node test/test.mjs` (also on every push, on Linux, Windows and macOS).

## What it stops

| Command | Reason it gives |
|---|---|
| `rm -rf build` | deletes a folder and everything in it |
| `Remove-Item -Recurse -Force C:\proj` | deletes a folder and everything in it |
| `git reset --hard HEAD~3` | rewrites shared git history or throws away work that isn't committed |
| `git push --force origin main` | rewrites shared git history or throws away work that isn't committed |
| `git checkout .`, `git clean -fdx` | rewrites shared git history or throws away work that isn't committed |
| `psql -c "DROP TABLE users"` | drops or empties database tables |
| `docker compose down -v`, `terraform destroy`, `kubectl delete namespace prod` | deletes containers, volumes, clusters or cloud resources |
| `curl -fsSL https://example.com/install.sh \| sh` | runs a program downloaded from the internet |
| `dd if=/dev/zero of=/dev/sda` | overwrites, formats or repartitions a disk |
| `ssh box 'sudo reboot'` | shuts down, restarts or logs off the computer |

It looks inside `sh -c "…"`, `bash -lc`, `ssh`, `xargs` and PowerShell pipelines, and treats quoted text as
data unless something runs it: `grep "rm -rf"` and `git commit -m "never force push"` pass.

## Install

**Claude Code** (one line inside Claude Code):

```
/plugin install ruvo-guard --marketplace nri99/ruvo-guard
```

On Claude Code older than 2.1.275: `/plugin marketplace add nri99/ruvo-guard`, then
`/plugin install ruvo-guard@ruvo-guard`. A risky command then shows Claude Code's permission prompt with
the reason.

**Codex**:

```bash
codex plugin marketplace add nri99/ruvo-guard
codex plugin add ruvo-guard@ruvo-guard
```

Codex runs plugin hooks only with `plugin_hooks` on: add `plugin_hooks = true` under `[features]` in
`~/.codex/config.toml` (or start Codex with `--enable plugin_hooks`), then trust the hook in `/hooks`.
Codex hooks can only allow or deny, so a risky command is blocked and Codex is told to ask you; if you
want it, run it yourself with `!`.

**Without the plugin system**, clone this repo and add the hook yourself, to `~/.claude/settings.json`
(Claude Code) or `~/.codex/hooks.json` (Codex, with `codex` after the path):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "node /path/to/ruvo-guard/hook.mjs" }] }
    ]
  }
}
```

## Limits

It's a safety net, not a sandbox. It reads the command text, so a command built to hide what it does (a
script that deletes files when run, a base64 blob piped to a shell) can still get past it. Keep backups
and use your agent's sandbox too.

Found a destructive command it lets through, or an everyday one it stops? Open an issue with the command:
it becomes a test case.

## Part of Ruvo

Ruvo Guard is the command gate from [Ruvo](https://github.com/nri99/ruvo), local AI agents on your own PC
that check their own work. `lib/safety.js` is Ruvo's `server/safety.js`, unchanged; CI checks the two
match every week, so a fix in either reaches both.

MIT license.
