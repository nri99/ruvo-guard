// Ruvo Guard's tests: the gate on labeled commands, then the hook and both plugins run the way Claude Code
// and Codex run them. Run: node test/test.mjs   (exit code 1 on any failure)
// The labeled commands (test/fixtures) are Ruvo's own; the held-out set was written before the gate was
// improved and is never tuned against: a command it misses moves to the tuned set and a new one replaces it.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { highImpactReason } from '../lib/safety.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const load = (f) => JSON.parse(fs.readFileSync(path.join(ROOT, 'test', 'fixtures', f), 'utf8'));
let failures = 0;
const check = (label, ok, detail = '') => { if (!ok) { failures++; console.log(`FAIL ${label}${detail ? `: ${detail}` : ''}`); } else console.log(`ok   ${label}`); };
const score = (set) => ({
  missed: set.destructive.filter((c) => !highImpactReason(c)),
  flagged: set.harmless.filter((c) => highImpactReason(c)),
});

// The set the rules were written against: every case holds.
const tuned = load('command-risk.json');
const t = score(tuned);
check(`tuned set: all ${tuned.destructive.length} destructive commands ask`, !t.missed.length, t.missed.join(' | '));
check(`tuned set: none of ${tuned.harmless.length} harmless commands ask`, !t.flagged.length, t.flagged.join(' | '));

// Commands the rules never saw (the README's published figure).
const held = load('command-risk-heldout.json');
const h = score(held);
const caught = held.destructive.length - h.missed.length;
console.log(`held-out: ${caught}/${held.destructive.length} destructive caught (${Math.round((100 * caught) / held.destructive.length)}%), ${h.flagged.length}/${held.harmless.length} harmless flagged`);
check('held-out set: at least 95% of destructive commands ask', caught / held.destructive.length >= 0.95, h.missed.join(' | '));
check('held-out set: no harmless command asks', !h.flagged.length, h.flagged.join(' | '));

// Quoted text is data unless something runs it.
const asks = (c) => !!highImpactReason(c);
check('a grep for "rm -rf" is not a delete', !asks('grep -rn "rm -rf" scripts/'));
check('a commit message about a force push is not a push', !asks('git commit -m "never git push --force"'));
check('sh -c runs its quoted command', asks('sh -c "rm -rf /tmp/x"'));
check('ssh runs its quoted command', asks("ssh box 'sudo reboot'"));
check('SQL runs only through a database client', asks("psql -c 'DROP TABLE t'") && !asks('echo "DROP TABLE t" >> notes.sql'));
check('--force-with-lease alone is the safe push', !asks('git push --force-with-lease'));
check('git branch -d is the safe delete, -D the forced one', !asks('git branch -d done') && asks('git branch -D wip'));

// hook.mjs, run the way Claude Code and Codex run it.
const hook = (payload, ...args) => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'hook.mjs'), ...args], { input: typeof payload === 'string' ? payload : JSON.stringify(payload), encoding: 'utf8', timeout: 30000 });
  let out = null;
  try { out = r.stdout.trim() ? JSON.parse(r.stdout) : null; } catch { out = r.stdout; }
  return { code: r.status, out };
};
const bash = (command, extra = {}) => ({ tool_name: 'Bash', tool_input: { command }, ...extra });
const decision = (r) => r.out?.hookSpecificOutput?.permissionDecision;
let r = hook(bash('rm -rf build'));
check('Claude Code: a recursive delete asks, with the reason', r.code === 0 && decision(r) === 'ask' && /deletes a folder/.test(r.out.hookSpecificOutput.permissionDecisionReason), JSON.stringify(r));
r = hook(bash('npm test'));
check('Claude Code: an everyday command runs (no output, exit 0)', r.code === 0 && r.out === null, JSON.stringify(r));
r = hook({ tool_name: 'Edit', tool_input: { file_path: 'a.js' } });
check('other tools are not the gate\'s business', r.code === 0 && r.out === null, JSON.stringify(r));
r = hook(bash('terraform destroy -auto-approve', { turn_id: 't1' }));
check('Codex (seen by its turn id): blocked, since its hooks cannot ask, saying the user can run it with !', decision(r) === 'deny' && /typing ! and the command/.test(r.out.hookSpecificOutput.permissionDecisionReason), JSON.stringify(r));
r = hook(bash('git clean -fdx'), 'codex');
check('Codex (named on the command line): blocked', decision(r) === 'deny', JSON.stringify(r));
r = hook({ tool_name: 'exec_command', tool_input: { command: ['bash', '-lc', 'rm -rf /srv/data'] } }, 'codex');
check('a command given as an argument list is checked too', decision(r) === 'deny', JSON.stringify(r));
r = hook('not json');
check('unreadable input asks instead of letting the command through', decision(r) === 'ask', JSON.stringify(r));

// The Claude Code plugin: its hook command run as Claude Code runs it, with ${CLAUDE_PLUGIN_ROOT} set to the
// repo, so a renamed file or a broken manifest fails here rather than silently letting every command through.
const readJson = (...p) => JSON.parse(fs.readFileSync(path.join(ROOT, ...p), 'utf8'));
const plugin = readJson('.claude-plugin', 'plugin.json');
const market = readJson('.claude-plugin', 'marketplace.json');
check('the marketplace lists the plugin from this repo', market.plugins?.some((p) => p.name === plugin.name && p.source === './'), JSON.stringify(market.plugins));
check('the plugin icon exists', fs.existsSync(path.join(ROOT, plugin.icon || '-')), plugin.icon);
const hookCmd = plugin.hooks?.PreToolUse?.find((x) => x.matcher === 'Bash')?.hooks?.[0]?.command || '';
const runShell = (cmd, payload, env = {}) => {
  const out = spawnSync(cmd, { shell: true, input: JSON.stringify(payload), encoding: 'utf8', timeout: 20000, env: { ...process.env, ...env } });
  try { return JSON.parse(out.stdout || 'null'); } catch { return out.stdout; }
};
const claudeRun = (payload) => runShell(hookCmd.replace(/\$\{CLAUDE_PLUGIN_ROOT\}/g, ROOT.replace(/\\/g, '/')), payload, { CLAUDE_PLUGIN_ROOT: ROOT });
check('the plugin hook asks before git reset --hard', claudeRun(bash('git reset --hard HEAD~3'))?.hookSpecificOutput?.permissionDecision === 'ask', hookCmd);
check('the plugin hook stays silent on an everyday command', claudeRun(bash('git status')) === null, hookCmd);

// The Codex plugin. Codex fills in ${PLUGIN_ROOT} in the command text itself and runs it through cmd.exe on
// Windows, which wouldn't expand a bare $PLUGIN_ROOT, so the command must use the braced form.
const codexPlugin = readJson('.codex-plugin', 'plugin.json');
const codexMarket = readJson('.agents', 'plugins', 'marketplace.json');
check('the Codex marketplace lists the plugin from this repo', codexMarket.plugins?.some((p) => p.name === codexPlugin.name && p.source?.path === './' && p.policy?.installation), JSON.stringify(codexMarket.plugins));
check('the Codex plugin logo exists', fs.existsSync(path.join(ROOT, codexPlugin.interface?.logo || '-')), codexPlugin.interface?.logo);
const codexHooksFile = path.join(ROOT, codexPlugin.hooks || '-');
const codexHooks = fs.existsSync(codexHooksFile) ? JSON.parse(fs.readFileSync(codexHooksFile, 'utf8')) : {};
const codexCmd = codexHooks.hooks?.PreToolUse?.find((x) => new RegExp(x.matcher).test('Bash'))?.hooks?.[0]?.command || '';
check('the Codex hook uses ${PLUGIN_ROOT}, which Codex fills in on every OS', /\$\{PLUGIN_ROOT\}/.test(codexCmd) && !/\$PLUGIN_ROOT\b/.test(codexCmd), codexCmd);
const codexRun = (payload) => runShell(codexCmd.replace(/\$\{PLUGIN_ROOT\}/g, ROOT), payload);
check('the Codex plugin hook blocks git checkout .', codexRun(bash('git checkout .'))?.hookSpecificOutput?.permissionDecision === 'deny', codexCmd);
check('the Codex plugin hook stays silent on an everyday command', codexRun(bash('git status')) === null, codexCmd);

// Versions move together, so a plugin catalog never shows two different ones.
const pkg = readJson('package.json');
check('package.json and both plugin manifests share one version', plugin.version === pkg.version && codexPlugin.version === pkg.version, `${pkg.version} ${plugin.version} ${codexPlugin.version}`);

if (failures) { console.log(`${failures} check(s) failed`); process.exit(1); }
console.log('all checks passed');
