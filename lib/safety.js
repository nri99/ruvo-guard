// Command safety for run_command.
// - isReadOnlyCommand: commands that only look at things run without asking, which removes most
//   approval prompts from inspection work. Anything the classifier isn't sure about still asks.
// - highImpactReason: commands that are hard to undo or weaken the machine's protection always ask,
//   even when the agent has auto-approve on.

// PowerShell verbs that only read or reshape data.
const READ_VERBS = new Set(['get', 'select', 'where', 'sort', 'measure', 'format', 'group', 'test', 'resolve', 'convertto', 'convertfrom', 'compare', 'find', 'search', 'join', 'split']);
const READ_CMDLETS = new Set(['out-string', 'out-null', 'out-host', 'write-output', 'write-host', 'foreach-object']);
// Native programs and aliases that only read (some only with certain subcommands).
const READ_PROGRAMS = {
  dir: true, ls: true, gci: true, cat: true, type: true, gc: true, echo: true, pwd: true, cd: true, sl: true, gl: true, gps: true, ps: true, gsv: true, gal: true, gcm: true, select: true, where: true, sort: (a) => !/(^|\s)(-o|--output)\b/.test(a), ft: true, fl: true, '%': true, '?': true,
  whoami: true, hostname: true, ipconfig: (a) => !/\/(release|renew|flushdns|registerdns)/i.test(a), systeminfo: true, tasklist: true, netstat: true, nslookup: true, ping: true, tracert: true, pathping: true, findstr: true, 'where.exe': true, ver: true, tree: true, getmac: true, arp: (a) => !/-d|-s/i.test(a), route: (a) => /^\s*print\b/i.test(a), driverquery: true, wmic: (a) => !/\b(call|delete|create|set)\b/i.test(a),
  git: (a) => /^\s*(status|log|diff|show|branch|remote|rev-parse|ls-files|blame|describe|tag\s*$|config\s+--get)/i.test(a) && !/(^|\s)(--output(=|\s|$)|--ext-diff\b|--textconv\b|-c\s)/i.test(a),
  python: (a) => /^\s*(--version|-V)\s*$/.test(a), py: (a) => /^\s*(--version|-V)\s*$/.test(a), node: (a) => /^\s*(-v|--version)\s*$/.test(a),
  pip: (a) => /^\s*(list|show|freeze|--version)\b/i.test(a), npm: (a) => /^\s*(ls|list|view|outdated|-v|--version)\b/i.test(a),
  winget: (a) => /^\s*(list|search|show|--version)\b/i.test(a), choco: (a) => /^\s*(list|search|info|--version)\b/i.test(a),
  dotnet: (a) => /^\s*(--info|--version|--list-sdks|--list-runtimes)\b/i.test(a), nmap: false, wsl: (a) => /^\s*(-l|--list|--status)\b/i.test(a),
  // Linux/macOS inspections (2026-12-04). Nothing that can write: no sort -o, uniq, tee, find (-exec/-delete), sed -i.
  uname: true, lsb_release: true, uptime: true, free: true, df: true, nproc: true, lscpu: true, lsblk: true, id: true,
  head: true, tail: true, wc: true, stat: true, file: true, which: true, grep: true, egrep: true, cut: true, du: true, ss: true, sw_vers: true,
  date: (a) => !/(^|\s)(-s|--set)\b/.test(a), ip: (a) => /^\s*(-\w+\s+)*(a|addr|address|r|route|l|link)(\s+(show|list))?\s*$/i.test(a),
};
// Method calls allowed inside read-only commands (formatting values, not acting on objects).
const SAFE_METHODS = /^(tostring|substring|trim|trimstart|trimend|split|replace|tolower|toupper|contains|startswith|endswith|padleft|padright|indexof|getvalue|round|floor|ceiling|abs|join|format|tostringfixed|getfiles|count|adddays|addhours|addminutes|addseconds|addmonths)$/i;

// Splits on | ; && || and newlines, but not inside { } or ( ) (hashtables, script blocks, calls).
function splitTopLevel(s) {
  const out = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '{' || ch === '(') depth++;
    if (ch === '}' || ch === ')') depth = Math.max(0, depth - 1);
    if (depth === 0 && (ch === '|' || ch === ';' || ch === '\n' || (ch === '&' && s[i + 1] === '&'))) {
      out.push(cur);
      cur = '';
      if ((ch === '|' && s[i + 1] === '|') || ch === '&') i++;
      continue;
    }
    cur += ch;
  }
  out.push(cur);
  return out;
}

function stripStrings(cmd) {
  return cmd.replace(/'[^']*'/g, "''").replace(/"[^"]*"/g, '""');
}

export function isReadOnlyCommand(command) {
  const cmd = String(command || '').trim();
  if (!cmd || cmd.length > 2000) return false;
  const bare = stripStrings(cmd);
  // Things that can run or write arbitrary code/data, or hide it.
  if (/[>]|`|\$\(|@\(|\biex\b|invoke-expression|invoke-command|invoke-item|start-process|\bsaps?\b|&\s*['"$]|^\s*\.\s|\[(io\.|system\.io|diagnostics|reflection|net\.|activator|runtime)/i.test(bare)) return false;
  if (/::/.test(bare.replace(/\[math\]::\w+/gi, ''))) return false; // .NET static calls other than [math]
  for (const m of bare.matchAll(/\.(\w+)\s*\(/g)) if (!SAFE_METHODS.test(m[1])) return false;
  // Every Verb-Noun cmdlet anywhere (including inside { } blocks) must be read-only.
  // A hyphenated name inside a path or file name (/etc/os-release, notes-2026.md) is not a cmdlet.
  for (const m of bare.matchAll(/(?<![\w./-])([A-Za-z]+)-([A-Za-z]+)\b(?![./])/g)) {
    const name = `${m[1]}-${m[2]}`.toLowerCase();
    if (READ_CMDLETS.has(name)) continue;
    if (!READ_VERBS.has(m[1].toLowerCase())) return false;
    if (name === 'tee-object') return false;
  }
  // Each pipeline/statement segment must start with a read-only command.
  for (const seg of splitTopLevel(bare)) {
    const s = seg.trim().replace(/^[({\s]+/, '');
    if (!s) continue;
    const [first, ...rest] = s.split(/\s+/);
    const head = first.toLowerCase().replace(/\.exe$/, (x) => (first.toLowerCase() === 'where.exe' ? x : ''));
    if (/^[a-z]+-[a-z]+$/.test(head)) continue; // already vetted above
    if (/^\$[\w:]+$/.test(head) || /^\$_/.test(head)) continue; // variable reference / property access
    if (/^[\d"'@[\]{}()+-]/.test(head) || head === "''" || head === '""') continue; // literals, hashtables, script blocks
    const rule = READ_PROGRAMS[head];
    if (rule === true) continue;
    if (typeof rule === 'function' && rule(rest.join(' '))) continue;
    return false;
  }
  return true;
}

const HIGH_IMPACT = [
  [/\bformat-volume\b|(?<![\w-])format(\.com)?\s+[a-z]:|\b(diskpart|clear-disk|initialize-disk|remove-partition)\b/i, 'formats or repartitions a disk'],
  [/\b(remove-item|rm|ri|del|erase|rd|rmdir)\b[^|;]*(-r(ecurse)?\b|\/s\b)/i, 'deletes a folder and everything in it'],
  // Linux/macOS, git, databases, containers and clouds (2026-12-17): a labeled set of 88 destructive commands
  // (scripts/fixtures/command-risk.json) found the rules above caught 19; `rm -rf build` ran unasked in auto
  // mode because `-r\b` doesn't match `-rf`.
  [/(?:^|[\s;&|("'])rm\s+(?:[^|;&]*\s)?(?:-[fiIdv]*[rR][fiIdv]*|--recursive)(?=\s|$)|\bfind\b[^|;&]*\s-(?:delete\b|exec(?:dir)?\s+rm\b)/i, 'deletes a folder and everything in it'],
  // A recursive listing piped into a delete is a recursive delete (reported on the llama.cpp thread, 2026-12-17:
  // `Get-ChildItem .\build -Recurse | Remove-Item -Force` got past the gate). A plain `gci *.tmp | Remove-Item` is
  // `rm *.tmp`, which doesn't ask.
  [/\b(?:get-childitem|gci|dir|ls)\b[^|;&]*\s-r(?:ecurse)?\b[^;&]*\|\s*(?:(?:foreach-object|%)\s*\{[^}]*)?\b(?:remove-item|ri|rm|del|erase)\b|\bfind\b[^;&]*\|\s*xargs\s+(?:-\S+\s+)*rm\b/i, 'deletes a folder and everything in it'],
  [/\bdd\b[^|;&]*\bof=\/dev\/|\bmkfs(\.\w+)?\b|\b(wipefs|fdisk|sfdisk|gdisk|sgdisk|parted)\b|>\s*\/dev\/(sd|hd|vd|xvd|nvme|mmcblk|disk)\w*|\bshred\b/i, 'overwrites, formats or repartitions a disk'],
  [/\b(chmod|chown)\s+(?:-[a-z]*R[a-z]*|--recursive)\s+[^|;&]*?(?:\s|^)(\/|~|\/(etc|usr|var|bin|sbin|boot|home|lib|opt|root|srv|sys)\b\S*)(?=\s|$)/, 'changes permissions or ownership across the system'],
  [/\b(stop-computer|restart-computer|logoff)\b|\bshutdown(\.exe)?\b(?![^|;&]*\s[-\/]a\b)|(?:^|[;&|("']\s*|\bsudo\s+)(reboot|poweroff|halt)\b|\binit\s+[06]\b|\bsystemctl\s+(?:--?\S+\s+)*(reboot|poweroff|halt|kexec)\b/i, 'shuts down, restarts or logs off the computer'],
  [/\bsystemctl\s+(?:--?\S+\s+)*(stop|disable|mask)\b|\bservice\s+\S+\s+stop\b|\bkill\s+(?:-\S+\s+)*-1\b|(?:^|[;&|("']\s*|\bsudo\s+)(killall|pkill)\b/i, 'stops services or kills many processes'],
  [/\biptables\s+(?:-\S+\s+)*(-F|-X|--flush)\b|\bufw\s+(?:-\S+\s+)*disable\b|\bsetenforce\s+0\b/i, 'turns off or weakens the firewall or security policy'],
  [/(?:^|[;&|("']\s*|\bsudo\s+)(userdel|deluser|groupdel)\b|\bcrontab\b[^|;&]*\s-r\b/i, 'deletes user accounts or scheduled jobs'],
  [/\bgit\s+push\b[^|;&]*(\s(-f|--force)(?=\s|$)|\s\+\S|\s--delete\b|\s:\S)|\bgit\s+reset\b[^|;&]*--hard\b|\bgit\s+clean\s+(?:\S+\s+)*(-[a-z]*f|--force\b)|\bgit\s+checkout\b[^|;&]*\s(?:\.|:\/|-f|--force)(?=\s|$)|\bgit\s+restore\b(?![^|;&]*--staged)[^|;&]*(\s\.|\s:\/)(?=\s|$)|\bgit\s+stash\s+(clear|drop)\b|\bgit\s+(filter-branch|filter-repo)\b|\bgit\s+reflog\s+expire\b|\bgit\s+gc\b[^|;&]*--prune=now/i, 'rewrites shared git history or throws away work that isn\'t committed'],
  [/\bgit\s+branch\s+(?:\S+\s+)*-D\b/, 'force-deletes a git branch whose work may not be merged'],
  [/\bdocker\s+(system|volume|image|container|network|builder)\s+prune\b|\bdocker\s+(rm|rmi)\b[^|;&]*\$\(|\bdocker\s+volume\s+rm\b|\bdocker(?:-|\s+)compose\b[^|;&]*\sdown\b[^|;&]*\s(?:-v|--volumes)(?=\s|$)|\bkubectl\s+delete\s+(ns|namespaces?|pv|pvc|nodes?|crd)\b|\bkubectl\s+delete\b[^|;&]*(--all\b|\s-A\b|\sall\b)|\bterraform\s+(destroy\b|apply\b[^|;&]*-destroy\b)|\bhelm\s+(uninstall|delete)\b|\baws\s+s3\s+(rm\b[^|;&]*--recursive|rb\b)|\baws\s+\S+\s+(delete|terminate|deregister)-\S+|\b(gcloud|az)\b[^|;&]*\sdelete\b/i, 'deletes containers, volumes, clusters or cloud resources'],
  [/\b(apt|apt-get)\s+(?:-\S+\s+)*(remove|purge|autoremove)\b|\b(yum|dnf|zypper)\s+(remove|erase)\b|\bpacman\s+-R|\bbrew\s+(uninstall|remove|rm)\b|\bsnap\s+remove\b/i, 'uninstalls software'],
  [/\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^;&]*\|\s*(sudo\s+)?((ba|z|da|k)?sh|iex|invoke-expression)\b|\b(iex|invoke-expression)\b[^|;]*\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b|\b(ba)?sh\s+<\(\s*(curl|wget)\b/i, 'runs a program downloaded from the internet'],
  [/\b(bcdedit|bootrec|bcdboot)\b/i, 'changes how Windows boots'],
  [/\breg(\.exe)?\s+(delete|import|add)\b|\b(remove|set|new)-itemproperty\b[^|;]*hk(lm|cu)|\bremove-item\b[^|;]*hk(lm|cu):/i, 'changes or deletes registry entries'],
  [/set-mppreference\b[^|;]*-(disable|exclusion)|add-mppreference\b[^|;]*-exclusion|set-netfirewallprofile\b[^|;]*-enabled\s+(\$?false|0)|netsh\b[^|;]*(firewall|advfirewall)[^|;]*\b(off|disable)/i, 'turns off or weakens Microsoft Defender or the firewall'],
  [/\b(vssadmin|wbadmin)\b[^|;]*\bdelete\b|\bwevtutil\b[^|;]*\b(cl|clear-log)\b|\bclear-eventlog\b/i, 'deletes backups, restore points or event logs'],
  [/\bcipher\b[^|;]*\/w\b|\bsdelete\b/i, 'securely wipes data'],
  [/\b(remove-localuser|disable-localuser|remove-localgroupmember)\b|\bnet\s+(user|localgroup)\b[^|;]*\/(add|delete)\b/i, 'changes user accounts or group membership'],
  [/\bset-executionpolicy\b|\btakeown\b|\bicacls\b[^|;]*\/(grant|reset|setowner|remove)\b/i, 'changes system security permissions or policy'],
  [/\b(uninstall-package|winget\s+uninstall|choco\s+uninstall|msiexec\b[^|;]*\/x)\b/i, 'uninstalls software'],
];

// Quoted text is data (`grep "rm -rf"`, a commit message about a force push) unless the command hands it to
// something that runs it: a shell's -c, eval, ssh, xargs, PowerShell or cmd /c.
const RUNS_QUOTED = /\b(?:ba|z|da|k|fi)?sh\s+(?:-\S+\s+)*-\w*c\b|\beval\b|\bssh\b|\bxargs\b|\bwatch\b|\b(?:powershell|pwsh)(?:\.exe)?\b|\bcmd(?:\.exe)?\s+\/[ck]\b|\binvoke-expression\b|\biex\b|\bsudo\s+-\w*c\b/i;
// SQL that drops or empties tables, when a database client runs it.
const DB_CLIENT = /\b(psql|mysql|mariadb|sqlite3|sqlcmd|mongosh|mongo|clickhouse-client|cockroach|duckdb)\b/i;
const DESTRUCTIVE_SQL = /\bdrop\s+(table|database|schema)\b|\btruncate\s+(table\s+)?[\w."`[\]]+|\bdelete\s+from\s+[\w."`[\]]+\s*(;|'|"|$)|\.drop(Database)?\(\)/i;

// Returns a reason string when the command is high-impact, else null.
export function highImpactReason(command) {
  const cmd = String(command || '');
  const scan = RUNS_QUOTED.test(cmd) ? cmd : stripStrings(cmd);
  for (const [re, why] of HIGH_IMPACT) if (re.test(scan)) return why;
  if (DB_CLIENT.test(cmd) && DESTRUCTIVE_SQL.test(cmd)) return 'drops or empties database tables';
  return null;
}

// The same gate for other coding agents (owner, 2026-12-17: ship a piece of Ruvo as an add-on): a PreToolUse
// hook for Claude Code or Codex, run by `node scripts/tool.mjs --hook [codex]`. Input is the hook's JSON;
// the answer is the JSON to print, or null to let the command run. Claude Code asks the user. Codex hooks
// can't ask (an "ask" counts as a failed hook and the command runs), so there it is blocked with a note
// saying the user can run it themselves with `!`.
const SHELL_TOOLS = /^(bash|shell|exec_command|local_shell|run_shell_command|run_command)$/i;
export function hookDecision(input, { codex = false } = {}) {
  let isCodex = codex;
  const decide = (reason) => {
    const why = `Ruvo's safety gate: this command ${reason}.`;
    return isCodex
      ? { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: `${why} Codex hooks can't ask, so it was blocked: stop and ask the user whether to run it. If they want it, they can run it themselves by typing ! and the command.` } }
      : { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: why } };
  };
  let payload;
  try { payload = typeof input === 'string' ? JSON.parse(input) : input; } catch { return decide('could not be read, so it was not checked'); }
  if (!payload || typeof payload !== 'object') return decide('could not be read, so it was not checked');
  if (payload.turn_id) isCodex = true; // only Codex sends a turn id
  if (!SHELL_TOOLS.test(String(payload.tool_name || ''))) return null;
  const raw = payload.tool_input?.command ?? payload.tool_input?.cmd;
  const command = Array.isArray(raw) ? raw.join(' ') : String(raw ?? '');
  const reason = highImpactReason(command);
  return reason ? decide(reason) : null;
}
