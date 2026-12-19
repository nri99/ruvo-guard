#!/usr/bin/env node
// Ruvo Guard: a PreToolUse hook for Claude Code and Codex that stops destructive shell commands.
//   node hook.mjs          Claude Code: a risky command asks you first, with the reason
//   node hook.mjs codex    Codex: a risky command is blocked (Codex hooks can't ask) and Codex is told to ask you
// Reads the hook's JSON on stdin and prints the decision, or nothing to let the command run. Always exits 0.
// The gate itself is lib/safety.js, copied unchanged from Ruvo (https://github.com/nri99/ruvo, server/safety.js);
// CI fails if the two ever differ.
import { hookDecision } from './lib/safety.js';

const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const out = hookDecision(Buffer.concat(chunks).toString('utf8'), { codex: process.argv[2] === 'codex' });
if (out) process.stdout.write(JSON.stringify(out) + '\n');
process.exit(0);
