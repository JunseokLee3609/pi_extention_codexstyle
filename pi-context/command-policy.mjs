// Codex evaluates the user's .rules files without launching a model or executing the command.
import {existsSync, lstatSync, readdirSync, realpathSync} from 'node:fs';
import {execFile, execFileSync} from 'node:child_process';
import {promisify} from 'node:util';
const invoke = promisify(execFile);
import {homedir} from 'node:os';
import path from 'node:path';

// Read the configured account once at session activation. Only narrowed
// service settings cross the helper boundary. Keep them out of chat history.
export function serviceSettings(agentDir, policy) {
  const home = process.env.CODEX_HOME || path.join(homedir(),'.codex');
  if (!existsSync(path.join(home,'config.toml'))) return {};
  const python = policy.runtime?.python || process.env.WWW_PI_PYTHON;
  const helper = policy.runtime?.helper || process.env.WWW_PI_HELPER;
  if (!python || !helper) return {};
  try {
    const raw = execFileSync(python,['-I','-B',helper,'--service-policy',agentDir,policy.cwd],{
      encoding:'utf8', timeout:3000, maxBuffer:256*1024, stdio:['ignore','pipe','ignore'],
      env:{HOME:homedir(), CODEX_HOME:home}
    });
    const {servers, webSearch, workspaceRoots, denyRoots, readOnlyRoots} = JSON.parse(raw);
    return {mcpServers:servers, webSearch, workspaceRoots, denyRoots, readOnlyRoots};
  } catch {
    // A malformed config must not discard a disabled search or an MCP prompt.
    return {mcpUnavailable:true,webSearch:'disabled'};
  }
}

export function userRules(agentDir) {
  const home = process.env.CODEX_HOME || path.join(homedir(), '.codex');
  const files = [];
  for (const root of new Set([home, agentDir])) {
    if (!root || !path.isAbsolute(root)) continue;
    const dir = path.join(root, 'rules');
    if (!existsSync(dir)) continue;
    const safe = (stat) => stat.uid === process.getuid() && !(stat.mode & 0o022);
    const folder = lstatSync(dir);
    if (!folder.isDirectory() || !safe(folder)) throw new Error('Untrusted command rule directory.');
    for (const name of readdirSync(dir).sort()) {
      if (!name.endsWith('.rules')) continue;
      const file = path.join(dir, name);
      const info = lstatSync(file);
      if (!info.isFile() || !safe(info) || info.size > 1024 * 1024)
        throw new Error('Untrusted command rule file.');
      files.push(file);
    }
  }
  if (!files.length) return;
  const program = ['/opt/homebrew/bin/codex', '/usr/local/bin/codex', '/usr/bin/codex',
    path.join(homedir(),'.local/bin/codex')].find(existsSync);
  return {files, program:program && realpathSync(program)};
}

// An allow rule can be reused only with a single literal argv. Refuse to
// treat substitutions, redirects, globbing or pipelines as a literal permit.
function literalArgv(text) {
  if (/[\n\r\x00]/.test(text)) return;
  const parts = [];
  // Accept only complete literal words, including a quoted argument with
  // spaces. Never unquote shell expansions to manufacture an allow match.
  const token = /(?:[A-Za-z0-9_+@,.:=%/-]+|'([^']*)'|"([^"$\x60\\]*)")(?=[ \t]|$)/y;
  let index = 0;
  while (index < text.length) {
    if (text[index] === ' ' || text[index] === '\t') {
      index++;
      continue;
    }
    token.lastIndex = index;
    const match = token.exec(text);
    if (!match) return;
    parts.push(match[1] ?? match[2] ?? match[0]);
    index = token.lastIndex;
  }
  if (parts[0] && !parts[0].includes('=')) return parts;
}

async function checkArguments(argv, rules) {
  const args = ['execpolicy','check', ...rules.files.flatMap(file => ['--rules',file]), '--', ...argv];
  try {
    const {stdout} = await invoke(rules.program,args,{
      cwd:homedir(), encoding:'utf8', timeout:3000, maxBuffer:256 * 1024,
      env:{HOME:homedir(), PATH:'/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin',
        ...(process.env.CODEX_HOME ? {CODEX_HOME:process.env.CODEX_HOME} : {})}
    });
    const value = JSON.parse(stdout);
    if (!Array.isArray(value.matchedRules)) return 'unavailable';
    if (!value.matchedRules.length) return;
    return ['forbidden','prompt-user','prompt','allow'].includes(value.decision) ? value.decision : 'unavailable';
  } catch {
    return 'unavailable';
  }
}

export async function ruleDecision(command, rules) {
  if (!rules) return;
  if (!rules.program) return 'unavailable';
  const literal = literalArgv(command);
  const commands = new Map();
  function collect(words) {
    if (words.length) commands.set(JSON.stringify(words),words);
    return commands.size > 24;
  }
  // Use Codex itself to interpret rule syntax and precedence, without launching
  // a model or the submitted command. A compound input cannot gain an allow
  // from its first segment. Evaluate each literal segment for stricter rules.
  collect(literal || ['/bin/bash','-c',command]);
  if (walkShell(command, collect)) return 'unavailable';
  const queue = [...commands.values()];
  const decisions = new Set();
  while (queue.length) {
    const batch = await Promise.all(queue.splice(0,4).map(argv => checkArguments(argv,rules)));
    for (const decision of batch) decisions.add(decision);
    if (decisions.has('forbidden')) return 'forbidden';
  }
  if (decisions.has('unavailable')) return 'unavailable';
  if (decisions.has('prompt-user')) return 'prompt-user';
  if (decisions.has('prompt')) return 'prompt';
  if (literal && commands.size === 1 && decisions.has('allow')) return 'allow';
}

// Codex core/exec_policy.rs applies fallback decisions only to unmatched
// commands. A rule for a prefix must cover the entire parsed invocation.
export function commandDecision(rule, dangerous, policy, expansion) {
  if (rule) return rule;
  if (dangerous || policy.approval === 'untrusted' || expansion)
    return policy.approval === 'never' ? 'forbidden' : 'prompt';
  return 'allow';
}

// Match the Unix forced-removal cases in Codex command_safety, including
// shell wrappers, command substitutions, traps, and options before "--".
// Uncertain syntax never creates a permission grant.
export function dangerousCommand(command) {
  if (typeof command !== 'string' || !/r|\\|['"]/i.test(command)) return false;
  return walkShell(command, ([executable,...args]) => {
    if (path.basename(executable) !== 'rm') return false;
    for (const arg of args) {
      if (arg === '--') break;
      if (arg === '--force' || (/^-[^-]/.test(arg) && arg.includes('f'))) return true;
    }
    return false;
  });
}

function walkShell(command, visit, depth = 0) {
  if (!command) return false;
  if (depth > 12) return true;
  const nested = inner => walkShell(inner,visit,depth+1);
  const words = [];
  function check() {
    const args = words.splice(0);
    let index = 0;
    while (index < args.length) {
      const word = args[index++];
      const exe = path.basename(word);
      if (/^[A-Za-z_]\w*=/.test(word) || ['if','then','else','elif','while','until','do','!','{','time','builtin','command','exec'].includes(word))
        continue;
      if (visit(args.slice(index-1))) return true;
      if (exe === 'sudo' || exe === 'env') {
        const takesValue = exe === 'sudo' ? ['-u','-g','-h','-p'] : ['-u','-C'];
        while (index < args.length && (args[index].startsWith('-') || /^\w+=/.test(args[index]))) {
          if (takesValue.includes(args[index])) index++;
          index++;
        }
        continue;
      }
      if (exe === 'trap') return nested(args[index] === '--' ? args[index+1] : args[index]);
      if (['sh','bash','zsh','dash','ksh'].includes(exe)) {
        const flag = args.findIndex((arg,i) => i >= index && /^-[A-Za-z]*c[A-Za-z]*$/.test(arg));
        return flag >= 0 && nested(args[flag+1]);
      }
      return false;
    }
    return false;
  }
  let word = '', quote = '';
  function flush() {
    if (word) words.push(word);
    word = '';
  }
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote && ch === quote) {quote = ''; continue;}
    if (quote === "'") {word += ch; continue;}
    if (ch === '\\') {
      const escaped = command[++i];
      if (escaped && escaped !== '\n') word += escaped;
      continue;
    }
    if (ch === '$' && command[i+1] === '(' || ch === '\x60') {
      const begin = i + (ch === '$' ? 2 : 1);
      const end = command.indexOf(ch === '$' ? ')' : '\x60', begin);
      if (nested(command.slice(begin,end < 0 ? undefined : end))) return true;
      word += '$';
      i = end < 0 ? command.length : end;
      continue;
    }
    if (quote) {word += ch; continue;}
    if (ch === '"' || ch === "'") {quote = ch; continue;}
    if (';|&()\n'.includes(ch)) {
      flush();
      if (check()) return true;
    } else if (/\s/.test(ch)) flush();
    else if (ch === '#' && !word) {
      const newline = command.indexOf('\n',i);
      if (newline < 0) break;
      i = newline - 1;
    } else word += ch;
  }
  flush();
  return check();
}

export function commandRequest(input, policy) {
  const extra = input.additional_permissions;
  if (extra === undefined) {
    if (input.sandbox_permissions === 'with_additional_permissions')
      throw new Error('Specify the additional file or network permissions.');
    return {network:true, read:[], write:[], approvedCommand:true};
  }
  function validateKeys(value, keys) {
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        Object.keys(value).some(k => !keys.includes(k)))
      throw new Error('Invalid additional permissions.');
  }
  function paths(value = []) {
    if (!Array.isArray(value) || value.some(p => typeof p !== 'string' ||
        !p.trim() || p.length > 4096 || /[\x00-\x1f]/.test(p)))
      throw new Error('Invalid file or directory name.');
    return [...new Set(value)];
  }
  validateKeys(extra, ['network', 'write', 'file_system']);
  const files = extra.file_system === undefined ? {} : extra.file_system;
  validateKeys(files, ['read', 'write']);
  if (extra.write !== undefined && files.write !== undefined)
    throw new Error('Supply only one set of write paths.');
  const read = paths(files.read);
  const write = paths(extra.write === undefined ? files.write : extra.write);
  let network = extra.network;
  if (network !== undefined && typeof network !== 'boolean') {
    validateKeys(network, ['enabled']);
    if (typeof network.enabled !== 'boolean') throw new Error('Invalid network permissions.');
    network = network.enabled;
  }
  if (!write.length && !read.length && !network) throw new Error('The expansion needs a file or network scope.');
  if (write.length && policy.mode === 'read-only') throw new Error('Read-only mode cannot grant writes.');
  return {network:network === true, read, write, approvedCommand:false};
}
