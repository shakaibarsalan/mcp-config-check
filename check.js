// Reads an MCP config and lists what could go wrong. Pure functions, no network.
// Threat classes T1 to T6 follow https://ctaio.dev/en/ai-security/mcp-security/

export const THREATS = {
  T1: 'Prompt injection',
  T2: 'Tools that change',
  T3: 'Untrusted code',
  T4: 'Stolen tokens',
  T5: 'Too much power',
  T6: 'Command injection',
};

// ---------- reading the config ----------

function stripComments(text) {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; ) {
    const c = text[i];
    const n = text[i + 1];
    if (inString) {
      out += c;
      if (c === '\\') { out += n ?? ''; i += 2; continue; }
      if (c === '"') inString = false;
      i++; continue;
    }
    if (c === '"') { inString = true; out += c; i++; continue; }
    if (c === '/' && n === '/') { while (i < text.length && text[i] !== '\n') i++; continue; }
    if (c === '/' && n === '*') { const end = text.indexOf('*/', i + 2); i = end < 0 ? text.length : end + 2; continue; }
    if (c === ',') {
      const rest = text.slice(i + 1).replace(/^(\s|\/\/[^\n]*(\n|$)|\/\*[\s\S]*?\*\/)+/, '');
      if (rest[0] === '}' || rest[0] === ']') { i++; continue; }
    }
    out += c; i++;
  }
  return out;
}

export function parseConfig(text) {
  if (/^\s*\[[\w."-]+\]\s*$/m.test(text) && /^\s*[\w-]+\s*=/m.test(text)) {
    return { error: 'This looks like TOML (Codex uses it). This page reads JSON configs only.' };
  }
  const clean = stripComments(text).trim();
  let first;
  for (const candidate of [clean, `{${clean.replace(/,$/, '')}}`]) {
    try {
      const data = JSON.parse(candidate);
      if (data && typeof data === 'object') return { data };
      return { error: 'This is valid JSON, but not a config. Paste the whole file, from the first { to the last }.' };
    } catch (e) { first ??= e; }
  }
  const line = String(first.message).match(/line (\d+)/)?.[1]
    ?? (String(first.message).match(/position (\d+)/) ? clean.slice(0, +String(first.message).match(/position (\d+)/)[1]).split('\n').length : null);
  return { error: `This isn't valid JSON yet.${line ? ` Look near line ${line}.` : ''} Often it's a missing comma, quote or bracket.` };
}

// A config pasted as one long line is hard to read. Returns it on several lines,
// or null when it should stay exactly as pasted (comments, trailing commas, several lines).
export function unfold(text) {
  if (/[\r\n]/.test(text.trim())) return null;
  try {
    const value = JSON.parse(text);
    return value && typeof value === 'object' ? JSON.stringify(value, null, 2) : null;
  } catch { return null; }
}

const urlOf = (s) => [s.url, s.serverUrl, s.httpUrl].find((u) => typeof u === 'string');
const isServer = (v) => v && typeof v === 'object' && !Array.isArray(v) && (typeof v.command === 'string' || urlOf(v));

export function findServers(data) {
  if (isServer(data)) return [{ name: 'server', spec: data }];
  const found = [];
  const walk = (node, depth) => {
    if (!node || typeof node !== 'object' || Array.isArray(node) || depth > 6) return;
    for (const [name, value] of Object.entries(node)) {
      if (isServer(value)) found.push({ name, spec: value });
      else walk(value, depth + 1);
    }
  };
  walk(data, 0);
  return found;
}

// ---------- small helpers ----------

const base = (s) => String(s ?? '').replace(/\\/g, '/').split('/').pop().replace(/\.(exe|cmd|bat)$/i, '').toLowerCase();
const isLocal = (u) => /^[a-z]+:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal|[^/:]+\.localhost)([:/]|$)/i.test(u);
const isReference = (v) => /\$\{[^}]+\}|^\$[A-Z_]\w*$|^%[A-Z_]\w*%$/i.test(v);
const isPlaceholder = (v) => /^(<.*>|\[.*\]|x{3,}|\*{3,}|\.{3}|your[ _-].*|.*(insert|replace|change|add)[ _-]?(me|your|here).*|example|placeholder|todo|none|null|true|false|\d{1,5}|)$/i.test(v.trim());

// A path to a key file or a plain number is a setting, not a key.
const isSetting = (v) => /^(\d+|(\.{0,2}|~|[a-z]:)[\\/][^\s]*)$/i.test(v.trim());

export const mask = (v) => (v.length >= 14 ? `${v.slice(0, 4)}…${v.slice(-2)}` : '••••••');

const SECRET_NAME = /(token|secret|passw(or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|authorization|cookie|[_-]key$|^key$|[_-]pat$)/i;
const SETTING_NAME = /[_-](path|file|dir|url|uri|limit|count|length|size|ttl|expiry|name|type|mode)$/i;
const LOGIN_VALUE = /^(bearer|basic|token)\s+\S{6,}$/i;
const KNOWN_SECRET = [
  [/gh[pousr]_[A-Za-z0-9]{16,}|github_pat_\w{16,}/, 'a GitHub token'],
  [/sk-ant-[\w-]{10,}/, 'an Anthropic key'],
  [/sk-[\w-]{16,}/, 'an API key'],
  [/xox[abprs]-[\w-]{10,}/, 'a Slack token'],
  [/AKIA[0-9A-Z]{16}/, 'an AWS access key'],
  [/AIza[\w-]{30,}/, 'a Google API key'],
  [/glpat-[\w-]{15,}/, 'a GitLab token'],
  [/ntn_\w{20,}/, 'a Notion token'],
  [/eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*/, 'a signed login token'],
];

// Unpacks wrappers such as `sudo x`, `cmd /c x`, `env A=1 x` and "npx -y x" written as one string.
function unwrap(spec) {
  let words = [String(spec.command ?? ''), ...(Array.isArray(spec.args) ? spec.args : []).map(String)];
  if (words.length === 1 && /^\w[\w.-]*\s/.test(words[0])) words = words[0].split(/\s+/);
  let sudo = false;
  for (let i = 0; i < 4; i++) {
    const cmd = base(words[0]);
    if (cmd === 'sudo') { sudo = true; words = words.slice(1); }
    else if (cmd === 'cmd' && /^\/[ck]$/i.test(words[1] ?? '')) words = words.slice(2);
    else if (cmd === 'env') { words = words.slice(1); while (/^\w+=/.test(words[0] ?? '')) words = words.slice(1); }
    else break;
  }
  return { cmd: base(words[0]), args: words.slice(1), sudo };
}

const firstArg = (args, takesValue) => {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--') continue;
    if (args[i].startsWith('-')) { if (takesValue.includes(args[i])) i++; continue; }
    return { value: args[i], index: i };
  }
  return null;
};
const flagValue = (args, ...flags) => {
  for (let i = 0; i < args.length; i++) {
    if (flags.includes(args[i])) return args[i + 1];
    const hit = flags.find((f) => f.startsWith('--') && args[i].startsWith(`${f}=`));
    if (hit) return args[i].slice(hit.length + 1);
  }
};

const DOCKER_VALUE_FLAGS = ['-e', '--env', '-v', '--volume', '--mount', '--name', '-p', '--publish', '--network', '--net', '--env-file', '-w', '--workdir', '-u', '--user', '--entrypoint', '--platform', '-m', '--memory', '--cpus', '--add-host', '-l', '--label', '--pull', '--restart'];

// What does this command download and run, and is the version fixed?
export function packageOf(cmd, args) {
  const npm = ['npx', 'bunx', 'pnpx'].includes(cmd) ? args
    : (['pnpm', 'yarn'].includes(cmd) && args[0] === 'dlx') || (cmd === 'npm' && ['exec', 'x'].includes(args[0])) || (cmd === 'bun' && args[0] === 'x') ? args.slice(1) : null;
  if (npm) {
    const spec = flagValue(npm, '-p', '--package') ?? firstArg(npm, ['-c', '--registry'])?.value;
    if (!spec || /^[.~/\\]|^[a-z]:[\\/]/i.test(spec)) return null;
    if (/^(github:|git\+|https?:)/.test(spec)) return { spec, name: spec, pinned: /#[0-9a-f]{40}$/.test(spec), example: `${spec.split('#')[0]}#<commit>` };
    const [, name, version] = spec.match(/^(@[^/]+\/[^@]+|[^@]+)(?:@(.+))?$/) ?? [null, spec];
    return { spec, name, pinned: /^v?\d+\.\d+\.\d+([-+][\w.]+)?$/.test(version ?? ''), example: `${name}@1.2.3` };
  }
  const py = cmd === 'uvx' ? args : cmd === 'uv' && args[0] === 'tool' && args[1] === 'run' ? args.slice(2) : cmd === 'pipx' && args[0] === 'run' ? args.slice(1) : null;
  if (py) {
    const spec = flagValue(py, '--from', '--spec') ?? firstArg(py, ['--python', '-p', '--with', '--index-url', '--index'])?.value;
    if (!spec || /^[.~/\\]|^[a-z]:[\\/]/i.test(spec)) return null;
    if (/^(git\+|https?:)/.test(spec)) return { spec, name: spec, pinned: /@[0-9a-f]{40}$/.test(spec), example: `${spec.replace(/@[^@/]*$/, '')}@<commit>` };
    const name = spec.replace(/(==|~=|>=|<=|@|\[|>|<).*$/, '');
    return { spec, name, pinned: /(==|@)v?\d+(\.\d+)+[\w.+-]*$/.test(spec), example: `${name}==1.2.3` };
  }
  if (['docker', 'podman'].includes(cmd) && args.includes('run')) {
    const image = firstArg(args.slice(args.indexOf('run') + 1), DOCKER_VALUE_FLAGS)?.value;
    if (!image) return null;
    const tag = image.includes('@sha256:') ? 'digest' : image.split('/').pop().split(':')[1];
    const name = image.replace(/(@sha256:.*|:[^:/]*)$/, '');
    return { spec: image, name, pinned: Boolean(tag) && tag !== 'latest', example: `${name}:1.2.3`, docker: true };
  }
  return null;
}

// Is this path your whole disk, your whole home folder, or a folder full of keys?
export function widePath(p) {
  const s = String(p).trim();
  if (/^(\/|[a-z]:[\\/]?)$/i.test(s)) return 'your whole disk';
  if (/^(~|\$HOME|\$\{HOME\}|\$\{userHome\}|%USERPROFILE%|\/root|\/(Users|home)(\/[^/]+)?|[a-z]:[\\/]Users([\\/][^\\/]+)?)[\\/]?$/i.test(s)) return 'your whole home folder';
  if (/(^|[\\/])\.(ssh|aws|gnupg|kube)([\\/]|$)/i.test(s)) return 'a folder that holds keys';
  return null;
}

// ---------- the checks ----------

export function checkServer(name, spec) {
  const out = [];
  const seen = new Set();
  const add = (level, threat, title, evidence, why, fix, find = evidence) => {
    if (seen.has(title + find)) return;
    seen.add(title + find);
    out.push({ server: name, level, threat, title, evidence, why, fix, find });
  };
  const { cmd, args, sudo } = unwrap(spec);
  const url = urlOf(spec);

  // T4: secrets written into the file
  const secret = (where, value) => {
    const kind = KNOWN_SECRET.find(([re]) => re.test(value))?.[1] ?? 'a secret';
    add('high', 'T4', 'A secret is written in the file', `${where} ${mask(value.replace(/^Bearer\s+/i, ''))}`,
      `This looks like ${kind}. Everyone who gets this file gets the key: teammates, backups, a public repo.`,
      'Put it in an environment variable and point to it: ${NAME} in Claude Code, ${env:NAME} in Cursor, ${input:name} in VS Code. If this file was ever shared, make a new key.', value);
  };
  const plain = (v) => typeof v === 'string' && !isReference(v) && !isSetting(v) && !isPlaceholder(v.replace(/^(bearer|basic|token)\s+/i, ''));
  const isKey = (name, value) => plain(value) && (KNOWN_SECRET.some(([re]) => re.test(value)) || LOGIN_VALUE.test(value) || (SECRET_NAME.test(name) && !SETTING_NAME.test(name)));
  for (const [group, label] of [[spec.env, ''], [spec.headers, 'header ']]) {
    for (const [key, value] of Object.entries(group && typeof group === 'object' ? group : {})) {
      if (!plain(value)) continue;
      const inUrl = value.match(/^[a-z][\w+.-]*:\/\/[^\s:/@]+:([^\s@/]+)@/i)?.[1];
      if (inUrl && plain(inUrl)) secret(`${label}${key}, password in the address`, inUrl);
      else if (isKey(key, value)) secret(`${label}${key}`, value);
    }
  }
  args.concat(url ?? []).forEach((arg, i, all) => {
    const inUrl = arg.match(/[a-z][\w+.-]*:\/\/[^\s:/@]+:([^\s@/]+)@/i)?.[1];
    const inQuery = arg.match(/[?&](?:api[_-]?key|access[_-]?token|token|key|secret)=([^&\s]+)/i)?.[1];
    // --api-key=x, docker's -e API_KEY=x and a header like "Authorization: Bearer x"
    const pair = arg.match(/^(-{0,2}[\w-]+)=(.+)$/) ?? arg.match(/^([\w-]+):\s*(?!\/\/)(.+)$/);
    const next = /^--?[\w-]+$/.test(arg) && SECRET_NAME.test(arg) ? all[i + 1] : null;
    if (inUrl && plain(inUrl)) secret('password in the address', inUrl);
    else if (inQuery && plain(inQuery)) secret('key in the address', inQuery);
    else if (pair && isKey(pair[1], pair[2])) secret(pair[1], pair[2]);
    else if (next && !next.startsWith('-') && isKey(arg, next)) secret(arg, next);
    else {
      const known = KNOWN_SECRET.map(([re]) => arg.match(re)?.[0]).find(Boolean);
      if (known && plain(arg) && !SECRET_NAME.test(all[i - 1] ?? '')) secret('in the arguments', known);
    }
  });

  // T4: no encryption on the way to a remote server
  for (const u of [url, ...args].filter((u) => typeof u === 'string' && /^http:\/\//i.test(u) && !isLocal(u))) {
    add('high', 'T4', 'The connection is not encrypted', u.replace(/([?&][^=]+=)[^&]+/g, '$1…'),
      'With http:// anyone on the network can read the tokens and change what the server answers.', 'Use the https:// address. If there is none, don\'t connect to this server.', u);
  }

  // T3 and T6: shells and sudo
  if (sudo) add('high', 'T5', 'Runs as administrator', 'sudo', 'One bad instruction then has power over the whole computer.', 'Start the server as a normal user.');
  let pkg = packageOf(cmd, args);
  if (['bash', 'sh', 'zsh', 'powershell', 'pwsh'].includes(cmd) && args.some((a) => /^-(l?c|command|encodedcommand|enc?)$/i.test(a))) {
    const script = args.slice(args.findIndex((a) => /^-(l?c|command|encodedcommand|enc?)$/i.test(a)) + 1).join(' ');
    if (/(curl|wget|iwr|invoke-webrequest)\b.*(\|\s*(sudo\s+)?\w*sh\b|iex)|iex.*(iwr|downloadstring)/i.test(script) || args.some((a) => /^-enc/i.test(a))) {
      add('high', 'T3', 'Downloads and runs a script at every start', script.length > 70 ? `${script.slice(0, 70)}…` : script,
        'Whoever controls that address decides what runs on your computer, today and tomorrow.', 'Install a fixed version once and start that instead.', script);
    } else {
      add('medium', 'T6', 'Starts through a shell', `${cmd} ${args[0]}`, 'A shell reads special characters in the text it gets, so a value from outside can turn into a command.', 'Call the program directly: put it in "command" and each argument in "args".', args[0]);
      const inner = script.replace(/["']/g, '').trim().split(/\s+/);
      pkg ??= packageOf(base(inner[0]), inner.slice(1));
    }
  }

  // T2: the version can change without you noticing
  if (pkg && !pkg.pinned) {
    add('medium', 'T2', 'The version is not fixed', pkg.spec,
      'Every start can bring a newer version. A server you approved today can have different tools tomorrow.',
      `Write the exact version you reviewed, like ${pkg.example}.`);
  }

  // T5: what the server can reach
  const mounts = [];
  if (pkg?.docker) {
    args.forEach((a, i) => {
      if (['-v', '--volume'].includes(a)) mounts.push(args[i + 1] ?? '');
      if (a.startsWith('--volume=')) mounts.push(a.slice(9));
      const m = (a === '--mount' ? args[i + 1] : a.startsWith('--mount=') ? a.slice(8) : '')?.match(/(?:src|source)=([^,]+)/);
      if (m) mounts.push(`${m[1]}:`);
    });
    if (args.includes('--privileged')) add('high', 'T5', 'The container has full rights', '--privileged', 'With this flag the container is no real wall between the server and your computer.', 'Remove --privileged.');
    if (mounts.some((m) => m.includes('docker.sock'))) add('high', 'T5', 'The server controls Docker itself', '/var/run/docker.sock', 'Through this file it can start any container, also one that opens your whole disk.', 'Remove this mount.', 'docker.sock');
  }
  const paths = pkg?.docker ? mounts.map((m) => m.match(/^([a-z]:[\\/][^:]*|[^:]*)/i)[0]) : args.map((a) => a.replace(/^--?[\w-]+=/, ''));
  for (const p of paths) {
    const wide = widePath(p);
    if (wide) add('high', 'T5', `Can open ${wide}`, p, 'That includes SSH keys, saved logins and private documents, not only the project you work on.', 'Give it one project folder, for example ~/code/my-project.');
  }

  // T5: nobody is asked before a tool runs
  const auto = [spec.autoApprove, spec.alwaysAllow, spec.autoAllow].filter(Array.isArray).flat().map(String);
  if (spec.trust === true || auto.includes('*')) {
    add('high', 'T5', 'Every tool runs without asking you', spec.trust === true ? '"trust": true' : '"*"', 'If a web page or a document carries hidden instructions, nobody stands between them and your tools.', 'Allow single tools that only read.', spec.trust === true ? '"trust"' : '"*"');
  } else if (auto.length) {
    const risky = auto.filter((t) => /(write|edit|delete|remove|exec|run|send|push|create|update|drop|merge|pay|move)/i.test(t));
    add(risky.length ? 'high' : 'medium', 'T5', risky.length ? 'Tools that change things run without asking you' : 'Some tools run without asking you', (risky.length ? risky : auto).join(', '),
      risky.length ? 'These can write, send or delete before you see it.' : 'Fine for tools that only read. Check that each of these does.', risky.length ? 'Take them off the list, so you approve each call.' : 'Keep the list short and look at it again after updates.', (risky.length ? risky : auto)[0]);
  }
  return out;
}

const OUTSIDE = /(fetch|browser|playwright|puppeteer|chrome|search|brave|exa\b|tavily|firecrawl|crawl|scrap|mail|slack|discord|telegram|whatsapp|github|gitlab|jira|linear|zendesk|rss)/i;
const PRIVATE = /(file-?system|postgres|mysql|mssql|sqlite|mongo|redis|supabase|database|shell|terminal|desktop-commander|ssh|aws|gcp|azure|kube|docker|stripe|drive|vault|github|gitlab|mail|slack)/i;

// T1: one server brings in text from strangers, another one can reach something private
export function checkTogether(servers) {
  const about = servers.map(({ name, spec }) => {
    const { cmd, args } = unwrap(spec);
    return { name, text: `${name} ${packageOf(cmd, args)?.name ?? ''} ${urlOf(spec) ?? ''}` };
  });
  const only = about.filter((s) => OUTSIDE.test(s.text) && !PRIVATE.test(s.text));
  const outside = only[0] ?? about.find((s) => OUTSIDE.test(s.text));
  const reach = outside && about.filter((s) => s !== outside && PRIVATE.test(s.text));
  if (!reach?.length) return [];
  const names = reach.map((s) => s.name);
  return [{
    server: null, level: 'medium', threat: 'T1', title: 'One server can be used to misuse another', evidence: `${outside.name} + ${names.join(', ')}`, find: `"${outside.name}"`,
    why: `${outside.name} brings in text that strangers can write. ${names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names.at(-1)}` : names[0]} can reach private data. A hidden instruction in that text can make the agent use both.`,
    fix: 'Use them in separate profiles, or approve every call while both are on.',
  }];
}

export function checkConfig(text) {
  if (!text.trim()) return { state: 'empty' };
  const { data, error } = parseConfig(text);
  if (error) return { state: 'error', error };
  const servers = findServers(data);
  if (!servers.length) return { state: 'error', error: 'No MCP servers found. Paste the part with "mcpServers" (Claude, Cursor) or "servers" (VS Code).' };
  const findings = [...servers.flatMap(({ name, spec }) => checkServer(name, spec)), ...checkTogether(servers)];
  findings.sort((a, b) => (a.level === 'high' ? 0 : 1) - (b.level === 'high' ? 0 : 1));
  return { state: 'done', servers: servers.map((s) => s.name), findings, high: findings.filter((f) => f.level === 'high').length };
}

export function toMarkdown(result) {
  const lines = [`## MCP config check`, '', `${result.servers.length} server${result.servers.length === 1 ? '' : 's'}: ${result.servers.join(', ')}`, ''];
  if (!result.findings.length) lines.push('Nothing found in the config.');
  for (const f of result.findings) lines.push(`- [ ] **${f.level === 'high' ? 'High' : 'Medium'}, ${f.server ?? 'whole config'}: ${f.title}** (${f.threat}, \`${f.evidence}\`). ${f.fix}`);
  return lines.join('\n');
}
