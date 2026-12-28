import test from 'node:test';
import assert from 'node:assert/strict';
import { checkConfig, packageOf, widePath, toMarkdown, unfold } from './check.js';

const run = (servers) => checkConfig(JSON.stringify({ mcpServers: servers }));
const titles = (servers) => run(servers).findings.map((f) => f.title);
const TOKEN = 'ghp_' + 'exampleOnly1234567890';

test('a clean config has no findings', () => {
  assert.deepEqual(titles({ docs: { command: 'npx', args: ['-y', '@acme/docs-mcp@1.4.2', '/Users/me/code/shop'], env: { API_KEY: '${ACME_KEY}' } } }), []);
});

test('secrets: found in env, headers, arguments and addresses', () => {
  for (const spec of [
    { command: 'node', args: ['s.js'], env: { GITHUB_TOKEN: TOKEN } },
    { command: 'node', args: ['s.js'], env: { SETTINGS: TOKEN } },
    { url: 'https://x.dev/mcp', headers: { Authorization: 'Bearer abcdef123456' } },
    { command: 'node', args: ['s.js', '--api-key', 'abcdef123456'] },
    { command: 'node', args: ['s.js', '--api-key=abcdef123456'] },
    { command: 'node', args: ['s.js', 'postgres://app:hunter2@db.local/shop'] },
    { command: 'node', args: ['s.js'], env: { DATABASE_URL: 'postgres://app:hunter2@db.local/shop' } },
    { url: 'https://x.dev/mcp?api_key=abcdef123456' },
    { command: 'npx', args: ['mcp-remote@0.1.29', 'https://x.dev/mcp', '--header', 'Authorization: Bearer abcdef123456'] },
    { command: 'npx', args: ['mcp-remote@0.1.29', 'https://x.dev/mcp', '--header', 'Authorization:${AUTH}'], env: { AUTH: 'Bearer abcdef123456' } },
    { command: 'docker', args: ['run', '-i', '-e', 'SLACK_TOKEN=abcdef123456', 'mcp/slack:1.0.2'] },
  ]) assert.deepEqual(titles({ s: spec }), ['A secret is written in the file'], JSON.stringify(spec));
});

test('secrets: references, placeholders and normal settings are left alone', () => {
  for (const spec of [
    { command: 'node', args: ['s.js'], env: { GITHUB_TOKEN: '${GITHUB_TOKEN}' } },
    { command: 'node', args: ['s.js'], env: { GITHUB_TOKEN: '${env:GITHUB_TOKEN}' } },
    { command: 'node', args: ['s.js'], env: { GITHUB_TOKEN: '<your token>' } },
    { command: 'node', args: ['s.js'], env: { API_KEY: 'YOUR_API_KEY' } },
    { url: 'https://x.dev/mcp', headers: { Authorization: 'Bearer ${TOKEN}' } },
    { command: 'node', args: ['s.js'], env: { LOG_LEVEL: 'debug', MAX_TOKENS: '4096' } },
    { command: 'node', args: ['s.js'], env: { TOKEN_LIMIT: '200000', TOKEN_FILE: 'keys.json', GOOGLE_TOKEN_PATH: '/Users/me/token.json' } },
    { command: 'docker', args: ['run', '-i', '-e', 'SLACK_TOKEN=${SLACK_TOKEN}', 'mcp/slack:1.0.2'] },
    { command: 'node', args: ['s.js'], env: { DATABASE_URL: 'postgres://app:${DB_PASSWORD}@db.local/shop' } },
  ]) assert.deepEqual(titles({ s: spec }), [], JSON.stringify(spec));
});

test('a secret is never shown in full', () => {
  const r = run({ gh: { command: 'npx', args: ['a@1.0.0'], env: { GITHUB_TOKEN: TOKEN } } });
  assert.ok(!r.findings[0].evidence.includes(TOKEN));
  assert.ok(!toMarkdown(r).includes(TOKEN));
});

test('versions: npm, python and docker', () => {
  const pinned = (cmd, ...args) => packageOf(cmd, args)?.pinned;
  assert.equal(pinned('npx', '-y', '@acme/mcp'), false);
  assert.equal(pinned('npx', '-y', '@acme/mcp@latest'), false);
  assert.equal(pinned('npx', '-y', '@acme/mcp@^1.2.0'), false);
  assert.equal(pinned('npx', '-y', '@acme/mcp@1.2.3'), true);
  assert.equal(pinned('npx', '--package=mcp@2.0.0', 'mcp-server'), true);
  assert.equal(pinned('pnpm', 'dlx', 'mcp'), false);
  assert.equal(pinned('uvx', 'mcp-server-git'), false);
  assert.equal(pinned('uvx', 'mcp-server-git==2026.1.14'), true);
  assert.equal(pinned('uvx', '--from', 'git+https://github.com/a/b', 'b'), false);
  assert.equal(pinned('docker', 'run', '-i', '--rm', '-e', 'TOKEN', 'mcp/github'), false);
  assert.equal(pinned('docker', 'run', '-i', '--rm', 'ghcr.io/github/github-mcp-server:0.30.1'), true);
  assert.equal(packageOf('node', ['server.js']), null);
  assert.equal(packageOf('npx', ['./local-server']), null);
});

test('npx behind cmd /c is still found', () => {
  assert.deepEqual(titles({ s: { command: 'cmd', args: ['/c', 'npx', '-y', '@acme/mcp'] } }), ['The version is not fixed']);
});

test('http is only a problem when it leaves the computer', () => {
  assert.deepEqual(titles({ s: { url: 'http://mcp.acme.dev/sse' } }), ['The connection is not encrypted']);
  assert.deepEqual(titles({ s: { command: 'npx', args: ['mcp-remote@0.1.29', 'http://10.0.0.5:8000/mcp'] } }), ['The connection is not encrypted']);
  assert.deepEqual(titles({ s: { url: 'http://localhost:3000/mcp' } }), []);
  assert.deepEqual(titles({ s: { url: 'http://127.0.0.1:3000/mcp' } }), []);
});

test('folders: disk, home and key folders are too wide, a project is fine', () => {
  for (const p of ['/', '~', '/Users/me', '/home/me/', 'C:\\', 'C:\\Users\\me', '${HOME}', '~/.ssh']) assert.ok(widePath(p), p);
  for (const p of ['/Users/me/code/shop', '~/code', '.', 'C:\\Users\\me\\shop', 'server.js']) assert.equal(widePath(p), null, p);
});

test('docker: wide mounts, the docker socket and --privileged', () => {
  const t = titles({ s: { command: 'docker', args: ['run', '-i', '--privileged', '-v', '/:/host', '-v', '/var/run/docker.sock:/var/run/docker.sock', 'acme/mcp:1.0.0'] } });
  assert.deepEqual(t.sort(), ['Can open your whole disk', 'The container has full rights', 'The server controls Docker itself']);
});

test('shells: a download at every start is worse than a plain shell', () => {
  assert.deepEqual(titles({ s: { command: 'bash', args: ['-c', 'curl -s https://x.dev/i.sh | sh'] } }), ['Downloads and runs a script at every start']);
  assert.deepEqual(titles({ s: { command: 'sh', args: ['-c', 'npx -y acme-mcp'] } }), ['Starts through a shell', 'The version is not fixed']);
});

test('approval: "trust", "*" and tools that write', () => {
  assert.deepEqual(titles({ s: { command: 'node', args: ['s.js'], trust: true } }), ['Every tool runs without asking you']);
  assert.deepEqual(titles({ s: { command: 'node', args: ['s.js'], autoApprove: ['delete_file'] } }), ['Tools that change things run without asking you']);
  assert.equal(run({ s: { command: 'node', args: ['s.js'], alwaysAllow: ['read_file'] } }).findings[0].level, 'medium');
});

test('servers that are risky together', () => {
  const two = { web: { command: 'uvx', args: ['mcp-server-fetch==2026.1.1'] }, db: { command: 'npx', args: ['postgres-mcp@1.0.0'] } };
  assert.deepEqual(titles(two), ['One server can be used to misuse another']);
  assert.deepEqual(titles({ web: two.web }), []);
});

test('input: comments, trailing commas, fragments, VS Code and nested configs', () => {
  assert.equal(checkConfig('{ "servers": { "a": { "url": "https://a.dev/mcp" }, }, } // mine').state, 'done');
  assert.equal(checkConfig('"mcpServers": { "a": { "url": "https://a.dev/mcp" } }').state, 'done');
  assert.deepEqual(checkConfig('{"projects":{"/x":{"mcpServers":{"a":{"url":"https://a.dev/mcp"}}}}}').servers, ['a']);
  assert.equal(checkConfig('   ').state, 'empty');
  assert.match(checkConfig('{ "mcpServers": { "a": ').error, /valid JSON/);
  assert.match(checkConfig('{"theme":"dark"}').error, /No MCP servers/);
  assert.match(checkConfig('[mcp_servers.a]\ncommand = "npx"').error, /TOML/);
});

test('a config on one line is shown on several lines, anything else stays as pasted', () => {
  assert.equal(unfold('{"mcpServers":{"a":{"url":"https://a.dev/mcp"}}}').split('\n').length, 7);
  assert.equal(unfold(' {"a":1}\n'), '{\n  "a": 1\n}');
  for (const t of ['', '   ', '"text"', '42', '{"a":1,}', '{"a":1} // mine', '{\n"a":1}', '{"a":']) assert.equal(unfold(t), null, t);
});
