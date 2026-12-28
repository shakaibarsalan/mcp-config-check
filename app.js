import { checkConfig, toMarkdown, unfold, THREATS } from './check.js';

const $ = (id) => document.getElementById(id);
const input = $('input');

const RISKY = `{
  "mcpServers": {
    "fetch": {
      "command": "uvx",
      "args": ["mcp-server-fetch"]
    },
    "filesystem": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/Users/sam"
      ]
    },
    "github": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "GITHUB_PERSONAL_ACCESS_TOKEN",
        "ghcr.io/github/github-mcp-server"
      ],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_madeUpToken1234567"
      }
    },
    "reports": {
      "url": "http://mcp.reports.example/sse"
    }
  }
}`;
const SAFER = `{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem@2025.8.21",
        "/Users/sam/code/shop"
      ]
    },
    "reports": {
      "url": "https://mcp.reports.example/mcp",
      "headers": {
        "Authorization": "Bearer \${REPORTS_TOKEN}"
      }
    }
  }
}`;

const el = (tag, attrs = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), attrs);
  node.append(...children);
  return node;
};
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
let result;

function showInConfig(find) {
  const inJson = JSON.stringify(find).slice(1, -1);
  const at = [inJson, find].map((t) => [input.value.indexOf(t), t.length]).find(([i]) => i >= 0);
  if (!at) return;
  input.focus();
  input.setSelectionRange(at[0], at[0] + at[1]);
  const line = input.value.slice(0, at[0]).split('\n').length;
  input.scrollTop = Math.max(0, (line - 5) * parseFloat(getComputedStyle(input).lineHeight));
  input.scrollLeft = 0;
  input.scrollIntoView({ block: 'nearest' });
}

function render() {
  $('numbers').textContent = input.value.split('\n').map((_, i) => i + 1).join('\n');
  $('numbers').scrollTop = input.scrollTop;
  $('tag').hidden = input.value !== RISKY && input.value !== SAFER;
  result = checkConfig(input.value);
  const done = result.state === 'done';
  const count = done ? result.findings.length : 0;
  document.querySelector('.report').className = `report ${!done ? '' : count ? 'bad' : 'good'}`;

  if (result.state === 'empty') {
    $('headline').textContent = 'Paste a config to start';
    $('summary').textContent = 'The check runs while you type. Try the risky example to see what it finds.';
  } else if (result.state === 'error') {
    $('headline').textContent = 'I can\'t read this yet';
    $('summary').textContent = result.error;
  } else if (!count) {
    $('headline').textContent = `Nothing found in ${plural(result.servers.length, 'server')}`;
    $('summary').textContent = 'That is a good sign, not a promise. A config only shows part of the picture, see below.';
  } else {
    $('headline').textContent = `${plural(count, 'thing')} to fix in ${plural(result.servers.length, 'server')}`;
    $('summary').textContent = result.high ? `Start with the ${result.high === 1 ? 'one' : result.high} marked high.` : 'None of them is urgent, but each one is quick to fix.';
  }

  $('threats').hidden = !done;
  $('threats').replaceChildren(...Object.entries(THREATS).map(([id, label]) => {
    const n = done ? result.findings.filter((f) => f.threat === id).length : 0;
    return el('li', { className: n ? 'hit' : '' }, el('b', { textContent: n }), `${id} ${label}`);
  }));

  $('findings').replaceChildren(...(done ? result.findings : []).map((f) => {
    const show = el('button', { type: 'button', className: 'show', textContent: 'Show in config' });
    show.addEventListener('click', () => showInConfig(f.find));
    return el('li', {},
      el('p', { className: 'meta' }, el('span', { className: f.level, textContent: f.level === 'high' ? 'High' : 'Medium' }), `, ${f.server ?? 'all servers together'}, ${f.threat}`),
      el('h3', { textContent: f.title }),
      el('p', {}, el('code', { className: 'evidence', textContent: f.evidence }), show),
      el('p', { textContent: f.why }),
      el('p', {}, el('strong', { textContent: 'Fix: ' }), f.fix));
  }));
  $('copy').hidden = !count;
  $('copy').textContent = 'Copy as a checklist';
}

const set = (text) => { input.value = text; input.scrollTop = 0; render(); };
input.addEventListener('input', (e) => {
  const typed = e.inputType && !/^insertFrom(Paste|Drop)/.test(e.inputType);
  const lines = typed ? null : unfold(input.value);
  if (!lines) return render();
  input.select();
  // insertText keeps Undo working and sends its own input event, which renders.
  if (!document.execCommand('insertText', false, lines)) { input.value = lines; render(); }
  input.setSelectionRange(0, 0);
  input.scrollTo(0, 0);
});
input.addEventListener('scroll', () => { $('numbers').scrollTop = input.scrollTop; });
$('risky').addEventListener('click', () => set(RISKY));
$('safer').addEventListener('click', () => set(SAFER));
$('clear').addEventListener('click', () => { set(''); input.focus(); });
$('copy').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(toMarkdown(result));
    $('copy').textContent = 'Copied';
  } catch { $('copy').textContent = 'Copy was blocked by the browser'; }
});
set(RISKY);
