# MCP config check

Paste an MCP config, see what could go wrong and how to fix it: https://shakaibarsalan.github.io/mcp-config-check/

It reads the JSON configs of Claude Code, Claude Desktop, Cursor and VS Code, and sorts what it finds into the six threat classes of the [ctaio.dev guide to MCP security](https://ctaio.dev/en/ai-security/mcp-security/).

## What it looks for

| Class | Check |
|---|---|
| T1 Prompt injection | a server that brings in text from strangers, next to one that can reach private data |
| T2 Tools that change | npm, Python and Docker packages without a fixed version |
| T3 Untrusted code | a script that is downloaded and run at every start |
| T4 Stolen tokens | keys written in the file, addresses with `http://` |
| T5 Too much power | access to the whole disk or home folder, the Docker socket, `sudo`, tools that run without approval |
| T6 Command injection | a server that starts through a shell |

## What it can't see

It reads the config only. It doesn't open the package, read tool descriptions or know what a key is allowed to do.

## Private by design

People paste keys into a page like this. So the page's Content Security Policy blocks every connection, nothing is stored, and keys are masked in the report.

## Run it

```bash
npm test          # the rules, no packages needed
npx serve .       # the page
```
