# AIGENT-SECURITY Language Server

Exposes AIGENT-SECURITY rules as live diagnostics in any LSP-compatible editor.

## Build
```bash
cd tools/aigent-sec-lsp
npm install
npm run build
```

The release-gate workflow builds this package on pull requests that change the
LSP, policy, or full-verification inputs. The generated `out/` directory is
a build artifact and is not required to be committed.

## VS Code Integration
Create `.vscode/settings.json` in your project:

```json
{
  "aigent-sec-lsp.enable": true
}
```

Create `.vscode/extensions/aigent-sec-lsp/package.json` for a minimal extension, or use
`vscode-languageclient` to register the server.

## JetBrains Integration
Use the LSP API plugin and point it to `node out/server.js`.

## Neovim
```lua
require('lspconfig').aigent_sec_lsp.setup({
  cmd = { 'node', '<path>/tools/aigent-sec-lsp/out/server.js' },
  filetypes = { 'python', 'javascript', 'typescript', 'go', 'rust', 'java', 'kotlin', 'swift' },
})
```

## Rules
Rules are loaded from `rules.json`. Update it to add or remove checks. The
server re-reads the file at startup; restart the editor to reload.

## Release verification
The LSP compiler is also executed as part of the complete `verify-all.sh`
release gate; a missing or failed build blocks that gate.
