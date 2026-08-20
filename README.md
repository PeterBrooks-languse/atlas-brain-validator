# Atlas Brain Validator

Read-only validation gate for the Atlas Brain Markdown registry.

## Boundary

The validator reads a vault and produces a report. It does not modify the vault, invoke Atlas runtime code, contact services, or verify live health.

## Usage

```powershell
npm.cmd install
npm.cmd test
npm.cmd run validate
node src/validate-vault.mjs "D:\Atlas\atlas-registry\Atlas-Brain" --json
```

The command exits with `0` when the vault passes, `1` for validation failures, and `2` for invalid invocation or an unexpected validator error.

## Checks

- YAML front matter and schema parsing
- required record fields, IDs, controlled values, and state/evidence rules
- duplicate IDs and internal Obsidian links
- unclosed fenced code blocks
- likely secret values and secret-bearing connection strings
