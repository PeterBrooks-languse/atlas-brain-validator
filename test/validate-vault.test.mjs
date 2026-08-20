import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { validateVault } from "../src/validate-vault.mjs";

const schema = `schema_version: 1
required_fields:
  - id
  - type
  - name
  - status
  - registry_version
  - verification_status
  - verification_evidence
id_pattern: "^[a-z0-9]+(?:[._-][a-z0-9]+)*$"
allowed_types: [system, model, runtime-component]
allowed_statuses: [foundation, active]
allowed_verification_statuses: [source-verified, runtime-verified]
allowed_runtime_states: [unverified, verified]
allowed_production_states: [unverified, verified]
`;

function withVault(files, run) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "atlas-brain-validator-"));
  try {
    fs.writeFileSync(path.join(root, "registry-schema.yaml"), schema);
    for (const [relativePath, source] of Object.entries(files)) {
      const filePath = path.join(root, relativePath);
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      fs.writeFileSync(filePath, source);
    }
    run(root);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const baseRecord = `---
id: atlas.core
type: system
name: Atlas
status: foundation
registry_version: 1
verification_status: source-verified
verification_evidence:
  - test evidence
---

# Atlas
`;

test("accepts a valid vault", () => {
  withVault({ "Atlas.md": baseRecord }, (root) => {
    const result = validateVault(root);
    assert.equal(result.valid, true, result.errors.join("\n"));
    assert.equal(result.recordCount, 1);
  });
});

test("rejects duplicate identities and broken links", () => {
  withVault({ "Atlas.md": `${baseRecord}\n[[Missing Note]]\n`, "Duplicate.md": baseRecord.replace("# Atlas", "# Duplicate") }, (root) => {
    const result = validateVault(root);
    assert.equal(result.valid, false);
    assert.match(result.errors.join("\n"), /duplicate id/);
    assert.match(result.errors.join("\n"), /unresolved or ambiguous internal link/);
  });
});

test("rejects unsupported production claims", () => {
  const model = `---
id: model.local
type: model
name: Local model
status: active
registry_version: 1
verification_status: source-verified
verification_evidence:
  - source inspection
runtime_state: unverified
production_state: verified
---
`;
  withVault({ "Model.md": model }, (root) => {
    const result = validateVault(root);
    assert.equal(result.valid, false);
    assert.match(result.errors.join("\n"), /production_state verified/);
    assert.match(result.errors.join("\n"), /active status/);
  });
});

test("rejects likely secret values", () => {
  withVault({ "Atlas.md": `${baseRecord}\npassword: definitely-not-allowed\n` }, (root) => {
    const result = validateVault(root);
    assert.equal(result.valid, false);
    assert.match(result.errors.join("\n"), /likely secret/);
  });
});
