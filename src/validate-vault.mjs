#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";
import yaml from "js-yaml";

const REQUIRED_FIELDS = ["id", "type", "name", "status", "registry_version", "verification_status", "verification_evidence"];

export function validateVault(vaultPath) {
  const root = path.resolve(vaultPath);
  const errors = [];
  const warnings = [];
  if (!isDirectory(root)) return report(root, [`Vault directory does not exist: ${root}`], warnings, 0, 0);

  const schema = parseYamlFile(path.join(root, "registry-schema.yaml"), "registry schema", errors);
  if (!schema) return report(root, errors, warnings, 0, 0);

  const notes = listMarkdownFiles(root);
  const records = [];
  const recordsById = new Map();
  for (const filePath of notes) {
    const relativePath = toPortable(path.relative(root, filePath));
    const source = fs.readFileSync(filePath, "utf8");
    const frontMatter = extractFrontMatter(source);
    if (!frontMatter) {
      errors.push(`${relativePath}: missing or malformed YAML front matter`);
      continue;
    }
    const data = parseYaml(frontMatter, `${relativePath} front matter`, errors);
    if (!isPlainObject(data)) {
      if (data !== undefined && data !== null) errors.push(`${relativePath}: front matter must be a mapping`);
      continue;
    }
    const record = { filePath, relativePath, source, data };
    records.push(record);
    validateRecord(record, schema, errors);
    if (typeof data.id === "string" && data.id.length > 0) {
      if (recordsById.has(data.id)) errors.push(`${relativePath}: duplicate id '${data.id}' (also in ${recordsById.get(data.id).relativePath})`);
      else recordsById.set(data.id, record);
    }
  }
  for (const record of records) {
    validateLinks(record, root, notes, errors);
    validateFences(record, errors);
    validateSecrets(record, errors);
  }
  if (notes.length === 0) warnings.push("No Markdown records found.");
  return report(root, errors, warnings, notes.length, recordsById.size);
}

function validateRecord(record, schema, errors) {
  const { data, relativePath } = record;
  for (const field of schema.required_fields ?? REQUIRED_FIELDS) {
    if (!(field in data) || data[field] === null || data[field] === "") errors.push(`${relativePath}: missing required field '${field}'`);
  }
  const idPattern = new RegExp(schema.id_pattern ?? "^[a-z0-9]+(?:[._-][a-z0-9]+)*$");
  if (typeof data.id !== "string" || !idPattern.test(data.id)) errors.push(`${relativePath}: id must match the configured id pattern`);
  checkAllowedValue(record, "type", schema.allowed_types, errors);
  checkAllowedValue(record, "status", schema.allowed_statuses, errors);
  checkAllowedValue(record, "verification_status", schema.allowed_verification_statuses, errors);
  if (Number(data.registry_version) !== Number(schema.schema_version)) errors.push(`${relativePath}: unsupported registry_version '${data.registry_version}'`);
  if (!Array.isArray(data.verification_evidence) || data.verification_evidence.length === 0) errors.push(`${relativePath}: verification_evidence must be a non-empty list`);

  if (["model", "runtime-component"].includes(data.type)) {
    checkAllowedValue(record, "runtime_state", schema.allowed_runtime_states, errors);
    checkAllowedValue(record, "production_state", schema.allowed_production_states, errors);
  }
  const runtimeEvidence = data.verification_status === "runtime-verified";
  if (data.runtime_state === "verified" && !runtimeEvidence) errors.push(`${relativePath}: runtime_state verified requires runtime-verified evidence`);
  if (data.production_state === "verified" && !runtimeEvidence) errors.push(`${relativePath}: production_state verified requires runtime-verified evidence`);
  if (data.status === "active" && (data.runtime_state !== "verified" || !runtimeEvidence)) errors.push(`${relativePath}: active status requires runtime_state verified and runtime-verified evidence`);
  if (data.production_enabled === true && (data.production_state !== "verified" || !runtimeEvidence)) errors.push(`${relativePath}: production_enabled true requires production_state verified and runtime-verified evidence`);
}

function checkAllowedValue(record, field, allowed, errors) {
  const { data, relativePath } = record;
  if (!(field in data)) {
    errors.push(`${relativePath}: missing required field '${field}'`);
  } else if (!Array.isArray(allowed) || !allowed.includes(data[field])) {
    errors.push(`${relativePath}: invalid ${field} '${data[field]}'`);
  }
}

function validateLinks(record, root, notes, errors) {
  const targets = [...record.source.matchAll(/\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]/g)].map((match) => match[1].trim()).filter(Boolean);
  const notePaths = new Set(notes.map((filePath) => toPortable(path.relative(root, filePath).replace(/\.md$/i, ""))));
  const baseNames = new Map();
  for (const notePath of notePaths) {
    const baseName = path.posix.basename(notePath);
    baseNames.set(baseName, [...(baseNames.get(baseName) ?? []), notePath]);
  }
  for (const target of targets) {
    const normalized = toPortable(target).replace(/\.md$/i, "");
    const candidates = normalized.includes("/") ? [normalized] : baseNames.get(normalized) ?? [];
    if (candidates.length !== 1 || !notePaths.has(candidates[0])) errors.push(`${record.relativePath}: unresolved or ambiguous internal link '${target}'`);
  }
}

function validateFences(record, errors) {
  if ((record.source.match(/^```/gm) ?? []).length % 2 !== 0) errors.push(`${record.relativePath}: unclosed fenced code block`);
}

function validateSecrets(record, errors) {
  const secretPatterns = [
    /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/i,
    /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s]+/i,
    /\bAKIA[0-9A-Z]{16}\b/,
    /^(?:api[_ -]?key|password|secret|token|database_url)\s*:\s*(?!\s*(?:null|none|redacted|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})\s*$).+$/im,
  ];
  if (secretPatterns.some((pattern) => pattern.test(record.source))) errors.push(`${record.relativePath}: likely secret value or secret-bearing connection string detected`);
}

function extractFrontMatter(source) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(source);
  return match ? match[1] : null;
}

function parseYamlFile(filePath, label, errors) {
  if (!isFile(filePath)) {
    errors.push(`Missing ${label}: ${filePath}`);
    return null;
  }
  return parseYaml(fs.readFileSync(filePath, "utf8"), label, errors);
}

function parseYaml(source, label, errors) {
  try {
    return yaml.load(source, { json: false });
  } catch (error) {
    errors.push(`${label}: invalid YAML: ${error.message.split("\n")[0]}`);
    return undefined;
  }
}

function listMarkdownFiles(root) {
  const files = [];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === ".obsidian") continue;
    const entryPath = path.join(root, entry.name);
    if (entry.isDirectory()) files.push(...listMarkdownFiles(entryPath));
    else if (entry.isFile() && entry.name.toLowerCase().endsWith(".md")) files.push(entryPath);
  }
  return files.sort();
}

function report(vaultPath, errors, warnings, noteCount, recordCount) {
  return { vaultPath, valid: errors.length === 0, noteCount, recordCount, errors, warnings };
}

function isDirectory(value) {
  try { return fs.statSync(value).isDirectory(); } catch { return false; }
}

function isFile(value) {
  try { return fs.statSync(value).isFile(); } catch { return false; }
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function toPortable(value) {
  return value.replaceAll("\\", "/");
}

function printReport(result, json) {
  if (json) return console.log(JSON.stringify(result, null, 2));
  console.log(`Atlas Brain validation ${result.valid ? "passed" : "failed"}`);
  console.log(`Vault: ${result.vaultPath}`);
  console.log(`Records: ${result.recordCount}/${result.noteCount}`);
  for (const warning of result.warnings) console.log(`WARNING: ${warning}`);
  for (const error of result.errors) console.log(`ERROR: ${error}`);
}

function main(argv) {
  const [vaultPath, ...options] = argv;
  const json = options.includes("--json");
  if (!vaultPath || options.some((option) => option !== "--json")) {
    console.error("Usage: node src/validate-vault.mjs <vault-path> [--json]");
    process.exitCode = 2;
    return;
  }
  try {
    const result = validateVault(vaultPath);
    printReport(result, json);
    process.exitCode = result.valid ? 0 : 1;
  } catch (error) {
    console.error(`Validator error: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2));
