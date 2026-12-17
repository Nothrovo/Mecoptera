'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');
const { inflateRawSync } = require('node:zlib');

const ROOT = path.resolve(__dirname, '..');
const SOURCE = path.join(ROOT, 'docs', 'TECHNICAL.md');
const BUILDER = path.join(ROOT, 'scripts', 'build_docs.py');
const REQUIRED_DIAGRAMS = [
  'mecoptera-deployment.png',
  'mecoptera-pipeline.png',
  'mecoptera-web-usage.png',
];

function markdown() {
  return fs.readFileSync(SOURCE, 'utf8');
}

function runBuilder(args, options = {}) {
  return spawnSync(options.python || 'python3', [BUILDER, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...options.env },
  });
}

function tinyPng() {
  return Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
    'base64',
  );
}

function zipEntries(buffer) {
  const entries = new Map();
  let eocd = -1;
  for (let i = buffer.length - 22; i >= Math.max(0, buffer.length - 65557); i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  assert.notEqual(eocd, -1, 'DOCX must contain a ZIP end-of-central-directory record');
  const count = buffer.readUInt16LE(eocd + 10);
  let offset = buffer.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    assert.equal(buffer.readUInt32LE(offset), 0x02014b50, 'invalid ZIP central directory');
    const method = buffer.readUInt16LE(offset + 10);
    const compressedSize = buffer.readUInt32LE(offset + 20);
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    const localOffset = buffer.readUInt32LE(offset + 42);
    const name = buffer.subarray(offset + 46, offset + 46 + nameLength).toString('utf8');
    assert.equal(buffer.readUInt32LE(localOffset), 0x04034b50, 'invalid ZIP local header');
    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const localExtraLength = buffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLength + localExtraLength;
    const compressed = buffer.subarray(dataStart, dataStart + compressedSize);
    assert.ok(method === 0 || method === 8, `unsupported ZIP compression method ${method}`);
    entries.set(name, method === 0 ? compressed : inflateRawSync(compressed));
    offset += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

test('canonical Markdown follows the SOC Lab structure and revision metadata', () => {
  const md = markdown();
  assert.match(md, /^# Mecoptera\s*$/m);
  assert.match(md, /Dokumentasi Teknis/);
  assert.match(md, /INTERNAL — SOC Lab\s+\|\s+Do not share outside authorised named recipients/);
  assert.match(md, /^## DOCUMENT CONTROL$/m);
  assert.match(md, /^## VERSION HISTORY$/m);
  assert.match(md, /SOC-DOC-MECOPTERA-001/);
  assert.match(md, /\| Version \| 1\.0 \|/);
  assert.match(md, /\| Reviewed by \/ date \| TBD \|/);
  assert.match(md, /\| 1\.0 \| 2026-12-16 \| Hadi Nurhasan Darma \| TBD \|/);

  const sections = [...md.matchAll(/^## (\d+)\. (.+)$/gm)];
  assert.equal(sections.length, 12, 'the canonical source must have exactly 12 numbered sections');
  assert.deepEqual(sections.map((m) => Number(m[1])), Array.from({ length: 12 }, (_, i) => i + 1));
  assert.match(md, /^## Daftar Isi$/m);
});

test('documentation pins the deployed Mecoptera topology and trust boundaries', () => {
  const md = markdown();
  for (const value of [
    'http://<mecoptera-host>:8788',
    'postgres:5432/diptera_v3',
    'http://gotenberg:3000',
    'http://<ollama-primary>:11434',
    'http://<ollama-secondary>:11434',
    'http://<ip-intel-host>:8899',
    'http://<neuroptera-host>:3000',
    'https://<dfir-iris-asoc-host>',
    'https://<dfir-iris-soc-host>',
    'smtp.example.com:465',
  ]) assert.ok(md.includes(value), `missing deployed endpoint: ${value}`);

  assert.doesNotMatch(md, /192\.168\.1\.10/);
  assert.doesNotMatch(md, /10\.20\.100\.|192\.168\.30\.|157\.245\.206\.186|mail\.infoguard\.id|\/home\/nothrovo/i);
  assert.doesNotMatch(md, /https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/i);
  assert.doesNotMatch(md, /\b(wicida|instikibali|petra|pradita|ikmicirebon)\b/i);
  assert.ok(md.includes('Deployment attestation: 2026-12-16'));

  const compose = fs.readFileSync(path.join(ROOT, 'docker-compose.yml'), 'utf8');
  const cfg = fs.readFileSync(path.join(ROOT, 'internal', 'config', 'config.go'), 'utf8');
  assert.ok(compose.includes('${APP_PORT:-8788}:8788'));
  assert.ok(cfg.includes('envInt("PORT", 8788)'));
});

test('documentation covers stable Mecoptera symbols, AI pipeline, IRIS compatibility, and delivery rules', () => {
  const md = markdown();
  for (const term of [
    'ParseRawAlerts',
    'ComposeACADReport',
    'ReportJSONSchema',
    'repairTruncatedJSON',
    'DeliverRunChannels',
    'RetryChannel',
    'IdempotencyKey',
    'CancelActiveRun',
    'FOR UPDATE SKIP LOCKED',
    'deterministic_fallback',
    'CollabDoc',
    'git bundle',
    'ACAD CSIRT — Dokumen Rahasia Restricted',
    'Langkah 1',
    'Langkah 8',
    '| Fitur | Cara pakai | Perilaku / hasil |',
    'node --test test/documentation.test.js',
  ]) assert.ok(md.includes(term), `missing behavior or stable symbol reference: ${term}`);
});

test('source references all rendered diagrams and no raw Mermaid', () => {
  const md = markdown();
  for (const diagram of REQUIRED_DIAGRAMS) {
    assert.ok(md.includes(`diagrams/${diagram}`), `source must reference ${diagram}`);
  }
  assert.doesNotMatch(md, /```mermaid/i);
});

test('builder proportionally fits production diagrams within page-safe bounds', () => {
  const source = fs.readFileSync(BUILDER, 'utf8');
  assert.match(source, /MAX_IMAGE_WIDTH_INCHES\s*=\s*6\.25/);
  assert.match(source, /MAX_IMAGE_HEIGHT_INCHES\s*=\s*6\.4/);
  assert.match(source, /width_inches\s*=\s*min\(MAX_IMAGE_WIDTH_INCHES,\s*MAX_IMAGE_HEIGHT_INCHES\s*\*\s*aspect_ratio\)/);
});

test('builder removes a stale final artifact and fails closed when rendered diagrams are missing', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'mecoptera-docs-missing-'));
  try {
    const output = path.join(temp, 'out.docx');
    fs.writeFileSync(output, 'stale publishable artifact');
    const result = runBuilder(['--diagram-dir', temp, '--output', output]);
    assert.notEqual(result.status, 0, 'builder must fail when diagram inputs are absent');
    const message = result.stdout + result.stderr;
    for (const diagram of REQUIRED_DIAGRAMS) assert.ok(message.includes(diagram), `missing error must name ${diagram}`);
    assert.equal(fs.existsSync(output), false, 'failed build must remove any stale final artifact');
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test('default python command builds a valid DOCX with native headings, tables, callouts, and 3 embedded diagrams', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'mecoptera-docs-build-'));
  try {
    const diagramDir = path.join(temp, 'diagrams');
    fs.mkdirSync(diagramDir);
    for (const diagram of REQUIRED_DIAGRAMS) fs.writeFileSync(path.join(diagramDir, diagram), tinyPng());
    const output = path.join(temp, 'TECHNICAL.docx');
    const result = runBuilder(['--diagram-dir', diagramDir, '--output', output]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.ok(fs.statSync(output).size > 10_000, 'DOCX artifact is unexpectedly small');

    const entries = zipEntries(fs.readFileSync(output));
    for (const required of ['[Content_Types].xml', 'word/document.xml', 'word/styles.xml']) {
      assert.ok(entries.has(required), `DOCX package is missing ${required}`);
    }
    const xml = entries.get('word/document.xml').toString('utf8');
    assert.equal((xml.match(/w:pStyle w:val="Heading1"/g) || []).length, 12, 'DOCX must contain 12 Heading 1 sections');
    assert.match(xml, /w:pStyle w:val="Title"/);
    assert.match(xml, /w:pStyle w:val="Subtitle"/);
    const tableCount = (xml.match(/<w:tbl>/g) || []).length;
    assert.ok(tableCount >= 8, 'DOCX must use native tables and callout containers');
    assert.ok((xml.match(/<w:tblHeader\/>/g) || []).length >= 10, 'data-table headers must repeat across pages');
    assert.ok((xml.match(/<w:cantSplit\/>/g) || []).length >= tableCount, 'table rows must not split across pages');
    assert.match(xml, /<w:pageBreakBefore\/>[\s\S]{0,300}Endpoint Terverifikasi untuk Topologi Ini/, 'the endpoint inventory must start on a fresh page');
    assert.equal((xml.match(/<w:drawing>/g) || []).length, 3, 'DOCX must embed all 3 rendered diagrams');
    assert.doesNotMatch(xml, /<a:srcRect/, 'diagram images must not be cropped');
    const extents = [...xml.matchAll(/<wp:extent cx="(\d+)" cy="(\d+)"\/>/g)].map((match) => ({ cx: Number(match[1]), cy: Number(match[2]) }));
    assert.equal(extents.length, 3);
    assert.ok(Math.max(...extents.map((extent) => extent.cx)) <= Math.round(6.5 * 914400), 'diagram width must fit the page');
    assert.ok(Math.max(...extents.map((extent) => extent.cy)) <= Math.round(6.4 * 914400), 'diagram height must fit the page');
    assert.doesNotMatch(xml, /```|```mermaid/);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
