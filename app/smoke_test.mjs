#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Zero-dependency smoke & security test suite for The Garden Local App (app/server.mjs).
 * Runs completely offline (skipModelProbes: true) against an ephemeral 127.0.0.1 port.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createGardenServer } from './server.mjs';

const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'garden-app-test-'));
const dataDir = path.join(tmpBase, 'data');
const workDir = path.join(tmpBase, 'notes');
const outsideFile = path.join(tmpBase, 'outside.txt');
fs.mkdirSync(workDir, { recursive: true });
fs.writeFileSync(path.join(workDir, 'sample.md'), '# Synthetic Note\nRenewal #4082 variance: 5 seats.\n', 'utf8');
fs.writeFileSync(outsideFile, 'must-never-be-read', 'utf8');

const app = createGardenServer({ port: 0, dataDir, skipModelProbes: true });
const { url, token } = await app.start();

try {
  // 1. Missing token rejected
  const unauth = await fetch(`${url}/api/state`);
  assert.equal(unauth.status, 403, 'Unauthenticated /api/state must return 403');

  // 2. Foreign Origin rejected
  const badOrigin = await fetch(`${url}/api/state`, {
    headers: { 'X-Garden-Token': token, Origin: 'https://evil.example.invalid' }
  });
  assert.equal(badOrigin.status, 403, 'Foreign Origin must return 403');

  // 3. GET / serves UI with injected token & strict security headers
  const rootRes = await fetch(`${url}/`);
  assert.equal(rootRes.status, 200);
  assert.equal(rootRes.headers.get('x-frame-options'), 'DENY');
  const csp = rootRes.headers.get('content-security-policy') || '';
  assert.ok(csp.includes("connect-src 'self'"), 'CSP must lock connect-src to self');
  const html = await rootRes.text();
  assert.ok(html.includes(`content="${token}"`), 'Session token must be injected into UI');

  const authHeaders = { 'X-Garden-Token': token, 'Content-Type': 'application/json' };

  // 4. Blank-slate initial state
  const st0 = await (await fetch(`${url}/api/state`, { headers: { 'X-Garden-Token': token } })).json();
  assert.deepEqual(st0.enabledAddons, [], 'Fresh Garden must start with 0 enabled add-ons');
  assert.deepEqual(st0.seeds, [], 'Fresh Garden must start with 0 seeds');

  // 5. Grant folder + read valid file + block path traversal
  const addF = await (await fetch(`${url}/api/folders/add`, {
    method: 'POST', headers: authHeaders, body: JSON.stringify({ path: workDir })
  })).json();
  assert.equal(addF.ok, true);
  assert.equal(addF.files.length, 1);

  const readOk = await (await fetch(`${url}/api/files/read`, {
    method: 'POST', headers: authHeaders, body: JSON.stringify({ root: addF.folder, rel: 'sample.md' })
  })).json();
  assert.ok(readOk.text.includes('Renewal #4082'));
  assert.ok(readOk.hash.startsWith('sha256:'));

  const readEsc = await fetch(`${url}/api/files/read`, {
    method: 'POST', headers: authHeaders, body: JSON.stringify({ root: addF.folder, rel: '../outside.txt' })
  });
  assert.equal(readEsc.status, 403, 'Path traversal outside granted root must return 403');

  // 6. API key masking & model exposure
  await fetch(`${url}/api/config`, {
    method: 'POST', headers: authHeaders,
    body: JSON.stringify({ keys: { openai: 'sk-synthetic-demo-key-9876' } })
  });
  const st1 = await (await fetch(`${url}/api/state`, { headers: { 'X-Garden-Token': token } })).json();
  assert.equal(st1.keysMasked.openai, 'sk-s…9876', 'API key must be masked in state responses');
  assert.ok(!JSON.stringify(st1).includes('sk-synthetic-demo-key-9876'), 'Raw API key must never leak to browser');

  const models = await (await fetch(`${url}/api/models`, { headers: { 'X-Garden-Token': token } })).json();
  assert.ok(models.groups.some(g => g.id === 'openai'), 'Configured BYO provider must appear in /api/models');

  // 7. RFC-0001 Draft 0.2 Ed25519 decision signing + _sd withholding
  const signRes = await (await fetch(`${url}/api/sign-decision`, {
    method: 'POST', headers: authHeaders,
    body: JSON.stringify({
      question: 'Resolve synthetic 5-seat variance?',
      options: { a: 'Pay full', b: 'Hold & request credit', c: 'Defer' },
      chosen: 'b',
      rationale: 'Private negotiation note — must stay withheld',
      withholdRationale: true
    })
  })).json();
  assert.equal(signRes.ok, true);
  const pkt = signRes.record.packet;
  assert.equal(pkt.gp, 'grove-packet.v1');
  assert.equal(pkt.kind, 'decision');
  assert.equal(pkt.body.chosen, 'b');
  assert.equal('rationale' in pkt.body, false, 'Withheld rationale must not appear in plaintext body');
  assert.equal(pkt.body._sd.length, 4, '_sd array must be decoy-padded to 4 digests');
  assert.deepEqual(pkt.sd, { alg: 'sha-256' }, 'sd.alg must be sha-256 when _sd is present');
  assert.equal(pkt.provenance.authored_by, 'human', 'provenance.authored_by must be human');
  assert.ok(pkt.id.startsWith('gp1:sha256:'));
  assert.equal(pkt.sig.alg, 'Ed25519');

  // Independently verify Ed25519 signature over grove-packet.v1/sig\n || sha256(JCS)
  const rawPub = Buffer.from(pkt.issuer.key.slice('ed25519:'.length), 'base64url');
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const pubKeyObj = crypto.createPublicKey({ key: Buffer.concat([spkiPrefix, rawPub]), format: 'der', type: 'spki' });
  const idDigest = Buffer.from(pkt.id.slice('gp1:sha256:'.length), 'hex');
  const sigInput = Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), idDigest]);
  const sigBytes = Buffer.from(pkt.sig.value, 'base64url');
  assert.equal(crypto.verify(null, sigInput, pubKeyObj, sigBytes), true, 'Ed25519 signature must verify');

  // 8. Chat persistence
  const chatRes = await (await fetch(`${url}/api/chat`, {
    method: 'POST', headers: authHeaders,
    body: JSON.stringify({ text: 'Hello local garden seed' })
  })).json();
  assert.equal(chatRes.seed.msgs.length, 2);
  const st2 = await (await fetch(`${url}/api/state`, { headers: { 'X-Garden-Token': token } })).json();
  assert.equal(st2.seeds.length, 1);

  console.log('OK: app/smoke_test.mjs passed (8/8 security, isolation, masking, RFC-0001 Ed25519 & persistence checks)');
} finally {
  await app.stop();
  fs.rmSync(tmpBase, { recursive: true, force: true });
}
