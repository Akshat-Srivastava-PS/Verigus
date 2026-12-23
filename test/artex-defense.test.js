// ARTEX-style defence tests (Dec 22, 2026): campaign correlation across
// fingerprints, technique task shapes, sensitivity, and shipped rules.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { CampaignTracker, techniqueFor } = require('../src/campaign');
const { Session } = require('../src/taskGraph');
const scoring = require('../src/scoring');
const { RuleMarketplace } = require('../src/rules');

test('campaign tracker: parallel workers on one technique read as one campaign', () => {
  const c = new CampaignTracker();
  const now = Date.now();
  assert.equal(c.observe('fp1', '/login', now), null);
  assert.equal(c.observe('fp2', '/login', now), null);
  assert.equal(c.observe('fp3', '/signin', now), null);
  const signal = c.observe('fp4', '/auth/login', now);
  assert.ok(signal);
  assert.equal(signal.techniqueId, 'auth-attack');
  assert.equal(signal.workers, 4);
  assert.ok(signal.boost > 0);
});

test('campaign tracker: same fingerprint repeatedly is not a campaign', () => {
  const c = new CampaignTracker();
  const now = Date.now();
  for (let i = 0; i < 10; i += 1) assert.equal(c.observe('fp1', '/login', now), null);
});

test('campaign tracker: benign browsing never correlates', () => {
  const c = new CampaignTracker();
  const now = Date.now();
  for (const fp of ['a', 'b', 'c', 'd', 'e']) {
    assert.equal(c.observe(fp, '/products', now), null);
    assert.equal(c.observe(fp, '/', now), null);
  }
});

test('campaign tracker: old events fall out of the window', () => {
  const c = new CampaignTracker({ windowMs: 1000 });
  const t0 = Date.now();
  c.observe('fp1', '/login', t0);
  c.observe('fp2', '/login', t0);
  c.observe('fp3', '/login', t0);
  assert.equal(c.observe('fp4', '/login', t0 + 5000), null);
});

test('techniqueFor classifies ARTEX technique classes', () => {
  assert.equal(techniqueFor('/account/reset').id, 'account-recovery-abuse');
  assert.equal(techniqueFor('/openapi.json').id, 'api-surface-harvesting');
  assert.equal(techniqueFor('/static/app.js.map').id, 'bundle-harvesting');
  assert.equal(techniqueFor('/api/v1/tenants/42').id, 'tenant-probing');
  assert.equal(techniqueFor('/products'), null);
});

test('task graph classifies ARTEX technique shapes', () => {
  const mk = (paths) => {
    const s = new Session('fp');
    for (const p of paths) s.add({ path: p, method: 'GET' });
    return s.taskShape();
  };
  assert.equal(mk(['/forgot', '/account/reset']), 'recovery-abuse');
  assert.equal(mk(['/openapi.json', '/swagger']), 'surface-harvesting');
  assert.equal(mk(['/tenants/1', '/tenants/2', '/tenants/3']), 'tenant-probing');
  assert.equal(mk(['/login', '/login', '/login']), 'credential-probing');
});

test('sensitivity weights recovery, API docs, source maps, tenant objects', () => {
  assert.ok(scoring.sensitivityOf('/account/reset').score >= 30);
  assert.ok(scoring.sensitivityOf('/openapi.json').score >= 25);
  assert.ok(scoring.sensitivityOf('/app.js.map').score >= 25);
  assert.ok(scoring.sensitivityOf('/api/v1/tenants/7').score >= 25);
  assert.ok(scoring.taskShapeSensitivity('recovery-abuse') >= 30);
});

test('shipped ARTEX rules load and match', () => {
  const rules = new RuleMarketplace();
  const ids = rules.rules.map((r) => r.id);
  for (const id of ['artex-password-spray', 'artex-recovery-abuse', 'artex-surface-harvesting', 'artex-tenant-probing', 'artex-headless-worker']) {
    assert.ok(ids.includes(id), `missing rule ${id}`);
  }
  assert.equal(rules.invalid.length, 0);
  const s = new Session('fp');
  for (let i = 0; i < 5; i += 1) s.add({ path: '/login', method: 'POST' });
  const hits = rules.match(s, { query: '', userAgent: 'HeadlessChrome' });
  assert.ok(hits.some((h) => h.rule.id === 'artex-password-spray'));
  assert.ok(hits.some((h) => h.rule.id === 'artex-headless-worker'));
});
