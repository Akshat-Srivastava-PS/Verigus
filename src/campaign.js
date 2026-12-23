// Campaign correlation — ARTEX-style defence (Dec 22, 2026).
//
// ARTEX runs many short-lived worker agents in parallel. Each worker does a
// small piece, often from a different IP/fingerprint, so per-session scoring
// alone can rate every worker low-risk while together they are one campaign.
// The existing swarm signal only correlates nodes that share a declared
// operator — ARTEX workers declare nothing. This module correlates by
// TECHNIQUE instead: distinct fingerprints hitting the same sensitive
// technique class inside a short window count as one coordinated campaign.
//
// Detection only: it adds risk and a reason. It never lifts a block and
// never grants the fast path.
'use strict';

const WINDOW_MS = 10 * 60 * 1000; // 10-minute correlation window
const MIN_FINGERPRINTS = 4; // distinct workers before it reads as a campaign
const CAMPAIGN_BOOST = 20;

// Sensitive technique classes an agentic offensive framework works through.
// Ordinary browsing/catalog traffic is deliberately absent — only classes
// with no benign reason to arrive from many fresh fingerprints at once.
const TECHNIQUES = [
  { id: 'auth-attack', label: 'login / credential probing', re: /^\/(login|signin|sign-in|auth)(\/|$|\?)/i },
  { id: 'account-recovery-abuse', label: 'password-reset / account-recovery probing', re: /^\/(account\/reset|password|forgot|reset|recover)(\/|$|\?)/i },
  { id: 'api-surface-harvesting', label: 'API documentation harvesting', re: /^\/(openapi|swagger|api-docs|graphql|\.well-known\/openapi)/i },
  { id: 'bundle-harvesting', label: 'JS bundle / source-map harvesting', re: /\.(js\.map|map)$/i },
  { id: 'sensitive-path-hunting', label: 'sensitive-path hunting', re: /^\/(\.env|\.git|config|backup|admin|\.aws)/i },
  { id: 'tenant-probing', label: 'cross-tenant / object-id probing', re: /^\/(api\/v1\/)?(tenants?|orgs?|workspaces?|accounts?)\/\d+/i },
];

function techniqueFor(path) {
  for (const t of TECHNIQUES) if (t.re.test(path || '')) return t;
  return null;
}

class CampaignTracker {
  constructor(options) {
    const opts = options || {};
    this.windowMs = opts.windowMs || WINDOW_MS;
    this.minFingerprints = opts.minFingerprints || MIN_FINGERPRINTS;
    this.boost = opts.boost || CAMPAIGN_BOOST;
    this.events = []; // { fingerprint, techniqueId, ts }
  }

  _prune(now) {
    const cutoff = now - this.windowMs;
    this.events = this.events.filter((e) => e.ts >= cutoff);
  }

  /**
   * Record one request. Returns a campaign signal when this request's
   * technique class is being worked by >= minFingerprints distinct
   * fingerprints inside the window, else null.
   */
  observe(fingerprint, path, now) {
    const ts = now || Date.now();
    const technique = techniqueFor(path);
    if (!technique) return null;
    this._prune(ts);
    this.events.push({ fingerprint, techniqueId: technique.id, ts });
    const workers = new Set(
      this.events.filter((e) => e.techniqueId === technique.id).map((e) => e.fingerprint),
    );
    if (workers.size < this.minFingerprints) return null;
    return {
      techniqueId: technique.id,
      label: technique.label,
      workers: workers.size,
      boost: this.boost,
      reason: `coordinated campaign: ${workers.size} distinct agents running ${technique.label} within ${Math.round(this.windowMs / 60000)} minutes (ARTEX-style parallel workers)`,
    };
  }

  status() {
    this._prune(Date.now());
    const byTechnique = {};
    for (const e of this.events) {
      if (!byTechnique[e.techniqueId]) byTechnique[e.techniqueId] = new Set();
      byTechnique[e.techniqueId].add(e.fingerprint);
    }
    return {
      windowMinutes: Math.round(this.windowMs / 60000),
      minFingerprints: this.minFingerprints,
      activeTechniques: Object.entries(byTechnique).map(([id, fps]) => ({ id, workers: fps.size })),
    };
  }
}

module.exports = { CampaignTracker, techniqueFor, TECHNIQUES, WINDOW_MS, MIN_FINGERPRINTS, CAMPAIGN_BOOST };
