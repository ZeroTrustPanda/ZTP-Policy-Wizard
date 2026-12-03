/**
 * Idempotent ZIA executor (GLB-03/04/05, VAL-02).
 * The dry run and the apply run the SAME code: in a dry run every write is recorded instead of sent, so the preview
 * shows exactly what the apply will do. Objects are matched by name:
 *   - missing                 → CREATE
 *   - present, fields differ  → UPDATE (only the fields the wizard manages; the rule keeps its position)
 *   - present, fields match   → NO_CHANGE
 * One failure never stops the rest; objects that depend on a failed one are reported as SKIPPED.
 */
const { SANDBOX_PROTOCOLS } = require('./zia-areas');

const list = (r) => (Array.isArray(r) ? r : (r && (r.list || r.items)) || []);
const READ_ONLY = ['lastModifiedTime', 'lastModifiedBy', 'accessControl', 'predefined', 'defaultRule', 'creationTime', 'modifiedTime', 'modifiedBy'];
const IGNORE_IN_DIFF = new Set(['order', 'rank', 'id']);

// ---------- comparison ----------
const emptyish = (v) => v === undefined || v === null || v === false || v === '' || v === 0 || (Array.isArray(v) && v.length === 0);
function norm(v) {
  if (Array.isArray(v)) {
    const m = v.map(x => (x && typeof x === 'object') ? (x.id !== undefined ? String(x.id) : JSON.stringify(norm(x))) : String(x));
    return m.sort();
  }
  if (v && typeof v === 'object') {
    if (v.id !== undefined && Object.keys(v).every(k => ['id', 'name', 'url', 'profileSeq', 'extensions'].includes(k))) return String(v.id);
    return v;
  }
  return v === undefined || v === null ? '' : String(v);
}
/** Fields of `desired` that differ from `existing` (returns [] when everything the wizard manages already matches). */
function diff(desired, existing, path = '') {
  const out = [];
  for (const [k, dv] of Object.entries(desired || {})) {
    if (IGNORE_IN_DIFF.has(k)) continue;
    const ev = existing ? existing[k] : undefined;
    const p = path ? `${path}.${k}` : k;
    if (emptyish(dv) && emptyish(ev)) continue;
    if (dv && typeof dv === 'object' && !Array.isArray(dv) && dv.id === undefined) {
      out.push(...diff(dv, ev && typeof ev === 'object' ? ev : {}, p));
      continue;
    }
    if (JSON.stringify(norm(dv)) !== JSON.stringify(norm(ev))) out.push(p);
  }
  return out;
}

/** v2.2: before → after values for the changed fields (short, for the dry-run view). */
const short = (v) => { const t = typeof v === 'string' ? v : JSON.stringify(v === undefined ? null : v); return t.length > 140 ? t.slice(0, 137) + '…' : t; };
function details(changes, want, existing) {
  const get = (o, p) => p.split('.').reduce((x, k) => (x == null ? undefined : x[k]), o);
  return changes.filter(c => !/^order \(/.test(c)).map(f => ({ field: f, from: short(get(existing, f)), to: short(get(want, f)) }));
}
const strip = (o) => { const c = JSON.parse(JSON.stringify(o || {})); for (const k of ['lastModifiedTime', 'lastModifiedBy', 'accessControl', 'creationTime', 'modifiedTime', 'modifiedBy']) delete c[k]; return c; };

// v2.8: provenance tag. Every object the wizard writes carries it at the end of its description, so the shadow check,
// the posture score and cleanup can tell the wizard's objects from the customer's even when a prefix is reused.
const TAG = '[ZTP POV]';
const isOurs = (o, prefix) => !!o && ((prefix && typeof o.name === 'string' && o.name.startsWith(`${prefix}-`)) ||
  (typeof o.configuredName === 'string' && prefix && o.configuredName.startsWith(`${prefix}-`)) || (typeof o.description === 'string' && o.description.includes(TAG)));

// ZIA rejects descriptions over 255 bytes on several object types (e.g. DLP dictionaries). The tag is kept when trimming.
function clampDescription(b) {
  if (!b || typeof b.description !== 'string') return b;
  const base = b.description.replace(/\s*\[ZTP POV\]\s*$/, '').trimEnd();
  let d = base ? `${base} ${TAG}` : TAG;
  if (Buffer.byteLength(d) <= 255) return { ...b, description: d };
  let t = base;
  while (Buffer.byteLength(t + '… ' + TAG) > 255) t = t.slice(0, -1);
  return { ...b, description: t.trimEnd() + '… ' + TAG };
}

class ZiaEngine {
  constructor(client, { dryRun = true, logger = null } = {}) {
    this.client = client;
    this.dryRun = dryRun;
    this.logger = logger;
    this.ledger = [];      // per object: { product, category, name, action, changes, error, id, note }
    this.warnings = [];
    this.cache = {};
    this.wrote = false;
    this.seq = 0;
    this.undo = [];   // v2.2 snapshot: how to put every change back (create → delete, update → previous body)
    this.planned = []; // v2.8: every rule body the run creates or keeps, for the shadow check
    this.rulePaths = {}; // v2.9: listPath → { category, createPath, updatePath } of every rule list the run worked on
  }

  /** v2.8: what the dry run saw of the tenant — id, order, state and modified time of every object list it read. */
  fingerprint() {
    const out = {};
    for (const [k, v] of Object.entries(this.cache)) {
      if (!Array.isArray(v) || k.startsWith('order:')) continue;
      out[k] = v.map(o => [o.id, o.order, o.state, o.lastModifiedTime || o.modifiedTime || 0, o.name || o.configuredName]).sort((a, b) => String(a[0]).localeCompare(String(b[0])));
    }
    return out;
  }
  lists() {
    const out = {};
    for (const [k, v] of Object.entries(this.cache)) if (Array.isArray(v) && !k.startsWith('order:')) out[k] = v;
    return out;
  }

  record(entry) {
    const e = { product: 'ZIA', ...entry };
    this.ledger.push(e);
    if (this.logger && !this.dryRun) this.logger.logPolicyApply(e.category, e.name, e.action, e.error ? { error: e.error } : { success: true, id: e.id, changes: e.changes });
    return e;
  }

  async get(path) {
    if (!this.cache[path]) this.cache[path] = list(await this.client.apiCall('GET', path));
    return this.cache[path];
  }

  async nextOrder(path, { afterPredefined = false } = {}) {
    const key = `order:${path}`;
    if (this.cache[key] === undefined) {
      let start = 1;
      try {
        const rules = (await this.get(path)).filter(r => !r.defaultRule);
        start = Math.max(0, ...rules.filter(r => !afterPredefined || r.predefined).map(r => r.order || 0)) + 1;
        if (!afterPredefined) start = Math.max(0, ...rules.map(r => r.order || 0)) + 1;
      } catch (e) { /* start at 1 */ }
      this.cache[key] = start;
    }
    return this.cache[key]++;
  }

  /** The bottom of the list (below every rule, predefined ones included), read fresh. */
  async lastOrder(path) {
    this.cache[path] = null;
    const rules = (await this.get(path)).filter(r => !r.defaultRule);
    return Math.max(0, ...rules.map(r => r.order || 0)) + 1;
  }

  releaseOrder(path, order) {
    const key = `order:${path}`;
    if (this.cache[key] === order + 1) this.cache[key] = order;
  }

  /**
   * Create-or-update one object.
   * spec: { category, name, listPath, createPath, updatePath(id), body | build(order), orderPath?, orderOpts?, match?(obj), createFallback?(err, body) }
   * Rule order is only taken when a rule is actually created, so updates never leave gaps.
   */
  async upsert(spec) {
    const { category, name } = spec;
    const body = clampDescription(spec.build ? spec.build(0) : spec.body);
    let existing = null;
    try {
      const items = await this.get(spec.listPath);
      existing = items.find(spec.match || (o => o && (o.name === name || o.configuredName === name)));
    } catch (e) {
      return this.record({ category, name, action: 'FAILED', error: `Could not read existing ${category}: ${e.message}` });
    }
    if (spec.build && !this.rulePaths[spec.listPath]) this.rulePaths[spec.listPath] = { category, createPath: spec.createPath, updatePath: spec.updatePath };
    if (spec.build) this.planned.push({ category, listPath: spec.listPath, body: existing ? { ...body, order: existing.order } : body });
    if (existing) {
      const want = spec.adjust ? spec.adjust(body, existing) : body;
      const changes = diff(want, existing);
      // A catch-all rule that is no longer last (e.g. it sits above Zscaler's predefined rules) is moved to the bottom.
      let moveTo = null;
      // v2.10: a rule that belongs at the top (Block-QUIC, Inspect Copilot) is moved back to order 1
      // ("at the top" = above every Zscaler predefined rule, so a second top rule such as AI Guard's does not make it move back and forth)
      if (spec.placeFirst && existing.order !== undefined && existing.order !== 1) {
        const pre = (this.cache[spec.listPath] || []).filter(o => o && o.predefined && !o.defaultRule && o.id !== existing.id).map(o => o.order || 0);
        if (pre.length ? existing.order > Math.min(...pre) : true) { moveTo = 1; changes.push(`order (${existing.order} → 1)`); }
      }
      if (spec.placeLast) {
        const others = (this.cache[spec.listPath] || []).filter(o => o && !o.defaultRule && o.id !== existing.id && o.order !== undefined);
        const max = Math.max(0, ...others.map(o => o.order));
        if (existing.order !== undefined && existing.order < max) { moveTo = max; changes.push(`order (${existing.order} → bottom, ${max})`); }
      }
      if (!changes.length) return this.record({ category, name, action: 'NO_CHANGE', id: existing.id });
      const det = details(changes, want, existing);
      if (this.dryRun) return this.record({ category, name, action: 'UPDATE', id: existing.id, changes, details: det });
      // v2.8: read the object again just before writing it; if someone changed it since the run read it, leave it alone
      const when = (o) => o && (o.lastModifiedTime || o.modifiedTime);
      if (when(existing)) {
        try {
          const now = await this.client.apiCall('GET', spec.updatePath(existing.id));
          if (now && when(now) && when(now) !== when(existing)) {
            return this.record({ category, name, action: 'SKIPPED', id: existing.id, changes, error: 'Changed in the ZIA portal after this run read it; left as it is. Run the dry run again to see the new state.' });
          }
        } catch (e) { /* the object cannot be read singly: carry on with the list copy */ }
      }
      const merged = clampDescription({ ...existing, ...want, id: existing.id });
      if (existing.order !== undefined) merged.order = moveTo || existing.order;   // re-runs only move a catch-all back to the bottom
      for (const k of READ_ONLY) delete merged[k];
      try {
        await this.client.apiCall('PUT', spec.updatePath(existing.id), merged);
        this.wrote = true;
        this.undo.push({ op: 'PUT', path: spec.updatePath(existing.id), body: strip(existing), label: `${category}: ${name}` });
        this.cache[spec.listPath] = null;
        return this.record({ category, name, action: 'UPDATE', id: existing.id, changes, details: det });
      } catch (e) {
        return this.record({ category, name, action: 'FAILED', id: existing.id, error: e.message, changes });
      }
    }
    if (this.dryRun) {
      if (spec.build && !spec.placeLast && !spec.placeFirst) await this.nextOrder(spec.orderPath || spec.listPath, spec.orderOpts);
      return this.record({ category, name, action: 'CREATE', id: `new:${++this.seq}` });
    }
    let takenOrder;
    const orderPath = spec.orderPath || spec.listPath;
    try {
      let created;
      if (spec.build) takenOrder = spec.placeFirst ? 1 : spec.placeLast ? await this.lastOrder(orderPath) : await this.nextOrder(orderPath, spec.orderOpts);
      const createBody = spec.build ? clampDescription(spec.build(takenOrder)) : clampDescription(body);
      try { created = await this.client.apiCall('POST', spec.createPath, createBody); }
      catch (e0) {
        let e = e0;
        // v2.10: a tenant that does not allow a custom rule at order 1 gets it right after its predefined rules
        if (spec.placeFirst && /not allowed at order/i.test(String(e0.message))) {
          const all = (this.cache[spec.listPath] || []).filter(x => x && !x.defaultRule);
          const after = Math.max(0, ...all.filter(x => x.predefined).map(x => x.order || 0)) + 1;
          try {
            created = await this.client.apiCall('POST', spec.createPath, { ...createBody, order: after });
            this.warnings.push(`${name}: ZIA did not allow it at the top, so it was placed after the predefined rules (order ${after}). Move it to the top in the ZIA portal.`);
            e = null;
          } catch (e1) { e = e1; }
        }
        if (e) {
        // v2.8: a create that timed out may still have been made. Look for it by name before trying again, so it is never made twice.
        if (/Request timeout/.test(String(e.message))) {
          this.cache[spec.listPath] = null;
          const again = (await this.get(spec.listPath).catch(() => [])).find(spec.match || (o => o && (o.name === name || o.configuredName === name)));
          if (again) {
            this.wrote = true;
            this.undo.push({ op: 'DELETE', path: spec.updatePath(again.id), label: `${category}: ${name}` });
            this.cache[spec.listPath] = null;
            return this.record({ category, name, action: 'CREATE', id: again.id, note: 'The request timed out, but the object was made; found by name.' });
          }
          created = await this.client.apiCall('POST', spec.createPath, createBody);
        } else {
        if (!spec.createFallback) throw e;
        const retry = spec.createFallback(e, createBody);
        if (!retry) throw e;
        if (retry.warning) this.warnings.push(`${name}: ${retry.warning}`);
        created = await this.client.apiCall('POST', spec.createPath, retry.body);
        }
        }
      }
      if (spec.placeFirst) { const k = `order:${orderPath}`; if (typeof this.cache[k] === 'number') this.cache[k]++; }   // everything below moved down one
      this.wrote = true;
      if (created && created.id !== undefined) this.undo.push({ op: 'DELETE', path: spec.updatePath(created.id), label: `${category}: ${name}` });
      this.cache[spec.listPath] = null;
      return this.record({ category, name, action: 'CREATE', id: created && (created.id !== undefined ? created.id : created.configuredName) });
    } catch (e) {
      if (takenOrder !== undefined && !spec.placeLast && !spec.placeFirst) this.releaseOrder(orderPath, takenOrder);
      return this.record({ category, name, action: 'FAILED', error: e.message });
    }
  }

  /** Singleton settings object: GET, merge the managed fields, PUT only if something differs. */
  async upsertSettings({ category, name, path, values, putFilter }) {
    let current;
    try { current = await this.client.apiCall('GET', path); }
    catch (e) { return this.record({ category, name, action: 'FAILED', error: `Could not read current settings: ${e.message}` }); }
    const changes = Object.keys(values).filter(k => (current || {})[k] !== values[k] && !(emptyish(values[k]) && emptyish((current || {})[k])));
    if (!changes.length) return this.record({ category, name, action: 'NO_CHANGE' });
    const det = changes.map(k => ({ field: k, from: short((current || {})[k]), to: short(values[k]) }));
    if (this.dryRun) return this.record({ category, name, action: 'UPDATE', changes, details: det });
    try {
      const merged = { ...current, ...values };
      if (putFilter) { const r = await putFilter(merged); if (r && r.notes) this.warnings.push(...r.notes); }
      else await this.client.apiCall('PUT', path, merged);
      this.wrote = true;
      this.undo.push({ op: 'PUT', path, body: strip(current), label: `${category}: ${name}` });
      return this.record({ category, name, action: 'UPDATE', changes, details: det });
    } catch (e) {
      if (e.skipped) return this.record({ category, name, action: 'SKIPPED', error: e.message, changes });
      return this.record({ category, name, action: 'FAILED', error: e.message, changes });
    }
  }

  /**
   * v2.9: rules the wizard made earlier that are no longer in the plan (a different baseline, a rule turned off, a rule that
   * was renamed or dropped in a newer version, such as the old inbound geo rule). Only rules named "<prefix>-…" in the lists
   * this run worked on are removed; the dry run lists each one and the person can keep any of them. AI Guard objects
   * (<prefix>-AIG-…) are managed by AI Guard and never touched. Rules with the provenance tag but another prefix are only listed.
   * Each removal is recorded in Undo with the rule's full body, so a restore creates it again.
   */
  async cleanup({ prefix, keep = [] } = {}) {
    if (!prefix) return;
    const keepSet = new Set(keep);
    const inPlan = new Set(this.ledger.filter(e => e.action !== 'COVERED').map(e => `${e.category}|${e.name}`));
    const others = [];
    for (const [listPath, p] of Object.entries(this.rulePaths)) {
      const items = this.cache[listPath] || (await this.get(listPath).catch(() => []));
      for (const o of items || []) {
        if (!o || o.defaultRule || o.predefined || typeof o.name !== 'string') continue;
        if (inPlan.has(`${p.category}|${o.name}`)) continue;
        if (!o.name.startsWith(`${prefix}-`)) {
          if (typeof o.description === 'string' && o.description.includes(TAG)) others.push(`${p.category}: ${o.name}`);
          continue;
        }
        if (o.name.startsWith(`${prefix}-AIG-`)) continue;
        const base = { category: p.category, name: o.name, id: o.id, leftover: true, order: o.order,
          note: 'Made by the wizard earlier and no longer in this plan.' };
        if (keepSet.has(`${p.category}|${o.name}`)) { this.record({ ...base, action: 'KEPT', note: 'Not in this plan; kept as you asked.' }); continue; }
        if (this.dryRun) { this.record({ ...base, action: 'DELETE' }); continue; }
        try {
          await this.client.apiCall('DELETE', p.updatePath(o.id));
          this.wrote = true;
          const body = strip(o); for (const k of [...READ_ONLY, 'id']) delete body[k];
          this.undo.push({ op: 'POST', path: p.createPath, body, label: `${p.category}: ${o.name} (removed leftover)` });
          this.record({ ...base, action: 'DELETE' });
        } catch (e) {
          this.record({ ...base, action: 'FAILED', error: `Could not remove: ${e.message}` });
        }
      }
    }
    if (others.length) this.warnings.push(`${others.length} rule(s) made by the wizard with another prefix are not in this plan and were left alone: ${others.slice(0, 6).join('; ')}${others.length > 6 ? '…' : ''}.`);
  }

  async activate() {
    if (this.dryRun || !this.wrote) return null;
    try { await this.client.apiCall('POST', '/api/v1/status/activate'); return true; }
    catch (e) { this.warnings.push(`Activation failed: ${e.message}. Activate pending changes in the ZIA admin portal.`); return false; }
  }
}

// ---------- body builders (ported from the 1.9 apply route) ----------
const ALL_METHODS = ['OPTIONS', 'GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'TRACE', 'CONNECT', 'OTHER', 'PROPFIND', 'PROPPATCH', 'MOVE', 'MKCOL', 'LOCK', 'COPY', 'UNLOCK', 'PATCH'];

function urlRuleBody(rule, order, catIds) {
  const b = {
    name: rule.name, description: rule.description || '', order, state: rule.state || 'ENABLED', rank: 7, action: rule.action,
    urlCategories: (rule.urlCategories || []).map(c => catIds[c] || c),
    protocols: rule.action === 'ISOLATE' ? ['HTTPS_RULE', 'HTTP_RULE'] : (rule.protocols && rule.protocols.length ? rule.protocols : ['ANY_RULE']),
    requestMethods: rule.action === 'CAUTION' ? ['CONNECT', 'GET', 'HEAD'] : rule.action === 'ISOLATE' ? ['CONNECT', 'GET'] : ALL_METHODS,
    blockOverride: false, enforceTimeValidity: false
  };
  if (rule.action === 'ISOLATE' && rule.cbiProfile) {
    b.userAgentTypes = rule.userAgentTypes && rule.userAgentTypes.length ? rule.userAgentTypes : ['OPERA', 'FIREFOX', 'MSIE', 'MSEDGE', 'CHROME', 'SAFARI', 'MSCHREDGE'];
    b.cbiProfile = { id: rule.cbiProfile.id, name: rule.cbiProfile.name, url: rule.cbiProfile.url, ...(rule.cbiProfile.profileSeq !== undefined ? { profileSeq: rule.cbiProfile.profileSeq } : {}) };
  }
  return b;
}
function firewallBody(rule, order) {
  const b = { name: rule.name, description: rule.description || '', order, state: rule.state || 'ENABLED', rank: 7,
    action: rule.action === 'BLOCK_ICMP_UNREACHABLE' ? 'BLOCK_DROP' : rule.action, enableFullLogging: false };
  for (const k of ['nwApplications', 'nwServices', 'destPorts', 'protocols', 'destIpCategories', 'destCountries', 'sourceCountries', 'destAddresses']) if (rule[k] && (!Array.isArray(rule[k]) || rule[k].length)) b[k] = rule[k];
  if (rule.standardFit) b.nwApplications = [];   // v2.6.1 Cloud Firewall Standard: matched by network services only (clears apps left from an earlier run)
  return b;
}
/** A rule with no category or app scope (urlCategories empty or ['ANY']) catches all remaining traffic. */
function isSslCatchAll(rule) {
  const cats = rule.urlCategories || [];
  return (!cats.length || (cats.length === 1 && cats[0] === 'ANY')) && !(rule.cloudApplications || []).length && !(rule.copilotDomains || []).length && !(rule.destIpGroups || []).length && !rule.placeFirst && rule.placeLast !== false;
}
function sslBody(rule, order, catIds = {}) {
  const decrypt = rule.action === 'INSPECT' || rule.action === 'DECRYPT';
  const b = { name: rule.name, description: rule.description || '', order, state: rule.state || 'ENABLED', rank: 7, roadWarriorForKerberos: false };
  b.action = decrypt
    ? { type: 'DECRYPT', decryptSubActions: { serverCertificates: 'ALLOW', ocspCheck: true, blockSslTrafficWithNoSniEnabled: true,
        minClientTLSVersion: rule.minClientTLS || 'CLIENT_TLS_1_0', minServerTLSVersion: rule.minServerTLS || 'SERVER_TLS_1_0', blockUndecrypt: true, http2Enabled: false },
        showEUN: false, showEUNATP: false, overrideDefaultCertificate: false }
    : { type: 'DO_NOT_DECRYPT', doNotDecryptSubActions: { serverCertificates: 'ALLOW', bypassOtherPolicies: false, ocspCheck: false, blockSslTrafficWithNoSniEnabled: false },
        showEUN: false, showEUNATP: false, overrideDefaultCertificate: false };
  if (rule.urlCategories && rule.urlCategories.length && !(rule.urlCategories.length === 1 && rule.urlCategories[0] === 'ANY')) b.urlCategories = rule.urlCategories.map(c => catIds[c] || c);
  if (Array.isArray(rule.destIpGroups) && rule.destIpGroups.length) b.destIpGroups = rule.destIpGroups.map(g => ({ id: g.id, name: g.name }));
  if (decrypt && rule.sslInterceptionCert && rule.sslInterceptionCert.id !== undefined) {
    b.action.overrideDefaultCertificate = true;
    b.action.sslInterceptionCert = { id: rule.sslInterceptionCert.id, name: rule.sslInterceptionCert.name };
  }
  return b;
}
function sandboxBody(rule, order) {
  const b = { name: rule.name, description: rule.description || '', order, state: rule.state || 'ENABLED', rank: 7,
    protocols: (rule.protocols || []).filter(x => !/^ANY/.test(x)).length ? rule.protocols.filter(x => !/^ANY/.test(x)) : SANDBOX_PROTOCOLS,
    fileTypes: rule.fileTypes, baPolicyCategories: rule.baPolicyCategories || [], baRuleAction: rule.baRuleAction || 'BLOCK',
    firstTimeEnable: rule.firstTimeEnable !== false, firstTimeOperation: rule.firstTimeOperation || 'ALLOW_SCAN', mlActionEnabled: !!rule.mlActionEnabled };
  if (b.firstTimeOperation === 'QUARANTINE_ISOLATE') {
    if (rule.cbiProfile && rule.cbiProfile.id) b.cbiProfile = { id: rule.cbiProfile.id, name: rule.cbiProfile.name, url: rule.cbiProfile.url };
    else b.firstTimeOperation = 'QUARANTINE';
  }
  return b;
}
const dnsBody = (rule, order, gateway) => {
  const b = { name: rule.name, description: rule.description || '', order, state: rule.state || 'ENABLED', rank: rule.rank || 7,
    action: rule.action || 'BLOCK', protocols: rule.protocols || ['ANY_RULE'] };
  for (const k of ['applications', 'destIpCategories', 'resCategories', 'destCountries']) if (rule[k] && rule[k].length) b[k] = rule[k].slice();
  if (gateway) b.dnsGateway = { id: gateway.id, name: gateway.name };
  return b;
};
const fileTypeBody = (rule, order) => ({ name: rule.name, description: rule.description || '', order, state: rule.state || 'ENABLED', rank: 7,
  protocols: rule.protocols || ['ANY_RULE'], fileTypes: rule.fileTypes || [], filteringAction: rule.filteringAction || 'BLOCK',
  operation: rule.operation || 'UPLOAD_DOWNLOAD', ...(rule.passwordProtected !== undefined ? { passwordProtected: rule.passwordProtected } : {}) });
// ZIA: "Caution Action can be applied only for specific user agents" (live, ZTH) — a Caution rule must name the browsers.
const CAC_BROWSERS = ['OPERA', 'FIREFOX', 'MSIE', 'MSEDGE', 'CHROME', 'SAFARI', 'MSCHREDGE'];
const cacBody = (rule, order) => {
  const b = { name: rule.name, description: rule.description || '', order, state: rule.state || 'ENABLED', rank: 7,
    type: rule.ruleType || rule.type || 'AI_ML', actions: rule.actions || [] };
  if (rule.applications && rule.applications.length) b.applications = rule.applications.slice();
  if (b.actions.some(a => /^CAUTION_/.test(a))) b.userAgentTypes = rule.userAgentTypes && rule.userAgentTypes.length ? rule.userAgentTypes : CAC_BROWSERS.slice();
  return b;
};

// ---------- the run ----------
/**
 * Execute (or preview) a 2.0 template against ZIA.
 * Returns { ledger, warnings, activated }.
 */
async function runZia(client, template, { dryRun, logger, cleanup = null }) {
  const eng = new ZiaEngine(client, { dryRun, logger });
  const P = template.policies || {};
  // v2.12.1: rules left out because the tenant's predefined or default rules already do the same (tenant-resolve)
  for (const c of template.covered || []) eng.record({ category: c.category, name: c.name, action: 'COVERED', note: c.note });

  // Custom URL categories the rules reference (created if missing; an existing one is reused as-is)
  const catIds = {};
  const customNames = new Set();
  for (const r of P.urlFiltering || []) if (r.requiresCustomCategory && r.customCategoryName) customNames.add(r.customCategoryName);
  if (customNames.size) {
    let cats = [];
    try { cats = list(await client.apiCall('GET', '/api/v1/urlCategories?customOnly=true')); } catch (e) { eng.warnings.push(`Could not read custom URL categories: ${e.message}`); }
    for (const nm of customNames) {
      const hit = cats.find(c => c.configuredName === nm);
      if (hit) { catIds[nm] = hit.id; eng.record({ category: 'URL Category', name: nm, action: 'NO_CHANGE', id: hit.id }); continue; }
      if (dryRun) { eng.record({ category: 'URL Category', name: nm, action: 'CREATE' }); continue; }
      try {
        const c = await client.apiCall('POST', '/api/v1/urlCategories', { configuredName: nm, superCategory: 'USER_DEFINED', urls: ['placeholder.example.com'], customCategory: true, description: `Custom category created by the Zscaler Policy Wizard ${TAG}` });
        catIds[nm] = c.id; eng.wrote = true; eng.undo.push({ op: 'DELETE', path: `/api/v1/urlCategories/${c.id}`, label: `URL Category: ${nm}` }); eng.record({ category: 'URL Category', name: nm, action: 'CREATE', id: c.id });
      } catch (e) { eng.record({ category: 'URL Category', name: nm, action: 'FAILED', error: e.message }); }
    }
  }

  // v2.12: custom URL categories imported from the customer's previous vendor, created (or updated) with their URLs
  for (const c of (template.customCategories || []).filter(x => x.imported && x.name)) {
    const body = { configuredName: c.name, superCategory: 'USER_DEFINED', customCategory: true, urls: (c.urls || []).slice(), description: `${String(c.description || '').slice(0, 200)} ${TAG}`.trim() };
    if ((c.ipRanges || []).length) body.ipRanges = c.ipRanges.slice();
    let res = await eng.upsert({ category: 'URL Category', name: c.name, listPath: '/api/v1/urlCategories?customOnly=true', createPath: '/api/v1/urlCategories',
      updatePath: id => `/api/v1/urlCategories/${id}`, body });
    // live 2.12: "Custom IP ranges are not enabled for this organization" (a tenant feature). The category is created with its
    // host names only and the IP ranges are listed, so they can go into a firewall destination group or be enabled by Zscaler.
    if (res && res.action === 'FAILED' && body.ipRanges && /ip ranges/i.test(String(res.error || ''))) {
      const i = eng.ledger.lastIndexOf(res); if (i >= 0) eng.ledger.splice(i, 1);
      delete body.ipRanges;
      if (!body.urls.length) { eng.record({ category: 'URL Category', name: c.name, action: 'SKIPPED', error: `Only IP ranges (${c.ipRanges.join(', ')}), and custom IP ranges are not enabled on this tenant.` }); continue; }
      res = await eng.upsert({ category: 'URL Category', name: c.name, listPath: '/api/v1/urlCategories?customOnly=true', createPath: '/api/v1/urlCategories',
        updatePath: id => `/api/v1/urlCategories/${id}`, body });
      eng.warnings.push(`${c.name}: custom IP ranges are not enabled on this tenant, so ${c.ipRanges.join(', ')} ${c.ipRanges.length > 1 ? 'were' : 'was'} left out. Use a firewall destination group, or ask Zscaler to enable custom IP ranges.`);
    }
    if (res && res.id && !String(res.id).startsWith('new:')) catIds[c.name] = res.id;
    else if (dryRun && res && res.action !== 'FAILED') catIds[c.name] = c.name;
  }

  for (const r of P.urlFiltering || []) {
    const missingCat = (r.urlCategories || []).filter(c => /-MIG-/.test(c) && !catIds[c]);
    if (missingCat.length && !dryRun) { eng.record({ category: 'URL Filtering', name: r.name, action: 'SKIPPED', error: `Depends on custom categor${missingCat.length > 1 ? 'ies' : 'y'} ${missingCat.join(', ')}, which failed` }); continue; }
    if (r.requiresCustomCategory && r.customCategoryName && !catIds[r.customCategoryName] && !dryRun) {
      eng.record({ category: 'URL Filtering', name: r.name, action: 'SKIPPED', error: `Depends on custom category ${r.customCategoryName}, which failed` }); continue;
    }
    if (r.action === 'ISOLATE' && !(r.cbiProfile && r.cbiProfile.id)) {
      eng.record({ category: 'URL Filtering', name: r.name, action: 'SKIPPED', error: 'Isolate needs a Cloud Browser Isolation profile and this tenant has none.' }); continue;
    }
    await eng.upsert({ category: 'URL Filtering', name: r.name, listPath: '/api/v1/urlFilteringRules', createPath: '/api/v1/urlFilteringRules',
      updatePath: id => `/api/v1/urlFilteringRules/${id}`, orderPath: '/api/v1/urlFilteringRules', build: order => urlRuleBody(r, order, catIds) });
  }
  // v2.6.1 Cloud Firewall Standard: rules matched by network services (names → ids); custom services are created when missing
  const svcIds = {};
  const fwStd = (P.firewallFiltering || []).filter(r => r.nwServiceNames || r.customServices);
  if (fwStd.length) {
    let svcs = [];
    try { svcs = list(await client.apiCall('GET', '/api/v1/networkServices')); } catch (e) { eng.warnings.push(`Could not read network services: ${e.message}`); }
    for (const s of svcs) svcIds[s.name] = { id: s.id };
    const customs = new Map();
    for (const r of fwStd) for (const c of r.customServices || []) customs.set(c.name, c);
    for (const c of customs.values()) {
      if (svcIds[c.name]) { eng.record({ category: 'Network Service', name: c.name, action: 'NO_CHANGE', id: svcIds[c.name].id }); continue; }
      if (dryRun) { eng.record({ category: 'Network Service', name: c.name, action: 'CREATE' }); svcIds[c.name] = { id: 'new' }; continue; }
      try {
        const n = await client.apiCall('POST', '/api/v1/networkServices', { name: c.name, type: 'CUSTOM', description: `Created by the Zscaler Policy Wizard (Cloud Firewall Standard) ${TAG}`,
          destTcpPorts: (c.tcp || []).map(p => (typeof p === 'object' ? p : { start: p })), destUdpPorts: (c.udp || []).map(p => (typeof p === 'object' ? p : { start: p })) });
        svcIds[c.name] = { id: n.id }; eng.wrote = true;
        eng.undo.push({ op: 'DELETE', path: `/api/v1/networkServices/${n.id}`, label: `Network Service: ${c.name}` });
        eng.record({ category: 'Network Service', name: c.name, action: 'CREATE', id: n.id });
      } catch (e) { eng.record({ category: 'Network Service', name: c.name, action: 'FAILED', error: e.message }); }
    }
    for (const r of fwStd) {
      const names = [...(r.nwServiceNames || []), ...(r.customServices || []).map(c => c.name)];
      const missing = names.filter(n => !svcIds[n]);
      if (missing.length) eng.warnings.push(`${r.name}: network service(s) not found on this tenant: ${missing.join(', ')}.`);
      r.nwServices = names.filter(n => svcIds[n] && svcIds[n].id !== 'new').map(n => ({ id: svcIds[n].id }));
    }
  }
  for (const r of P.firewallFiltering || []) {
    if ((r.nwServiceNames || r.customServices) && !(r.nwServices || []).length && !dryRun) {
      eng.record({ category: 'Cloud Firewall', name: r.name, action: 'SKIPPED', error: 'None of its network services could be found or created.' }); continue;
    }
    await eng.upsert({ category: 'Cloud Firewall', name: r.name, listPath: '/api/v1/firewallFilteringRules', createPath: '/api/v1/firewallFilteringRules',
      updatePath: id => `/api/v1/firewallFilteringRules/${id}`, orderPath: '/api/v1/firewallFilteringRules', build: order => firewallBody(r, order), placeFirst: !!r.placeFirst });
  }
  if (P.sslInspection) {
    let sslLast = null;
    // v2.10: the Copilot rule matches a wildcard destination group of Copilot's domains, created or updated first
    for (const r of P.sslInspection.filter(x => (x.copilotDomains || []).length)) {
      const gname = `${String(r.name).replace(/-SSL-Inspect-Copilot$/, '')}-Copilot-Domains`;
      const g = await eng.upsert({ category: 'Destination Group', name: gname, listPath: '/api/v1/ipDestinationGroups', createPath: '/api/v1/ipDestinationGroups',
        updatePath: id => `/api/v1/ipDestinationGroups/${id}`, body: { name: gname, type: 'DSTN_DOMAIN', addresses: r.copilotDomains.slice(), description: 'Microsoft Copilot domains, inspected above the Office 365 one-click bypass. Created by the ZTP Policy Wizard.' } });
      if (g.action === 'FAILED') { r.skipReason = `Its destination group ${gname} could not be created.`; continue; }
      r.destIpGroups = [{ id: g.id, name: gname }];
    }
    for (const r of P.sslInspection) {
      if (r.skipReason && !dryRun) { eng.record({ category: 'SSL Inspection', name: r.name, action: 'SKIPPED', error: r.skipReason }); continue; }
      if (r.action !== 'INSPECT' && r.action !== 'DECRYPT' && Array.isArray(r.urlCategories) && r.urlCategories.length === 0) {
        eng.record({ category: 'SSL Inspection', name: r.name, action: 'SKIPPED', error: 'Do Not Inspect with no categories left would exempt all traffic.' }); continue;
      }
      const missingCat = (r.urlCategories || []).filter(c => /-MIG-/.test(c) && !catIds[c]);
      if (missingCat.length && !dryRun) { eng.record({ category: 'SSL Inspection', name: r.name, action: 'SKIPPED', error: `Depends on custom category ${missingCat.join(', ')}, which failed` }); continue; }
      await eng.upsert({ category: 'SSL Inspection', name: r.name, listPath: '/api/v1/sslInspectionRules', createPath: '/api/v1/sslInspectionRules',
        updatePath: id => `/api/v1/sslInspectionRules/${id}`, orderPath: '/api/v1/sslInspectionRules', orderOpts: { afterPredefined: true }, build: order => sslBody(r, order, catIds),
        // The catch-all (inspect everything remaining) goes last, below "Zscaler Recommended Exemptions" and the other predefined rules.
        placeLast: isSslCatchAll(r), placeFirst: !!r.placeFirst,
        createFallback: (e, body) => {
          if (!/not allowed at order/i.test(String(e.message))) return null;
          const all = eng.cache['/api/v1/sslInspectionRules'] || [];
          sslLast = sslLast || Math.max(0, ...all.filter(x => !x.defaultRule).map(x => x.order || 0)) + 1;
          return { body: { ...body, order: sslLast++ }, warning: 'placed after the existing SSL rules (the tenant did not allow it higher).' };
        } });
    }
  }
  for (const r of P.sandbox || []) {
    await eng.upsert({ category: 'Cloud Sandbox', name: r.name, listPath: '/api/v1/sandboxRules', createPath: '/api/v1/sandboxRules',
      updatePath: id => `/api/v1/sandboxRules/${id}`, orderPath: '/api/v1/sandboxRules', build: order => sandboxBody(r, order),
        // A rule created without a type the tenant can't sandbox (e.g. DMG without Sandbox macOS) stays as created.
        adjust: (body, existing) => (body.fileTypes || []).includes('FTCATEGORY_DMG') && !(existing.fileTypes || []).includes('FTCATEGORY_DMG')
          ? { ...body, fileTypes: body.fileTypes.filter(t => t !== 'FTCATEGORY_DMG') } : body,
        createFallback: (e, body) => {
          const m = String(e.message).match(/(\w+) file type is only available when subscribed to ([^."]+)/i);
          if (!m) return null;
          const ft = `FTCATEGORY_${m[1].toUpperCase()}`;
          const types = (body.fileTypes || []).filter(t => t !== ft);
          if (!types.length || types.length === (body.fileTypes || []).length) return null;
          return { body: { ...body, fileTypes: types }, warning: `${m[1].toUpperCase()} left out (needs ${m[2].trim()}).` };
        } });
  }
  // v2.12.2 option "use the tenant's default rules": the wizard's catch-all is applied to the policy's default (last) rule instead
  // of creating a rule just above it. Only the action changes; Undo puts the previous action back.
  for (const u of template.defaultRuleUpdates || []) {
    let current;
    try { current = list(await client.apiCall('GET', u.listPath)).find(x => x.defaultRule); }
    catch (e) { eng.record({ category: u.category, name: u.name, action: 'FAILED', error: `Could not read the policy: ${e.message}` }); continue; }
    if (!current) { eng.record({ category: u.category, name: u.name, action: 'SKIPPED', error: 'The tenant has no default rule in this policy.' }); continue; }
    const want = u.values || { action: sslBody(u.fromRule, current.order, {}).action };
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const sub = (cur, w) => (w && typeof w === 'object' && !Array.isArray(w)) ? Object.keys(w).every(k => sub((cur || {})[k], w[k])) : same(cur, w);
    const changes = Object.keys(want).filter(k => !sub(current[k], want[k]));
    const note = `Default rule: ${u.from} → ${u.to}, in place of ${u.replaces}.`;
    if (!changes.length) { eng.record({ category: u.category, name: current.name, action: 'NO_CHANGE', id: current.id, note }); continue; }
    const det = changes.map(k => ({ field: k, from: short(current[k]), to: short(want[k]) }));
    if (dryRun) { eng.record({ category: u.category, name: current.name, action: 'UPDATE', id: current.id, changes, details: det, note }); continue; }
    try {
      const body = { ...strip(current), ...want };
      if (want.action && typeof want.action === 'object' && current.action && typeof current.action === 'object') body.action = { ...current.action, ...want.action };
      await client.apiCall('PUT', `${u.listPath}/${current.id}`, body);
      eng.wrote = true;
      eng.undo.push({ op: 'PUT', path: `${u.listPath}/${current.id}`, body: strip(current), label: `${u.category}: ${current.name} (default rule)` });
      eng.record({ category: u.category, name: current.name, action: 'UPDATE', id: current.id, changes, details: det, note });
    } catch (e) { eng.record({ category: u.category, name: current.name, action: 'FAILED', error: e.message, changes, note }); }
  }
  let ztr;   // Zscaler Trusted Resolver gateway (auto-created by Zscaler, natZtrGateway)
  for (const r of P.dnsSecurity || []) {
    let gw = null;
    if (r.useTrustedResolver) {
      if (ztr === undefined) {
        try { ztr = list(await client.apiCall('GET', '/api/v1/dnsGateways')).find(g => g.natZtrGateway) || null; }
        catch (e) { ztr = null; eng.warnings.push(`Could not read DNS gateways: ${e.message}`); }
      }
      if (!ztr) { eng.record({ category: 'DNS Security', name: r.name, action: 'SKIPPED', error: 'This tenant has no Zscaler Trusted Resolver DNS gateway.' }); continue; }
      gw = ztr;
    }
    await eng.upsert({ category: 'DNS Security', name: r.name, listPath: '/api/v1/firewallDnsRules', createPath: '/api/v1/firewallDnsRules',
      updatePath: id => `/api/v1/firewallDnsRules/${id}`, orderPath: '/api/v1/firewallDnsRules', build: order => dnsBody(r, order, gw) });
  }
  for (const r of P.fileTypeControl || []) {
    await eng.upsert({ category: 'File Type Control', name: r.name, listPath: '/api/v1/fileTypeRules', createPath: '/api/v1/fileTypeRules',
      updatePath: id => `/api/v1/fileTypeRules/${id}`, orderPath: '/api/v1/fileTypeRules', build: order => fileTypeBody(r, order) });
  }
  for (const r of P.cloudAppControl || []) {
    const type = r.ruleType || r.type || 'AI_ML';
    const path = `/api/v1/webApplicationRules/${type}`;
    const sameSet = (a, b) => JSON.stringify([...(a || [])].sort()) === JSON.stringify([...(b || [])].sort());
    await eng.upsert({ category: 'Cloud App Control', name: r.name, listPath: path, createPath: path, updatePath: id => `${path}/${id}`, orderPath: path, build: order => cacBody(r, order),
      // A rule created with its fallback actions (the tenant refused the first set) stays as created on re-runs.
      adjust: (body, existing) => (r.fallbackActions && sameSet(existing.actions, r.fallbackActions)) ? { ...body, actions: existing.actions } : body,
      createFallback: (e, body) => {
        if (!r.fallbackActions || !/Invalid action|not supported|INVALID_INPUT/i.test(String(e.message))) return null;
        return { body: { ...body, actions: r.fallbackActions.slice() }, warning: `the tenant refused ${body.actions.join(', ')}; created with ${r.fallbackActions.join(', ')}.` };
      } });
  }

  // DLP: dictionaries → engines → rules (FWK-20/22: reuse predefined, update ours by name)
  if (P.dlp || P.endpointDlp || P.saasDlp || P.emailDlp) await runDlp(eng, template);

  // ATP defaults (GET → merge → PUT). Some tenants refuse fields behind feature flags: those fields are dropped and reported.
  if (P.advancedThreatProtection) {
    const values = {};
    for (const s of P.advancedThreatProtection.settings) if (!s.skip) values[s.key] = !!s.value;
    await eng.upsertSettings({ category: 'Advanced Threat Protection', name: P.advancedThreatProtection.name, path: '/api/v1/cyberThreatProtection/advancedThreatSettings', values,
      putFilter: (body) => putAtpWithFlagRetry(client, body) });
  }
  // AI Prompt Capture (fixed app list)
  if (P.aiPromptCapture) {
    const values = {};
    for (const s of P.aiPromptCapture.settings) values[s.key] = !!s.value;
    await eng.upsertSettings({ category: 'AI Prompt Capture', name: P.aiPromptCapture.name, path: '/api/v1/advancedUrlFilterAndCloudAppSettings', values });
  }
  if (P.ucaas) {
    const values = {};
    for (const s of P.ucaas.settings) values[s.key] = !!s.value;
    await eng.upsertSettings({ category: 'UCaaS', name: P.ucaas.name, path: '/api/v1/advancedUrlFilterAndCloudAppSettings', values });
  }

  // v2.9: remove the wizard's own rules that this plan no longer has (listed in the dry run; any can be kept)
  if (cleanup) await eng.cleanup({ prefix: (template.metadata && template.metadata.prefix) || template.prefix, keep: (cleanup && cleanup.keep) || [] });

  const activated = await eng.activate();
  return { ledger: eng.ledger, warnings: eng.warnings, activated, undo: eng.undo, planned: eng.planned, lists: eng.lists(), fingerprint: eng.fingerprint() };
}

/** PUT ATP; if a feature flag blocks some fields, drop them and retry once; still refused → skipped (not failed). */
async function putAtpWithFlagRetry(client, body) {
  try { await client.apiCall('PUT', '/api/v1/cyberThreatProtection/advancedThreatSettings', body); return {}; }
  catch (e) {
    if (!/feature flag/i.test(String(e.message))) throw e;
    const drop = Object.keys(body).filter(k => /mcp|agentic|genai|aiApp/i.test(k));
    const slim = { ...body }; for (const k of drop) delete slim[k];
    try { await client.apiCall('PUT', '/api/v1/cyberThreatProtection/advancedThreatSettings', slim); }
    catch (e2) {
      const err = new Error(`Skipped — a Zscaler feature flag on this tenant blocks ATP updates through the API (${(String(e2.message).match(/Feature Flag[^"]*/i) || [''])[0]}). Set these options in the portal.`);
      err.skipped = true; throw err;
    }
    return { notes: [`Advanced Threat Protection: left out ${drop.join(', ') || 'feature-flagged settings'} (not enabled on this tenant).`] };
  }
}

async function runDlp(eng, template) {
  const P = template.policies;
  const client = eng.client;
  let engines = [], dicts = [];
  try { engines = await eng.get('/api/v1/dlpEngines'); } catch (e) { eng.warnings.push(`Could not read DLP engines: ${e.message}`); }
  try { dicts = await eng.get('/api/v1/dlpDictionaries'); } catch (e) { eng.warnings.push(`Could not read DLP dictionaries: ${e.message}`); }
  const predefinedEngine = (key) => engines.find(e => e.predefinedEngineName === key || (!e.customDlpEngine && e.name === key));
  const predefinedDict = (key) => dicts.find(d => !d.custom && d.name === key);
  const dictIds = {}, engineIds = {}, failed = new Set();

  // v2.12: a custom dictionary whose content Zscaler already ships as a predefined dictionary on this tenant is not created;
  // its engines use the predefined one (matched by the predefined dictionary's name, see reusePredefined in dlp-dictionaries.json)
  const reused = {};
  for (const d of template.dlpDictionaries || []) {
    const pats = (d.reusePredefined || []).map(x => new RegExp(x, 'i'));
    if (!pats.length) continue;
    const hit = dicts.find(x => !x.custom && pats.some(re => re.test(String(x.name || '')) || re.test(String(x.nameL10nTag || ''))));
    if (hit) {
      reused[d.name] = hit; dictIds[d.name] = hit.id;
      eng.record({ category: 'DLP Dictionary', name: d.name, action: 'NO_CHANGE', id: hit.id, note: `Zscaler's predefined dictionary "${hit.name}" is used instead of creating ${d.name}.` });
    }
  }
  // Custom dictionaries (FWK-21)
  for (const d of (template.dlpDictionaries || []).filter(x => !reused[x.name])) {
    const body = { name: d.name, description: `${d.description} Source: ${d.source ? d.source.title + ' ' + d.source.url : 'n/a'}`,
      dictionaryType: 'PATTERNS_AND_PHRASES', customPhraseMatchType: d.customPhraseMatchType || 'MATCH_ANY_CUSTOM_PHRASE_PATTERN_DICTIONARY',
      patterns: (d.patterns || []).map(p => ({ action: 'PATTERN_COUNT_TYPE_UNIQUE', pattern: p })),
      phrases: (d.phrases || []).map(p => ({ action: 'PHRASE_COUNT_TYPE_UNIQUE', phrase: p })) };
    const e = await eng.upsert({ category: 'DLP Dictionary', name: d.name, listPath: '/api/v1/dlpDictionaries', createPath: '/api/v1/dlpDictionaries',
      updatePath: id => `/api/v1/dlpDictionaries/${id}`, body, match: o => o.custom && o.name === d.name });
    if (e.action === 'FAILED') failed.add(d.name); else dictIds[d.name] = e.id;
  }
  // Custom engines (Block mode)
  for (const en of template.dlpEngines || []) {
    const ids = [], missing = [];
    for (const ref of en.dictRefs) {
      if (ref.custom) { if (failed.has(ref.custom)) missing.push(ref.custom); else ids.push(dictIds[ref.custom]); }
      else { const pd = predefinedDict(ref.predefined); if (pd) ids.push(pd.id); else missing.push(ref.predefined); }
    }
    const Did = (id) => `D${String(id).startsWith('new:') ? 'NEW' : id}.S`;
    let expr;
    if (en.expression) {
      // v2.8: a combined engine needs every dictionary it names; one missing would change what it means, so it is not created
      if (missing.length) { failed.add(en.name); eng.record({ category: 'DLP Engine', name: en.name, action: 'SKIPPED', error: `Needs dictionaries this tenant does not have: ${missing.join(', ')}` }); continue; }
      const idOf = {};
      for (const [tok, ref] of Object.entries(en.tokens || {})) idOf[tok] = ref.custom ? dictIds[ref.custom] : (predefinedDict(ref.predefined) || {}).id;
      const bad = [];
      expr = en.expression.replace(/\{([A-Z0-9_]+)\}/g, (m, tok) => { if (idOf[tok] === undefined) { bad.push(tok); return m; } return Did(idOf[tok]); });
      if (bad.length) { failed.add(en.name); eng.record({ category: 'DLP Engine', name: en.name, action: 'SKIPPED', error: `Expression names unknown dictionaries: ${bad.join(', ')}` }); continue; }
    } else {
      if (missing.length) eng.warnings.push(`${en.name}: dictionaries not available, left out: ${missing.join(', ')}`);
      if (!ids.length) { failed.add(en.name); eng.record({ category: 'DLP Engine', name: en.name, action: 'SKIPPED', error: 'No usable dictionaries' }); continue; }
      expr = '(' + ids.map(id => `(${Did(id)}> 1)`).join(' OR ') + ')';
    }
    const e = await eng.upsert({ category: 'DLP Engine', name: en.name, listPath: '/api/v1/dlpEngines', createPath: '/api/v1/dlpEngines',
      updatePath: id => `/api/v1/dlpEngines/${id}`, body: { name: en.name, description: en.description, customDlpEngine: true, engineExpression: expr },
      match: o => o.customDlpEngine && o.name === en.name });
    if (e.action === 'FAILED') failed.add(en.name); else engineIds[en.name] = e.id;
  }
  // Inline (web) DLP rules
  for (const r of P.dlp || []) {
    let engineId = null;
    if (r.engineRef.predefined) {
      const pe = predefinedEngine(r.engineRef.predefined);
      if (!pe) { eng.record({ category: 'Inline DLP', name: r.name, action: 'SKIPPED', error: `Predefined DLP engine ${r.engineRef.predefined} is not available on this tenant` }); continue; }
      engineId = pe.id;
    } else {
      if (failed.has(r.engineRef.custom)) { eng.record({ category: 'Inline DLP', name: r.name, action: 'SKIPPED', error: `Depends on ${r.engineRef.custom}, which failed` }); continue; }
      engineId = engineIds[r.engineRef.custom];
    }
    const body = (order) => ({ name: r.name, description: r.description || '', order, rank: 7, state: 'ENABLED', protocols: ['ANY_RULE'],
      action: r.action === 'BLOCK' ? 'BLOCK' : 'ALLOW', severity: r.severity || 'RULE_SEVERITY_MEDIUM',
      dlpEngines: [{ id: engineId }], withoutContentInspection: false });
    await eng.upsert({ category: 'Inline DLP', name: r.name, listPath: '/api/v1/webDlpRules', createPath: '/api/v1/webDlpRules', updatePath: id => `/api/v1/webDlpRules/${id}`, build: body });
  }
  // Endpoint DLP (Monitor) — resources per channel come from the tenant
  for (const r of P.endpointDlp || []) {
    let resources = [];
    try { resources = list(await client.apiCall('GET', `/api/v1/dlpEndpointResource/${r.channel}`)); }
    catch (e) { eng.record({ category: 'Endpoint DLP', name: r.name, action: 'FAILED', error: /NOT_SUBSCRIBED|subscription/i.test(String(e.message)) ? 'Endpoint DLP is not licensed on this tenant' : e.message }); continue; }
    const engIds = r.engineRefs.map(x => predefinedEngine(x.predefined)).filter(Boolean).map(e => ({ id: e.id }));
    const body = (order) => ({ name: r.name, description: r.description, order, rank: 7, state: 'ENABLED', action: 'ALLOW', severity: r.severity,
      resources: resources.map(x => ({ id: x.id })), dlpEngines: engIds });
    await eng.upsert({ category: 'Endpoint DLP', name: r.name, listPath: '/api/v1/endPointDlpRules', createPath: '/api/v1/endPointDlpRules', updatePath: id => `/api/v1/endPointDlpRules/${id}`, build: body });
  }

  // v2.8: engines for the SaaS and Email channels (predefined by name, ours by the id made above)
  const channelEngines = (r) => {
    const out = [], missing = [];
    for (const x of r.engineRefs || []) {
      if (x.predefined) { const pe = predefinedEngine(x.predefined); if (pe) out.push({ id: pe.id }); else missing.push(x.predefined); }
      else if (engineIds[x.custom] !== undefined && !failed.has(x.custom)) out.push({ id: engineIds[x.custom] }); else missing.push(x.custom);
    }
    return { out, missing };
  };
  const notLicensed = (e, what) => {
    if (e && e.action === 'FAILED' && /NOT_SUBSCRIBED|subscription/i.test(String(e.error))) { e.action = 'SKIPPED'; e.error = `${what} is not licensed on this tenant (${String(e.error).match(/"message":"([^"]+)"/) ? RegExp.$1 : 'not subscribed'}).`; }
    return e;
  };
  // SaaS Security API DLP: one monitor rule per onboarded SaaS app type; ZIA requires a cloud app tenant on each rule
  for (const r of P.saasDlp || []) {
    const { out: engs, missing } = channelEngines(r);
    if (missing.length) eng.warnings.push(`${r.name}: engines not available, left out: ${missing.join(', ')}`);
    if (!engs.length) { eng.record({ category: 'SaaS DLP', name: r.name, action: 'SKIPPED', error: 'No usable DLP engines.' }); continue; }
    let tenants = [];
    try { tenants = list(await client.apiCall('GET', '/api/v1/casbTenant/lite')); }
    catch (e) { notLicensed(eng.record({ category: 'SaaS DLP', name: r.name, action: 'FAILED', error: e.message }), 'SaaS Security (CASB)'); continue; }
    const byType = new Map();
    for (const t of tenants) {
      const type = saasRuleType(t);
      if (!type) continue;
      if (!byType.has(type)) byType.set(type, []);
      byType.get(type).push({ id: t.tenantId !== undefined ? t.tenantId : t.id });
    }
    if (!byType.size) { eng.record({ category: 'SaaS DLP', name: r.name, action: 'SKIPPED', error: 'No SaaS application tenants are onboarded on this tenant (Administration › SaaS Application Tenants). Onboard the customer\'s Microsoft 365, Google Workspace, Box or other SaaS tenant first.' }); continue; }
    for (const [type, ids] of byType) {
      const nm = `${r.name}-${SAAS_SUFFIX[type] || 'App'}`.slice(0, 31);
      const body = (order) => ({ name: nm, description: r.description, order, rank: 7, state: 'ENABLED', type, action: 'OFLCASB_DLP_REPORT_INCIDENT', severity: r.severity,
        dlpEngines: engs, cloudAppTenants: ids, collaborationScope: ['ANY'], withoutContentInspection: false });
      notLicensed(await eng.upsert({ category: 'SaaS DLP', name: nm, listPath: `/api/v1/casbDlpRules?ruleType=${type}`, createPath: '/api/v1/casbDlpRules',
        updatePath: id => `/api/v1/casbDlpRules/${id}?ruleType=${type}`, orderPath: `/api/v1/casbDlpRules?ruleType=${type}`, build: body }), 'SaaS Security (CASB) DLP');
    }
  }
  // Outbound Email DLP (monitor: allow and log)
  for (const r of P.emailDlp || []) {
    const { out: engs, missing } = channelEngines(r);
    if (missing.length) eng.warnings.push(`${r.name}: engines not available, left out: ${missing.join(', ')}`);
    if (!engs.length) { eng.record({ category: 'Email DLP', name: r.name, action: 'SKIPPED', error: 'No usable DLP engines.' }); continue; }
    const body = (order) => ({ name: r.name, description: r.description, order, rank: 7, state: 'ENABLED', action: 'ALLOW', severity: r.severity, dlpEngines: engs });
    notLicensed(await eng.upsert({ category: 'Email DLP', name: r.name, listPath: '/api/v1/emailDlpRules', createPath: '/api/v1/emailDlpRules', updatePath: id => `/api/v1/emailDlpRules/${id}`, build: body }), 'Email DLP (smarthost)');
  }
}

// SaaS app → SaaS Security DLP rule type
const SAAS_TYPES = [
  ['OFLCASB_DLP_FILE', /BOX|DROPBOX|GDRIVE|GOOGLE_?DRIVE|ONE_?DRIVE|SHAREPOINT|EGNYTE|CITRIX_?SHAREFILE/],
  ['OFLCASB_DLP_EMAIL', /GMAIL|GOOGLE_?MAIL|EXCHANGE|OUTLOOK|OFFICE_?365_?MAIL/],
  ['OFLCASB_DLP_COLLAB', /SLACK|TEAMS|WEBEX|ZOOM|CONFLUENCE|GOOGLE_?CHAT/],
  ['OFLCASB_DLP_CRM', /SALESFORCE|HUBSPOT|DYNAMICS/],
  ['OFLCASB_DLP_ITSM', /SERVICENOW|SERVICE_?NOW|JIRA|ZENDESK|FRESH/],
  ['OFLCASB_DLP_REPO', /GITHUB|GITLAB|BITBUCKET|AZURE_?DEVOPS/],
  ['OFLCASB_DLP_STORAGE', /AWS|S3|AZURE_?BLOB|AZURE_?STORAGE|GCP|GOOGLE_?CLOUD/],
  ['OFLCASB_DLP_GENAI', /CHATGPT|OPENAI|GEMINI|COPILOT|CLAUDE|ANTHROPIC/]
];
const SAAS_SUFFIX = { OFLCASB_DLP_FILE: 'Files', OFLCASB_DLP_EMAIL: 'Mail', OFLCASB_DLP_COLLAB: 'Collab', OFLCASB_DLP_CRM: 'CRM', OFLCASB_DLP_ITSM: 'ITSM',
  OFLCASB_DLP_REPO: 'Repo', OFLCASB_DLP_STORAGE: 'Storage', OFLCASB_DLP_GENAI: 'GenAI' };
function saasRuleType(t) {
  const app = String(t.saasApplication || t.application || t.appName || t.type || '').toUpperCase().replace(/[\s-]+/g, '_');
  for (const [type, re] of SAAS_TYPES) if (re.test(app)) return type;
  return null;
}

module.exports = { runZia, ZiaEngine, diff, isSslCatchAll, sslBody, TAG, isOurs, clampDescription };
