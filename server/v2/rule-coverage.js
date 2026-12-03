/**
 * v2.12.1 — rules the tenant already enforces are not created again.
 *
 * Cloud Firewall, SSL Inspection and Cloud Sandbox each come with Zscaler predefined rules and a default (last) rule. Before
 * the dry run, the plan is compared with what the tenant already does; a wizard rule that would only repeat it is dropped (or
 * trimmed) with a note that names the tenant rule doing the job. Only enabled, unscoped tenant rules count: a rule limited to
 * some users, locations or time windows does not cover everyone.
 *
 * Kept on purpose:
 *   - Block-QUIC (placeFirst): it sits above everything so a later allow rule can never let QUIC through.
 *   - Rules that change behaviour: an allow rule above a block, a decrypt rule with stricter TLS settings than the default.
 *   - Nothing is changed on the tenant's own rules; this only shapes what the wizard creates.
 */
'use strict';

const SCOPE_FIELDS = ['users', 'groups', 'departments', 'locations', 'locationGroups', 'srcIps', 'srcIpGroups', 'srcIpv6Groups', 'devices',
  'deviceGroups', 'timeWindows', 'labels', 'sourceCountries', 'srcCountries', 'platforms', 'userAgentTypes', 'workloadGroups', 'zpaAppSegments'];
const has = (v) => Array.isArray(v) ? v.length > 0 : !!v;
const unscoped = (r) => !SCOPE_FIELDS.some(f => has(r[f]));
const enabled = (r) => String(r.state || 'ENABLED') !== 'DISABLED';
const names = (v) => (v || []).map(x => (x && typeof x === 'object') ? (x.name || x.id) : x);
const q = (s) => `"${s}"`;

// ------------------------------------------------------------------------------------------------ Cloud Firewall
const FW_DEST_FIELDS = ['destCountries', 'destAddresses', 'destIpGroups', 'destIpv6Groups', 'destIpCategories', 'resCategories', 'nwServices',
  'nwServiceGroups', 'nwApplicationGroups', 'appServices', 'appServiceGroups', 'nwServiceNames', 'customServices'];
const isBlock = (a) => /^BLOCK/.test(String(a || ''));

function firewall(plan, tenant, notes, opts = {}) {
  const ours = new Set(plan.map(r => r.name));
  const live = tenant.filter(r => !ours.has(r.name));
  const def = live.find(r => r.defaultRule);
  const active = live.filter(r => !r.defaultRule && enabled(r));
  // v2.12.2 option: the wizard's block-all becomes the tenant's default rule (set to block) instead of a rule of its own
  const blockAll = plan.find(r => enabled(r) && isBlock(r.action) && !FW_DEST_FIELDS.some(f => has(r[f])) && !has(r.nwApplications) && unscoped(r));
  const offer = [];
  let mapped = null;
  if (blockAll && def && enabled(def) && !isBlock(def.action)) {
    const to = /^BLOCK/.test(String(blockAll.action)) && blockAll.action !== 'BLOCK' ? blockAll.action : 'BLOCK_DROP';
    offer.push({ policy: 'Cloud Firewall', rule: blockAll.name, defaultRule: def.name, from: def.action, to });
    if (opts.useDefaultRules) mapped = { category: 'Cloud Firewall', name: def.name, listPath: '/api/v1/firewallFilteringRules', values: { action: to }, from: def.action, to, replaces: blockAll.name };
  }
  const defaultBlocks = !!(def && enabled(def) && (isBlock(def.action) || mapped));

  // 1. Predefined block rules that match on apps alone, for everyone
  const appBlockedBy = new Map();
  for (const r of active.filter(r => r.predefined && isBlock(r.action) && unscoped(r) && !FW_DEST_FIELDS.some(f => has(r[f])))) {
    for (const a of names(r.nwApplications)) appBlockedBy.set(a, r.name);
  }

  // 2. What could be allowed above the default rule. Zscaler's predefined allow rules match their own service groups
  //    (Office 365, UCaaS) and do not reach peer-to-peer or tunnel apps; a custom allow rule without an app list could match anything.
  const allows = [...active.filter(r => r.action === 'ALLOW'), ...plan.filter(r => r.action === 'ALLOW' && enabled(r))];
  const broadAllow = allows.find(r => !r.predefined && !has(r.nwApplications));
  const allowedApps = new Set(allows.flatMap(r => names(r.nwApplications)));
  const defaultCovers = defaultBlocks && !broadAllow;

  const customBlocks = active.filter(r => !r.predefined && isBlock(r.action));
  const out = [];
  plan.forEach((r, i) => {
    if (!enabled(r)) { out.push(r); return; }
    const conditions = FW_DEST_FIELDS.some(f => has(r[f])) || has(r.nwApplications);
    // Catch-all block: the tenant's default rule already drops what nothing above allows
    if (isBlock(r.action) && !conditions && unscoped(r)) {
      if (mapped && r === blockAll) { notes.push(`${r.name}: not created; the tenant's ${q(def.name)} is set to ${mapped.to} instead (Undo sets it back to ${mapped.from}).`); return; }
      if (defaultBlocks) { notes.push(`${r.name}: not created; the tenant's ${q(def.name)} already drops everything that no rule above allows.`); return; }
      out.push(r); return;
    }
    if (isBlock(r.action) && has(r.nwApplications)) {
      const apps = names(r.nwApplications);
      const by = new Set();
      const keep = apps.filter(a => {
        if (appBlockedBy.has(a)) { by.add(appBlockedBy.get(a)); return false; }
        if (r.placeFirst) return true;                         // Block-QUIC stays at the top on purpose
        if (defaultCovers && !allowedApps.has(a)) { by.add(def.name); return false; }
        return true;
      });
      if (!by.size) { out.push(r); return; }
      const who = [...by].map(q).join(' and ');
      if (!keep.length) { notes.push(`${r.name}: not created; ${who} already ${by.size > 1 ? 'block' : 'blocks'} ${apps.length > 3 ? `all ${apps.length} of its apps` : apps.join(', ')}.`); return; }
      notes.push(`${r.name}: ${apps.length - keep.length} of ${apps.length} apps are already blocked by ${who}; the rule keeps ${keep.join(', ')}.`);
      out.push({ ...r, nwApplications: keep }); return;
    }
    if (r.action === 'ALLOW' && has(r.nwApplications) && !FW_DEST_FIELDS.some(f => has(r[f])) && def && enabled(def) && def.action === 'ALLOW' && !mapped) {
      // An allow rule only matters if something below it would block the same traffic
      const apps = new Set(names(r.nwApplications));
      const below = plan.slice(i + 1).filter(b => enabled(b) && isBlock(b.action) && (!has(b.nwApplications) || names(b.nwApplications).some(a => apps.has(a))));
      if (!below.length && !customBlocks.length) { notes.push(`${r.name}: not created; nothing below it blocks these apps and the tenant's ${q(def.name)} already allows them.`); return; }
    }
    out.push(r);
  });
  return { rules: out, offer, defaultUpdates: mapped ? [mapped] : [], summary: { defaultRule: def ? `${def.name}: ${def.action}${enabled(def) ? '' : ' (disabled)'}` : null,
    predefined: active.filter(r => r.predefined).map(r => `${r.name}: ${r.action}`), broadAllow: broadAllow ? broadAllow.name : null } };
}

// ------------------------------------------------------------------------------------------------ SSL Inspection
const actType = (a) => (a && typeof a === 'object') ? a.type : (a === 'INSPECT' ? 'DECRYPT' : a);
const isAny = (cats) => !has(cats) || (cats.length === 1 && cats[0] === 'ANY');
const SSL_DEST = ['cloudApplications', 'destIpGroups', 'urlCategories', 'urlCategoriesRef', 'platforms', 'deviceTrustLevels'];
const SSL_DEFAULT_EDITABLE = false;
const TLS_RANK = (v) => { const m = String(v || '').match(/TLS_1_(\d)/); return m ? Number(m[1]) : 0; };

function ssl(plan, tenant, notes, opts = {}) {
  const ours = new Set(plan.map(r => r.name));
  const live = tenant.filter(r => !ours.has(r.name));
  const def = live.find(r => r.defaultRule);
  const pre = live.filter(r => !r.defaultRule && enabled(r) && r.predefined && unscoped(r));
  const out = [];
  const offer = [], updates = [];
  for (const r of plan) {
    const type = actType(r.action);
    // a catch-all names ANY explicitly; a rule with its own domains (Copilot) or pinned to the top is never one
    const catchAll = has(r.urlCategories) && isAny(r.urlCategories) && !r.placeFirst && !has(r.copilotDomains) && !has(r.cloudApplications) && !has(r.destIpGroups) && unscoped(r);
    // v2.12.2 option: the catch-all becomes the tenant's default SSL rule instead of a rule of its own
    const sameAsDefault = () => {
      if (!def || actType(def.action) !== type) return false;
      if (type === 'DO_NOT_DECRYPT') return true;
      const d = (def.action && def.action.decryptSubActions) || {};
      return !(TLS_RANK(d.minClientTLSVersion) < TLS_RANK(r.minClientTLS) || TLS_RANK(d.minServerTLSVersion) < TLS_RANK(r.minServerTLS) || d.blockUndecrypt === false);
    };
    // Live 2.12.2: ZIA refuses it — PUT on the default SSL rule answers 400 "Cannot edit Default SSL_TLS Inspection rule action".
    // So SSL catch-alls are never moved onto the default rule; only the firewall one is (see firewall()).
    if (SSL_DEFAULT_EDITABLE && enabled(r) && catchAll && def && enabled(def) && !sameAsDefault() && !updates.length) {
      offer.push({ policy: 'SSL Inspection', rule: r.name, defaultRule: def.name, from: actType(def.action), to: type });
      if (opts.useDefaultRules) {
        updates.push({ category: 'SSL Inspection', name: def.name, listPath: '/api/v1/sslInspectionRules', fromRule: r, from: actType(def.action), to: type, replaces: r.name });
        notes.push(`${r.name}: not created; the tenant's ${q(def.name)} is set to ${type === 'DECRYPT' ? 'Inspect' : 'Do Not Inspect'}${type === 'DECRYPT' ? ' with this rule\'s TLS settings' : ''} instead (Undo sets it back).`);
        continue;
      }
    }
    if (enabled(r) && catchAll && def && enabled(def) && actType(def.action) === type) {
      if (type === 'DO_NOT_DECRYPT') { notes.push(`${r.name}: not created; the tenant's ${q(def.name)} already leaves the rest uninspected.`); continue; }
      const d = (def.action && def.action.decryptSubActions) || {};
      const weaker = TLS_RANK(d.minClientTLSVersion) < TLS_RANK(r.minClientTLS) || TLS_RANK(d.minServerTLSVersion) < TLS_RANK(r.minServerTLS) || d.blockUndecrypt === false;
      if (!weaker) { notes.push(`${r.name}: not created; the tenant's ${q(def.name)} already inspects the rest with the same TLS settings.`); continue; }
      notes.push(`${r.name}: kept; the tenant's ${q(def.name)} also inspects, but allows older TLS versions or undecryptable traffic.`);
    }
    if (enabled(r) && type === 'DO_NOT_DECRYPT' && has(r.urlCategories) && !isAny(r.urlCategories)) {
      const by = new Set();
      const keep = r.urlCategories.filter(c => {
        const hit = pre.find(p => actType(p.action) === 'DO_NOT_DECRYPT' && names(p.urlCategories).includes(c) && !SSL_DEST.filter(f => f !== 'urlCategories').some(f => has(p[f])));
        if (hit) by.add(hit.name);
        return !hit;
      });
      if (by.size && !keep.length) { notes.push(`${r.name}: not created; ${[...by].map(q).join(' and ')} already exempt${by.size > 1 ? '' : 's'} ${r.urlCategories.join(', ')}.`); continue; }
      if (by.size) { notes.push(`${r.name}: ${r.urlCategories.length - keep.length} categories are already exempted by ${[...by].map(q).join(' and ')}.`); out.push({ ...r, urlCategories: keep }); continue; }
    }
    out.push(r);
  }
  return { rules: out, offer, defaultUpdates: updates, summary: { defaultRule: def ? `${def.name}: ${actType(def.action)}` : null, predefined: pre.map(r => `${r.name}: ${actType(r.action)}`) } };
}

// ------------------------------------------------------------------------------------------------ Cloud Sandbox
const FIRST_RANK = { ALLOW_NOSCAN: 0, ALLOW_SCAN: 1, QUARANTINE: 2, QUARANTINE_ISOLATE: 2 };
const ALL_PROTOCOLS = (p) => !has(p) || p.some(x => /^ANY/.test(x));

function sandbox(plan, tenant, notes) {
  const ours = new Set(plan.map(r => r.name));
  const live = tenant.filter(r => !ours.has(r.name) && enabled(r) && (r.predefined || r.defaultRule) && unscoped(r));
  const covers = (t, r, ft) => (t.baRuleAction || 'BLOCK') === 'BLOCK' && isAny(names(t.urlCategories)) && !has(t.cloudApplications)
    && (ALL_PROTOCOLS(t.protocols) || (r.protocols || []).every(p => (t.protocols || []).includes(p)))
    && (!has(t.fileTypes) || t.fileTypes.includes(ft))
    && (r.baPolicyCategories || []).every(c => (t.baPolicyCategories || []).includes(c))
    && (r.firstTimeEnable === false || (t.firstTimeEnable && (FIRST_RANK[t.firstTimeOperation] || 0) >= (FIRST_RANK[r.firstTimeOperation || 'ALLOW_SCAN'] || 0)))
    && (!r.mlActionEnabled || t.mlActionEnabled);
  const limited = live.filter(t => !isAny(names(t.urlCategories)));
  const out = [];
  for (const r of plan) {
    if (!enabled(r) || !has(r.fileTypes)) { out.push(r); continue; }
    const by = new Set();
    const keep = r.fileTypes.filter(ft => { const t = live.find(x => covers(x, r, ft)); if (t) by.add(t.name); return !t; });
    if (!by.size) { out.push(r); continue; }
    if (!keep.length) { notes.push(`${r.name}: not created; ${[...by].map(q).join(' and ')} already ${by.size > 1 ? 'send' : 'sends'} these files to the sandbox with the same or a stricter first-time action.`); continue; }
    notes.push(`${r.name}: ${r.fileTypes.length - keep.length} file types are already covered by ${[...by].map(q).join(' and ')}.`);
    out.push({ ...r, fileTypes: keep });
  }
  return { rules: out, summary: { rules: live.map(t => `${t.name}: ${t.firstTimeEnable ? t.firstTimeOperation : 'no first-time action'}${isAny(names(t.urlCategories)) ? '' : ` (only ${names(t.urlCategories).length} URL categories)`}`),
    limitedToCategories: limited.map(t => t.name) } };
}

module.exports = { firewall, ssl, sandbox };
