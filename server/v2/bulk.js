/**
 * v2.12: one Bulk Rule Manager for Private Access, Digital Experience and Client Connector that works like the ZIA one:
 * every rule and object in the tenant (not only the wizard's), grouped by type, searchable, selectable per group, deleted in
 * the order the product needs after a preview. Objects not named with the POV prefix are listed too and marked, and deleting
 * them needs an explicit acknowledgement in the request (includeOthers).
 *
 *   inventory(product, ctx)          → { groups: [{ kind, label, items: [...] }], notes: [], errors: [] }
 *   remove(product, ctx, items, opt) → { results: [{ kind, id, name, action, error? }], issues: [] }
 *
 * ctx: { zpa, zdx, zcc, prefix, logger }
 */
'use strict';
const { zpaGraph, blockersOf, deleteZpaObjects, DELETE_ORDER, KIND_LABEL } = require('./zpa');

const list = (r) => (Array.isArray(r) ? r : (r && (r.list || r.items || r.trustedNetworkContracts)) || []);
const mineOf = (prefix) => (name) => !!prefix && (String(name || '').startsWith(prefix + '-') || String(name || '').startsWith(prefix + ' '));   // ZDX names use a space

// ---------------- Private Access ----------------
const ZPA_DEFAULT_RULE = (o) => /^default[_ ]?rule$/i.test(String(o.name || ''));
async function zpaInventory({ zpa, prefix }) {
  const { all, errors } = await zpaGraph(zpa, '');
  const mine = mineOf(prefix);
  const groups = [];
  for (const kind of DELETE_ORDER.filter(k => k !== 'detach')) {
    const items = all.filter(o => o.kind === kind).map(o => {
      const usedBy = blockersOf(o, all).map(b => ({ kind: b.kind, label: b.label, id: b.id, name: b.name }));
      const isDefault = ZPA_DEFAULT_RULE(o);
      return { kind: o.kind, id: o.id, name: o.name, mine: mine(o.name), detail: o.detail || '', enabled: o.enabled, usedBy, deletable: !isDefault, why: isDefault ? 'Default rule (cannot be deleted)' : null };
    });
    if (items.length) groups.push({ kind, label: KIND_LABEL[kind], items });
  }
  return { groups, notes: ['Deleted in the order ZPA requires: policy rules, profiles, PRA consoles, application segments, segment groups, server groups, App Connector groups, provisioning keys. An object still used by something you did not select is held back.'],
    errors: errors.map(e => `${e.label}: ${e.error}`) };
}
async function zpaRemove({ zpa, logger }, items, { dryRun }) {
  return deleteZpaObjects(zpa, items, { dryRun, logger, prefix: '' });
}

// ---------------- Digital Experience ----------------
const ZDX_SYSTEM_COLLECTION = /^(Unified Communication Collection|Predefined Apps Collection|Custom Apps Collection)$/;
const isPathProbe = (m) => /TRACE|PATH|CLOUDPATH/i.test(String(m.type || ''));
async function zdxInventory({ zdx, prefix }) {
  const mine = mineOf(prefix);
  const errors = [];
  const apps = [], probes = [], cols = [], predefined = [];
  let all = [];
  try { all = await zdx.listApps(); } catch (e) { errors.push(`Applications: ${e.zdxMessage || e.message}`); }
  let mons = [];
  try { mons = await zdx.listAllMonitors(); } catch (e) { errors.push(`Probes: ${e.zdxMessage || e.message}`); }
  const monsOf = (a) => mons.filter(m => m.application && String(m.application.id) === String(a.id));
  for (const a of all) {
    const ms = monsOf(a);
    if (a.type === 'PREDEFINED') {
      predefined.push({ kind: 'predefinedApp', id: String(a.id), name: a.name, mine: mine(a.name), detail: `Zscaler predefined app · ${ms.length} probe(s)${a.active === false ? ' · off' : ''}`, deletable: false, why: 'Predefined (turn it off on the Digital Experience page)' });
      continue;
    }
    apps.push({ kind: 'app', id: String(a.id), name: a.name, mine: mine(a.name), detail: `Custom application · ${ms.length} probe(s)${a.active === false ? ' · off' : ''}`, collection: a.collection ? String(a.collection.id || '') : null, deletable: true, usedBy: [] });
    for (const m of ms) probes.push({ kind: 'probe', id: `${a.id}:${m.id}`, name: m.name, mine: mine(m.name) || mine(a.name), detail: `${isPathProbe(m) ? 'CloudPath' : 'Web'} probe of ${a.name}${m.url ? ` · ${m.url}` : m.host ? ` · ${m.host}` : ''}`, appId: String(a.id), path: isPathProbe(m), deletable: true, usedBy: [] });
  }
  try {
    for (const c of await zdx.listCollections()) {
      const sys = ZDX_SYSTEM_COLLECTION.test(c.name);
      const inside = apps.filter(a => a.collection && a.collection === String(c.id));
      cols.push({ kind: 'collection', id: String(c.id), name: c.name, mine: mine(c.name), detail: sys ? 'Built-in collection' : `Collection${inside.length ? ` · ${inside.length} app(s)` : ''}`,
        deletable: !sys, why: sys ? 'Built-in collection (cannot be deleted)' : null, usedBy: inside.map(a => ({ kind: 'app', label: 'Custom application', id: a.id, name: a.name })) });
    }
  } catch (e) { errors.push(`Collections: ${e.zdxMessage || e.message}`); }
  const groups = [
    { kind: 'probe', label: 'Probes (custom apps)', items: probes },
    { kind: 'app', label: 'Custom applications', items: apps },
    { kind: 'collection', label: 'Collections', items: cols },
    { kind: 'predefinedApp', label: 'Zscaler predefined apps', items: predefined }
  ].filter(g => g.items.length);
  return { groups, notes: ['A custom application is deleted with all its probes (CloudPath first). A collection can only be deleted once no application is left in it.'], errors };
}
async function zdxRemove({ zdx, logger }, items, { dryRun }) {
  const inv = await zdxInventory({ zdx, prefix: '' });
  const byKey = new Map(inv.groups.flatMap(g => g.items).map(o => [`${o.kind}:${o.id}`, o]));
  const sel = items.map(i => byKey.get(`${i.kind}:${String(i.id)}`)).filter(Boolean);
  const chosenApps = new Set(sel.filter(o => o.kind === 'app').map(o => o.id));
  const results = [], issues = [];
  // probes of an app that is deleted anyway are handled with the app
  const probes = sel.filter(o => o.kind === 'probe' && !chosenApps.has(o.appId)).sort((a, b) => (b.path ? 1 : 0) - (a.path ? 1 : 0));
  const apps = sel.filter(o => o.kind === 'app');
  const cols = sel.filter(o => o.kind === 'collection');
  for (const c of cols) {
    const left = (c.usedBy || []).filter(u => !chosenApps.has(u.id));
    if (left.length) issues.push({ object: `Collection: ${c.name}`, blockedBy: left.map(u => u.name).join(', '), fix: `Select the application${left.length > 1 ? 's' : ''} in it too, or move ${left.length > 1 ? 'them' : 'it'} to another collection first.` });
  }
  const row = (o) => ({ kind: o.kind, id: o.id, name: o.name, label: o.kind === 'probe' ? 'Probe' : o.kind === 'app' ? 'Custom application' : 'Collection' });
  for (const p of probes) {
    if (dryRun) { results.push({ ...row(p), action: 'DELETE' }); continue; }
    const [appId, mid] = p.id.split(':');
    try { await zdx.deleteMonitor(appId, mid); results.push({ ...row(p), action: 'DELETED' }); if (logger) logger.log('ZDX_APPLY', { action: 'BULK_DELETE', kind: 'probe', id: p.id, name: p.name }); }
    catch (e) { results.push({ ...row(p), action: 'FAILED', error: e.zdxMessage || e.message }); }
  }
  const failedApps = new Set();
  for (const a of apps) {
    if (dryRun) { results.push({ ...row(a), action: 'DELETE' }); continue; }
    try {
      const mons = await zdx.listAppMonitors(a.id).catch(() => []);
      for (const m of mons.filter(isPathProbe)) await zdx.deleteMonitor(a.id, m.id);
      for (const m of mons.filter(x => !isPathProbe(x))) await zdx.deleteMonitor(a.id, m.id);
      await zdx.deleteApp(a.id);
      results.push({ ...row(a), action: 'DELETED' });
      if (logger) logger.log('ZDX_APPLY', { action: 'BULK_DELETE', kind: 'app', id: a.id, name: a.name });
    } catch (e) { failedApps.add(a.id); results.push({ ...row(a), action: 'FAILED', error: e.zdxMessage || e.message }); }
  }
  for (const c of cols) {
    const left = (c.usedBy || []).filter(u => !chosenApps.has(u.id) || failedApps.has(u.id));
    if (left.length) { results.push({ ...row(c), action: dryRun ? 'BLOCKED' : 'SKIPPED', error: `Still holds ${left.map(u => `"${u.name}"`).join(', ')}.` }); continue; }
    if (dryRun) { results.push({ ...row(c), action: 'DELETE' }); continue; }
    try { await zdx.deleteCollection(c.id); results.push({ ...row(c), action: 'DELETED' }); if (logger) logger.log('ZDX_APPLY', { action: 'BULK_DELETE', kind: 'collection', id: c.id, name: c.name }); }
    catch (e) { results.push({ ...row(c), action: 'FAILED', error: e.zdxMessage || e.message }); }
  }
  return { results, issues };
}

// ---------------- Client Connector ----------------
const DEVICE_TYPES = [[3, 'Windows'], [4, 'macOS'], [1, 'iOS'], [2, 'Android'], [5, 'Linux']];
const ZCC_DEFAULT = (p) => p.isDefault === true || p.defaultPolicy === true || p.isDefaultPolicy === true || /^default( policy)?$/i.test(String(p.name || '').trim());
const ZCC_LABEL = { appProfile: 'App profile', forwardingProfile: 'Forwarding profile', trustedNetwork: 'Trusted network' };
// Live 2.12.3: listByCompany has no forwardingProfileId; an app profile names its forwarding profile in onNetPolicy {id, name}.
// Missing this made the bulk manager delete a forwarding profile still in use, which ZCC refuses with success:false.
const fwdOf = (p) => { const v = p.onNetPolicy && typeof p.onNetPolicy === 'object' ? p.onNetPolicy.id : (p.forwardingProfileId != null ? p.forwardingProfileId : p.onNetPolicy);
  return v != null && v !== '' ? String(v) : null; };
async function zccInventory({ zcc, prefix }) {
  const mine = mineOf(prefix);
  const errors = [], appProfiles = [], fwd = [], trusted = [];
  for (const [dt, plat] of DEVICE_TYPES) {
    try {
      for (const p of list(await zcc.getAppProfiles(dt))) {
        const def = ZCC_DEFAULT(p);
        appProfiles.push({ kind: 'appProfile', id: `${dt}:${p.id}`, name: p.name, mine: mine(p.name), platform: plat, fwdId: fwdOf(p),
          detail: `${plat} · rule ${p.ruleOrder != null ? p.ruleOrder : '—'}${Number(p.active) ? '' : ' · inactive'}`, deletable: !def, why: def ? 'Default app profile (cannot be deleted)' : null, usedBy: [] });
      }
    } catch (e) { errors.push(`${plat} app profiles: ${e.message}`); if (e.rateLimitedUntil) break; }
  }
  try {
    for (const f of list(await zcc.getForwardingProfiles())) {
      const users = appProfiles.filter(a => a.fwdId === String(f.id));
      fwd.push({ kind: 'forwardingProfile', id: String(f.id), name: f.name, mine: mine(f.name), detail: `Forwarding profile${users.length ? ` · used by ${users.length} app profile(s)` : ''}`,
        deletable: true, usedBy: users.map(u => ({ kind: 'appProfile', label: `${u.platform} app profile`, id: u.id, name: u.name })),
        trusted: (f.trustedNetworkIds || f.trustedNetworkIdsSelected || []).map(String), allTrusted: f.predefinedTrustedNetworks === true && f.predefinedTnAll === true });
    }
  } catch (e) { errors.push(`Forwarding profiles: ${e.message}`); }
  try {
    for (const t of list(await zcc.apiCall('GET', '/zcc/papi/public/v1/webTrustedNetwork/listByCompany'))) {
      const users = fwd.filter(f => (f.trusted || []).includes(String(t.id)));
      // Live 2.12.3: a forwarding profile set to "all trusted networks" (predefinedTnAll) is not listed per network, but ZCC still
      // refuses to delete any trusted network while one exists (errorCode 3221). Shown, and explained if the delete fails.
      const allUsers = fwd.filter(f => f.allTrusted && !users.includes(f));
      trusted.push({ kind: 'trustedNetwork', id: String(t.id), name: t.networkName || t.name, mine: mine(t.networkName || t.name),
        detail: `Trusted network${users.length ? ` · used by ${users.length} forwarding profile(s)` : ''}${allUsers.length ? ` · ${allUsers.map(f => `"${f.name}"`).join(', ')} use${allUsers.length > 1 ? '' : 's'} all trusted networks` : ''}`,
        deletable: true, usedBy: users.map(u => ({ kind: 'forwardingProfile', label: 'Forwarding profile', id: u.id, name: u.name })),
        allTrustedBy: allUsers.map(f => f.name) });
    }
  } catch (e) { errors.push(`Trusted networks: ${e.message}`); }
  for (const f of fwd) { delete f.trusted; delete f.allTrusted; }
  const groups = [
    { kind: 'appProfile', label: 'App profiles', items: appProfiles },
    { kind: 'forwardingProfile', label: 'Forwarding profiles', items: fwd },
    { kind: 'trustedNetwork', label: 'Trusted networks', items: trusted }
  ].filter(g => g.items.length);
  return { groups, notes: ['Deleted in the order Client Connector needs: app profiles, then forwarding profiles, then trusted networks. The Client Connector API allows about 100 calls an hour, so large deletes may pause.'], errors };
}
const ZCC_ORDER = ['appProfile', 'forwardingProfile', 'trustedNetwork'];
async function zccRemove({ zcc, logger }, items, { dryRun }) {
  const inv = await zccInventory({ zcc, prefix: '' });
  const byKey = new Map(inv.groups.flatMap(g => g.items).map(o => [`${o.kind}:${o.id}`, o]));
  const chosen = new Set(items.map(i => `${i.kind}:${String(i.id)}`));
  const sel = items.map(i => byKey.get(`${i.kind}:${String(i.id)}`)).filter(Boolean).sort((a, b) => ZCC_ORDER.indexOf(a.kind) - ZCC_ORDER.indexOf(b.kind));
  const results = [], issues = [], failed = new Set();
  for (const o of sel) {
    const row = { kind: o.kind, id: o.id, name: o.name, label: ZCC_LABEL[o.kind] };
    if (!o.deletable) { results.push({ ...row, action: 'BLOCKED', error: o.why }); continue; }
    const open = (o.usedBy || []).filter(u => !chosen.has(`${u.kind}:${u.id}`));
    if (open.length) {
      for (const u of open) issues.push({ object: `${row.label}: ${o.name}`, blockedBy: `${u.label}: ${u.name}`, fix: `Select ${u.label} "${u.name}" too (it is deleted first), or point it at another ${row.label.toLowerCase()}.` });
      results.push({ ...row, action: 'BLOCKED', error: `Still used by ${open.map(u => `"${u.name}"`).join(', ')}.` });
      continue;
    }
    const needs = (o.usedBy || []).filter(u => failed.has(`${u.kind}:${u.id}`));
    if (needs.length) { failed.add(`${o.kind}:${o.id}`); results.push({ ...row, action: 'SKIPPED', error: `Not deleted because ${needs.map(u => `"${u.name}"`).join(', ')} could not be deleted first.` }); continue; }
    if (dryRun) { results.push({ ...row, action: 'DELETE' }); continue; }
    try {
      const refused = (r) => r && (r.success === 'false' || r.success === false);
      const code = (r) => r && r.errorCode ? ` (ZCC error ${r.errorCode})` : '';
      // the client methods throw on success:false and keep ZCC's answer in e.zccResponse
      const via = async (fn, why) => { try { await fn(); } catch (e) { if (e.zccResponse) throw new Error(`Client Connector refused the delete${code(e.zccResponse)}${why}`); throw e; } };
      if (o.kind === 'appProfile') await via(() => zcc.deleteAppProfile(o.id.split(':')[1]), '.');
      else if (o.kind === 'forwardingProfile') await via(() => zcc.deleteForwardingProfile(o.id), ': it is most likely still the forwarding profile of an app profile. Delete that app profile too, or give it another forwarding profile in Mobile Admin.');
      else {
        const r = await zcc.apiCall('DELETE', `/zcc/papi/public/v1/webTrustedNetwork/${o.id}/delete`);
        if (refused(r)) throw new Error(`Client Connector refused the delete${code(r)}: the trusted network is still in use.${(o.allTrustedBy || []).length
          ? ` Forwarding profile ${o.allTrustedBy.map(n => `"${n}"`).join(', ')} ${o.allTrustedBy.length > 1 ? 'are' : 'is'} set to use all trusted networks, which keeps every trusted network in use: in Mobile Admin › Forwarding Profiles, select specific trusted networks there instead, then delete again.`
          : ' Remove it from the forwarding profiles that select it, then delete again.'}`);
      }
      results.push({ ...row, action: 'DELETED' });
      if (logger) logger.log('ZCC_APPLY', { action: 'BULK_DELETE', kind: o.kind, id: o.id, name: o.name });
    } catch (e) {
      failed.add(`${o.kind}:${o.id}`);
      results.push({ ...row, action: 'FAILED', error: e.rateLimitedUntil ? `Client Connector API limit reached; try again after ${new Date(e.rateLimitedUntil).toLocaleTimeString()}.` : e.message });
    }
  }
  return { results, issues };
}

const PRODUCTS = {
  zpa: { inventory: zpaInventory, remove: zpaRemove, needs: 'zpa' },
  zdx: { inventory: zdxInventory, remove: zdxRemove, needs: 'zdx' },
  zcc: { inventory: zccInventory, remove: zccRemove, needs: 'zcc' }
};
async function inventory(product, ctx) {
  const p = PRODUCTS[product];
  if (!p) throw Object.assign(new Error('Unknown product'), { status: 404 });
  return p.inventory(ctx);
}
/**
 * Delete what was selected. Only objects that exist now are used (the browser's names are never trusted), objects that
 * cannot be deleted are refused, and objects not named "<prefix>-…" need includeOthers.
 */
async function remove(product, ctx, asked, { dryRun, includeOthers }) {
  const p = PRODUCTS[product];
  if (!p) throw Object.assign(new Error('Unknown product'), { status: 404 });
  const inv = await p.inventory(ctx);
  const byKey = new Map(inv.groups.flatMap(g => g.items).map(o => [`${o.kind}:${o.id}`, o]));
  const items = [], refused = [], others = [];
  for (const a of asked || []) {
    const o = byKey.get(`${a.kind}:${String(a.id)}`);
    if (!o) { refused.push(`${a.kind} ${a.id} no longer exists`); continue; }
    if (o.deletable === false) { refused.push(`${o.name}: ${o.why}`); continue; }
    if (!o.mine) others.push(o.name);
    items.push({ kind: o.kind, id: o.id, name: o.name });
  }
  if (refused.length) throw Object.assign(new Error(`Not deleted: ${refused.slice(0, 5).join('; ')}${refused.length > 5 ? ` and ${refused.length - 5} more` : ''}. Refresh the list.`), { status: 400 });
  if (!items.length) throw Object.assign(new Error('Select at least one object.'), { status: 400 });
  if (others.length && !includeOthers) throw Object.assign(new Error(`${others.length} selected object(s) were not created by the wizard (${others.slice(0, 3).join(', ')}${others.length > 3 ? '…' : ''}). Confirm that you want to delete them too.`), { status: 400, others });
  const r = await p.remove(ctx, items, { dryRun });
  return { items, others, ...r };
}

module.exports = { inventory, remove, PRODUCTS, ZCC_DEFAULT, DEVICE_TYPES };
