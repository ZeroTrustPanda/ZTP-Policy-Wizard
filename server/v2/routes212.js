/**
 * v2.12 routes: import from an existing vendor (Palo Alto, Fortinet, Cisco Secure Access, Netskope).
 *
 *   POST   /api/v2/migrate/parse      { vendor, files: [{ name, text }] } → { id, summary, rows, checks }
 *   GET    /api/v2/migrate            the current import (rows, decisions, summary) or null
 *   PUT    /api/v2/migrate/decisions  { id, decisions } → { preview }   what the kept rows add to the ZIA plan
 *   DELETE /api/v2/migrate            forget the import
 *
 * The parsed model stays on the server (in the session, and in the open POV's folder so a resumed POV keeps it); the
 * browser only sends the review decisions. The ZIA generate / plan / apply routes add the kept rows when the body carries
 * migration: { id }.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { parse } = require('./migrate/parsers');
const mig = require('./migrate');
const povs = require('./povs');

const list = (r) => (Array.isArray(r) ? r : (r && (r.list || r.items)) || []);
const v2 = (session) => { if (!session.v2) session.v2 = { plans: {}, runs: { zia: [], zcc: [], zpa: [] }, licensing: null }; return session.v2; };
const povFile = (povId) => path.join(povs.DIR, povId, 'migration.json');

function saveToPov(st) {
  if (!st.povId || !st.migration) return;
  try { fs.writeFileSync(povFile(st.povId), JSON.stringify(st.migration)); } catch (e) { /* the POV keeps working without it */ }
}
/** The import for this session: the session copy, else the open POV's saved copy. */
function current(session) {
  const st = v2(session);
  if (st.migration) return st.migration;
  if (st.povId) { try { st.migration = JSON.parse(fs.readFileSync(povFile(st.povId), 'utf8')); } catch (e) { /* none */ } }
  return st.migration || null;
}
/** Called by genInput: the policy the kept rows add, or null when the id does not match the current import. */
function migrationFor(session, ref, prefix) {
  const m = current(session);
  if (!m || !ref || ref.id !== m.id) return null;
  return mig.build(m.model, m.rows, m.decisions || {}, { prefix });
}
const publicRows = (rows) => rows.map(({ listKey, lists, nw, services, dest, countries, ...r }) => r);

function register(app, { requireAuth }) {
  app.post('/api/v2/migrate/parse', requireAuth, async (req, res) => {
    const b = req.body || {};
    try {
      const model = parse(String(b.vendor || '').toUpperCase(), b.files || []);
      let tenantCats = null;
      try { tenantCats = list(await req.session.client.apiCall('GET', '/api/v1/urlCategories/lite')).map(c => ({ id: c.id, name: c.configuredName || c.id })); } catch (e) { model.warnings.push(`Could not read this tenant's URL categories (${e.message}); categories are checked at the dry run instead.`); }
      const st = v2(req.session);
      const prefix = st.prefix || 'ZTP';
      const r = mig.review(model, { prefix, tenantCats });
      st.migration = { id: crypto.randomBytes(6).toString('hex'), vendor: model.vendor, at: new Date().toISOString(), model, rows: r.rows, summary: r.summary, checks: r.checks, decisions: {} };
      saveToPov(st);
      req.session.logger.log('MIGRATE_PARSE', { vendor: model.vendor, files: model.files.length, rows: r.rows.length });
      res.json({ id: st.migration.id, vendor: model.vendor, summary: r.summary, checks: r.checks, rows: publicRows(r.rows), preview: preview(st.migration, prefix) });
    } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
  });
  app.get('/api/v2/migrate', requireAuth, (req, res) => {
    const m = current(req.session);
    if (!m) return res.json(null);
    res.json({ id: m.id, vendor: m.vendor, at: m.at, summary: m.summary, checks: m.checks, rows: publicRows(m.rows), decisions: m.decisions || {}, preview: preview(m, v2(req.session).prefix || 'ZTP') });
  });
  app.put('/api/v2/migrate/decisions', requireAuth, (req, res) => {
    const m = current(req.session);
    const b = req.body || {};
    if (!m || b.id !== m.id) return res.status(409).json({ error: 'The import changed; load the files again.' });
    const ids = new Set(m.rows.map(r => r.id));
    const clean = {};
    for (const [k, d] of Object.entries(b.decisions || {})) {
      if (!ids.has(k) || !d || typeof d !== 'object') continue;
      const out = {};
      if (typeof d.include === 'boolean') out.include = d.include;
      if (Array.isArray(d.ids)) out.ids = d.ids.map(String).filter(x => /^[A-Z0-9_]{2,60}$/.test(x)).slice(0, 40);
      if (['BLOCK', 'CAUTION', 'ALLOW', 'ISOLATE', 'DECRYPT', 'DO_NOT_DECRYPT'].includes(d.action)) out.action = d.action;
      clean[k] = out;
    }
    m.decisions = clean;
    saveToPov(v2(req.session));
    res.json({ ok: true, preview: preview(m, v2(req.session).prefix || 'ZTP') });
  });
  app.delete('/api/v2/migrate', requireAuth, (req, res) => {
    const st = v2(req.session);
    if (st.povId) { try { fs.rmSync(povFile(st.povId), { force: true }); } catch (e) { /* ignore */ } }
    st.migration = null;
    res.json({ ok: true });
  });
  // the Zscaler categories a row can be re-pointed to in the review
  app.get('/api/v2/migrate/zia-categories', requireAuth, async (req, res) => {
    try { res.json(list(await req.session.client.apiCall('GET', '/api/v1/urlCategories/lite')).filter(c => !c.customCategory).map(c => ({ id: c.id, name: c.configuredName || require('./migrate/catalog').name(c.id) }))); }
    catch (e) { res.json(Object.entries(require('./migrate/catalog').ZIA).map(([id, name]) => ({ id, name }))); }
  });
}
function preview(m, prefix) {
  const b = mig.build(m.model, m.rows, m.decisions || {}, { prefix });
  return { customCategories: b.customCategories.map(c => ({ name: c.name, urls: c.urls.length + (c.ipRanges || []).length })), urlFiltering: b.urlFiltering.map(r => ({ name: r.name, action: r.action, categories: r.urlCategories.length })),
    sslInspection: b.sslInspection.map(r => ({ name: r.name, action: r.action, categories: r.urlCategories.length })), firewallFiltering: b.firewallFiltering.map(r => ({ name: r.name, action: r.action })), notes: b.notes };
}

module.exports = { register, migrationFor, current };
