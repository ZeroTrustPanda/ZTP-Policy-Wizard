/**
 * Policy Wizard 2.0 routes. Mounted from server/index.js with the app's requireAuth.
 * GLB-03 is enforced here: every apply needs the planId of a dry run of the identical input.
 */
const crypto = require('crypto');
const COPY = require('./copy');
const { SCOPE_ITEMS, EXCLUSIVE_GROUPS, normalizeScope, detectLicensing, scopeWarnings } = require('./scope');
const fw = require('./frameworks');
const areas = require('./zia-areas');
const { runZia, isOurs } = require('./zia-engine');
const shadow = require('./shadow');
const { parseBulkCsv, validateBulkApps, ZPAClient, runZpa, validateZpaInput, APP_SEGMENT_DEFAULTS, SAN_JOSE, POLICY_DEFAULTS, listZpaObjects, deleteZpaObjects, DELETE_ORDER } = require('./zpa');
const { buildReport } = require('./report');
const { LIST_KEYS, LIST_LABELS, validateProfileLists } = require('./validate');
const { resolveForTenant } = require('../tenant-resolve');
const snapshots = require('./snapshots');

const PREFIX_RE = /^[A-Za-z0-9_-]{1,20}$/;
const stable = (v) => JSON.stringify(v, (k, x) => (k === 'generatedAt' || k === 'catalog' ? undefined : x));
const hash = (v) => crypto.createHash('sha256').update(stable(v)).digest('hex').slice(0, 24);

function v2(session) {
  if (!session.v2) session.v2 = { plans: {}, runs: { zia: [], zcc: [], zpa: [] }, licensing: null };
  return session.v2;
}
function rememberPlan(session, kind, input, tenant) {
  const id = `${kind}-${hash(input)}`;
  v2(session).plans[id] = tenant ? { at: Date.now(), tenant } : Date.now();
  return id;
}
function checkPlan(session, kind, input, planId) {
  const id = `${kind}-${hash(input)}`;
  const p = v2(session).plans[id];
  const t = p && typeof p === 'object' ? p.at : p;
  if (!planId || planId !== id || !t) return 'Run the dry run first. Changes are only applied after you have reviewed a dry run of exactly these settings.';
  if (Date.now() - t > 60 * 60 * 1000) return 'The dry run is more than an hour old. Run it again before applying.';
  return null;
}
/**
 * v2.8: the plan also covers the tenant. The dry run records what it saw (every object list it read: ids, order, state,
 * modified time) and the actions it planned. Before applying, the run is planned again; if the tenant or the plan changed in
 * between (another admin edited a rule, a rule was added above), nothing is written and the differences are listed.
 */
const LIST_NAMES = { '/api/v1/urlFilteringRules': 'URL Filtering rules', '/api/v1/firewallFilteringRules': 'Cloud Firewall rules', '/api/v1/sslInspectionRules': 'SSL Inspection rules',
  '/api/v1/firewallDnsRules': 'DNS rules', '/api/v1/fileTypeRules': 'File Type Control rules', '/api/v1/sandboxRules': 'Sandbox rules', '/api/v1/webDlpRules': 'web DLP rules',
  '/api/v1/endPointDlpRules': 'Endpoint DLP rules', '/api/v1/dlpEngines': 'DLP engines', '/api/v1/dlpDictionaries': 'DLP dictionaries', '/api/v1/casbDlpRules': 'SaaS DLP rules', '/api/v1/emailDlpRules': 'Email DLP rules' };
/** v2.8: how many ZIA writes the apply makes, against the hourly API budget. */
function writeForecast(client, ledger) {
  const writes = (ledger || []).filter(e => e.action === 'CREATE' || e.action === 'UPDATE' || e.action === 'DELETE').length;
  const heavy = (ledger || []).filter(e => (e.action === 'CREATE' || e.action === 'UPDATE') && /Cloud App Control|Endpoint DLP/.test(e.category)).length + (writes ? 1 : 0);
  const b = typeof client.writeBudget === 'function' ? client.writeBudget() : null;
  const total = writes + (writes ? 1 : 0) + (ledger || []).filter(e => e.action === 'UPDATE').length;   // + activation + a re-read per update
  return { writes: writes + (writes ? 1 : 0), heavy, seconds: Math.ceil(total * 1.2), budget: b,
    fits: !b || (b.remaining >= writes + 1 && b.heavyRemaining >= heavy),
    text: !writes ? 'Nothing to write.' : `About ${writes + 1} changes to ZIA (including activation), roughly ${Math.max(1, Math.round(total * 1.2 / 60))} minute(s) at the API's pace.${b ? ` ${b.remaining} of about ${b.hourly} changes an hour left for this API client.` : ''}` };
}
/** v2.8: what the API could not write, as steps to finish in the portal (also shown in the POV report). */
function manualSteps(template, run) {
  const out = [];
  for (const e of (run.ledger || []).filter(x => x.action === 'SKIPPED' && x.error)) out.push({ area: e.category, step: `${e.name}: ${e.error}` });
  const P = (template && template.policies) || {};
  if ((P.urlFiltering || []).some(r => r.action === 'ISOLATE')) out.push({ area: 'Browser Isolation', step: 'Smart Browser Isolation (the one-click isolation of risky sites) cannot be switched on through the API; turn it on in Policy › Smart Browser Isolation if the POV shows it.' });
  if (P.sslInspection) out.push({ area: 'SSL Inspection', step: 'Install the tenant\'s root (or your intermediate) certificate on test machines that are not managed by Client Connector, so inspected sites do not show certificate errors.' });
  return out;
}
function tenantSignature(run) {
  return { lists: run.fingerprint || {}, actions: (run.ledger || []).map(e => `${e.category}|${e.name}|${e.action}|${(e.changes || []).join(',')}`) };
}
function tenantChanges(before, after) {
  const out = [];
  for (const k of new Set([...Object.keys(before.lists || {}), ...Object.keys(after.lists || {})])) {
    const a = new Map((before.lists[k] || []).map(x => [String(x[0]), JSON.stringify(x)]));
    const b = new Map((after.lists[k] || []).map(x => [String(x[0]), JSON.stringify(x)]));
    let added = 0, removed = 0, edited = 0;
    for (const [id, v] of b) { if (!a.has(id)) added++; else if (a.get(id) !== v) edited++; }
    for (const id of a.keys()) if (!b.has(id)) removed++;
    if (added || removed || edited) {
      const label = LIST_NAMES[k] || (k.startsWith('/api/v1/webApplicationRules/') ? `Cloud App Control rules (${k.split('/').pop()})` : k.replace('/api/v1/', ''));
      out.push(`${label}: ${[added && `${added} added`, edited && `${edited} edited or moved`, removed && `${removed} removed`].filter(Boolean).join(', ')}`);
    }
  }
  const pa = new Set(before.actions || []), pb = new Set(after.actions || []);
  const newActs = [...pb].filter(x => !pa.has(x)).map(x => x.split('|').slice(0, 3).join(' '));
  if (newActs.length) out.push(`Planned changes now differ: ${newActs.slice(0, 5).join('; ')}${newActs.length > 5 ? '…' : ''}`);
  return out;
}

function registerV2Routes(app, requireAuth) {
  // v2.4: Active POVs (registered first so its change hook sees every later route)
  require('./routes24').register(app, requireAuth, { v2 });
  // Everything the 2.0 UI needs that does not depend on the tenant (copy is editable in one place: copy.js)
  app.get('/api/v2/meta', (req, res) => {
    res.json({
      copy: COPY, scopeItems: SCOPE_ITEMS, exclusiveGroups: EXCLUSIVE_GROUPS, baselines: fw.listBaselines(),
      aiPromptApps: areas.AI_PROMPT_APPS, sandboxGroups: areas.SANDBOX_ADVANCED_GROUPS.map(g => ({ key: g.key, label: g.label, tier: g.tier })),
      zpaDefaults: APP_SEGMENT_DEFAULTS, zpaLocation: SAN_JOSE, zccListKeys: LIST_KEYS, zccListLabels: LIST_LABELS,
      zpaDeleteOrder: DELETE_ORDER
    });
  });

  // GLB-08: licensing and the Endpoint DLP prerequisite
  app.get('/api/v2/licensing', requireAuth, async (req, res) => {
    try {
      const lic = await detectLicensing({ client: req.session.client, zccClient: req.session.zccClient });
      v2(req.session).licensing = lic;
      res.json(lic);
    } catch (e) { res.status(502).json({ error: e.message }); }
  });

  // Global prefix (GLB-02): kept on the session so every product uses the same one
  app.post('/api/v2/prefix', requireAuth, (req, res) => {
    const p = String((req.body || {}).prefix || '').trim();
    if (!PREFIX_RE.test(p)) return res.status(400).json({ error: 'Prefix must be 1–20 letters, numbers, hyphens or underscores.' });
    v2(req.session).prefix = p;
    res.json({ prefix: p });
  });

  // ---------- ZIA ----------
  function genInput(body, session) {
    const b = body || {};
    const prefix = String(b.prefix || v2(session).prefix || '').trim();
    if (!PREFIX_RE.test(prefix)) throw Object.assign(new Error('Set a global prefix first (1–20 letters, numbers, hyphens or underscores).'), { status: 400 });
    if (!b.baseline) throw Object.assign(new Error('Choose a baseline framework.'), { status: 400 });
    return { baseline: b.baseline, scope: normalizeScope(b.scope), prefix, disabledRules: b.disabledRules || {}, actionSettings: b.actionSettings || { policy: {}, rules: {} },
      settingOverrides: b.settingOverrides || {}, appActions: (b.appActions && typeof b.appActions === 'object' && !Array.isArray(b.appActions)) ? b.appActions : {}, cbiProfile: b.cbiProfile || null, sslCertificate: b.sslCertificate || null,
      editions: ((v2(session).licensing || {}).editions) || null,
      migration: b.migration ? require('./routes212').migrationFor(session, b.migration, prefix) : null,
      useDefaultRules: !!b.useDefaultRules };
  }

  app.post('/api/v2/zia/generate', requireAuth, (req, res) => {
    try { res.json(fw.generate(genInput(req.body, req.session))); }
    catch (e) { res.status(e.status || 500).json({ error: e.message }); }
  });

  app.post('/api/v2/zia/plan', requireAuth, async (req, res) => {
    const { client, logger } = req.session;
    try {
      let lic = v2(req.session).licensing;
      if (!lic) { lic = await detectLicensing({ client, zccClient: req.session.zccClient }).catch(() => null); v2(req.session).licensing = lic; }
      const input = genInput(req.body, req.session);
      const template = fw.generate(input);
      const resolved = await resolveForTenant(client, template, { cbiProfile: input.cbiProfile, useDefaultRules: input.useDefaultRules });
      const run = await runZia(client, resolved.template, { dryRun: true, logger, cleanup: {} });
      const planId = rememberPlan(req.session, 'zia', input, tenantSignature(run));
      const shadows = shadow.analyze(run.planned, run.lists, (o) => isOurs(o, input.prefix));
      const forecast = writeForecast(client, run.ledger);
      v2(req.session).lastShadow = { at: new Date().toISOString(), ...shadows };
      logger.log('V2_ZIA_DRY_RUN', { baseline: input.baseline, scope: input.scope, counts: countActions(run.ledger), shadowed: shadows.findings.length });
      res.json({
        planId, ledger: run.ledger, counts: countActions(run.ledger), shadow: shadows, forecast, manualSteps: manualSteps(resolved.template, run),
        warnings: [...scopeWarnings(input.scope, lic).map(w => w.text), ...resolved.warnings, ...run.warnings, ...template.generationNotes],
        errors: resolved.errors, resolved: resolved.info, template: resolved.template
      });
    } catch (e) { res.status(e.status || 502).json({ error: e.message }); }
  });

  app.post('/api/v2/zia/apply', requireAuth, async (req, res) => {
    const { client, logger } = req.session;
    try {
      const input = genInput(req.body, req.session);
      const bad = checkPlan(req.session, 'zia', input, req.body.planId);
      if (bad) return res.status(409).json({ error: bad });
      const template = fw.generate(input);
      const resolved = await resolveForTenant(client, template, { cbiProfile: input.cbiProfile, useDefaultRules: input.useDefaultRules });
      // v2.8: plan again and compare with the reviewed dry run; any change on the tenant in between stops the apply
      const stored = v2(req.session).plans[req.body.planId];
      if (stored && typeof stored === 'object' && stored.tenant) {
        const again = await runZia(client, JSON.parse(JSON.stringify(resolved.template)), { dryRun: true, cleanup: {} });
        const changed = tenantChanges(stored.tenant, tenantSignature(again));
        if (changed.length) {
          logger.log('V2_ZIA_APPLY_STOPPED', { reason: 'tenant changed since the dry run', changed });
          return res.status(409).json({ error: 'The tenant changed since your dry run, so nothing was applied. Run the dry run again and review it.', changed });
        }
      }
      // v2.9: leftovers the person chose to keep (a list of "category|name"). Keeping only takes deletions out of the reviewed plan.
      const keep = (Array.isArray(req.body.keepLeftovers) ? req.body.keepLeftovers : []).filter(x => typeof x === 'string' && x.length < 300).slice(0, 2000);
      const run = await runZia(client, resolved.template, { dryRun: false, logger, cleanup: { keep } });   // GLB-04: activates when anything was written
      const lic = v2(req.session).licensing;
      const warnings = [...scopeWarnings(input.scope, lic).map(w => w.text), ...resolved.warnings, ...run.warnings];
      const snapshot = snapshots.save({ product: 'zia', prefix: input.prefix || v2(req.session).prefix, undo: run.undo, tenant: client.vanityDomain || client.baseUrl });
      const steps = manualSteps(resolved.template, run);
      // v2.8: read the tenant again and confirm every object matches the plan (after zs-config's post-push consistency check)
      let verify = null;
      if (run.ledger.some(e => e.action === 'CREATE' || e.action === 'UPDATE')) {
        try {
          const check = await runZia(client, JSON.parse(JSON.stringify(resolved.template)), { dryRun: true, cleanup: { keep } });
          const wrote = new Set(run.ledger.filter(e => e.action === 'CREATE' || e.action === 'UPDATE').map(e => `${e.category}|${e.name}`));
          const differ = check.ledger.filter(e => wrote.has(`${e.category}|${e.name}`) && e.action !== 'NO_CHANGE')
            .map(e => ({ category: e.category, name: e.name, why: e.action === 'CREATE' ? 'not found after the apply' : `differs: ${(e.changes || []).join(', ')}` }));
          verify = { checked: wrote.size, differ, text: differ.length ? `Checked after apply: ${differ.length} of ${wrote.size} changed object(s) do not match the plan.` : `Checked after apply: all ${wrote.size} changed object(s) match the plan.` };
        } catch (e) { verify = { checked: 0, differ: [], text: `Could not read the tenant back after the apply: ${e.message}` }; }
      }
      v2(req.session).runs.zia.push({ at: new Date().toISOString(), template: resolved.template, ledger: run.ledger, warnings, activated: run.activated, snapshot, manualSteps: steps, verify });
      logger.log('V2_ZIA_APPLY', { baseline: input.baseline, counts: countActions(run.ledger), activated: run.activated });
      res.json({ ledger: run.ledger, counts: countActions(run.ledger), warnings, activated: run.activated, snapshot, manualSteps: steps, verify });
    } catch (e) { res.status(e.status || 502).json({ error: e.message }); }
  });

  // ---------- ZCC run log (the existing Mobile Admin routes call this after each apply) ----------
  app.locals.recordZccRun = (session, entry) => { v2(session).runs.zcc.push({ at: new Date().toISOString(), ...entry }); };
  app.locals.rememberPlan = rememberPlan;
  app.locals.checkPlan = checkPlan;

  // ZCC-03: predefined IP-based app bypasses, live from the tenant
  app.get('/api/v2/zcc/bypass-apps', requireAuth, async (req, res) => {
    try {
      const r = await req.session.zccClient.apiCall('GET', '/zcc/papi/public/v1/predefined-ip-based-apps');
      const items = (r && (r.appServiceContracts || r.list)) || (Array.isArray(r) ? r : []);
      res.json(items.map(a => ({ id: a.id, name: a.appName || a.name, active: a.active !== false })));
    } catch (e) { res.status(502).json({ error: e.message }); }
  });
  // ZCC-07: current list values of the template the user picked (shown as defaults; "None" when empty)
  app.post('/api/v2/zcc/list-defaults/:platform', requireAuth, (req, res) => {
    try {
      const { buildAppProfileBody, readProfileLists } = require('../zcc-templates');
      const b = req.body || {};
      const { body } = buildAppProfileBody({ platform: req.params.platform, name: 'preview', ruleOrder: 1, templateId: b.templateId || 'BEST_PRACTICE', enabledSettings: b.enabledSettings || null });
      res.json(readProfileLists(body));
    } catch (e) { res.status(400).json({ error: e.message }); }
  });
  app.post('/api/v2/zcc/validate-lists', (req, res) => res.json({ errors: validateProfileLists((req.body || {}).lists) }));

  // ---------- ZPA ----------
  const zpaOf = (session) => { if (!session.zpaClient) session.zpaClient = new ZPAClient(session.client, session.zccClient); return session.zpaClient; };

  app.get('/api/v2/zpa/context', requireAuth, async (req, res) => {
    try {
      const zpa = zpaOf(req.session);
      const groups = await zpa.listAll('/appConnectorGroup');
      let certificates = [], praPortals = [];
      try { certificates = (await zpa.listAll('/certificate')).map(c => ({ id: String(c.id), name: c.name, cn: c.cName || c.cname || '', san: c.san || [], validTo: Number(c.validToInEpochSec) || null })); } catch (e) { /* optional */ }
      try { praPortals = (await zpa.listAll('/praPortal')).map(x => ({ id: String(x.id), name: x.name, domain: x.domain })); } catch (e) { /* optional */ }
      res.json({ connectorGroups: groups.map(g => ({ id: String(g.id), name: g.name, location: g.location })), certificates, praPortals, defaults: APP_SEGMENT_DEFAULTS, location: SAN_JOSE });
    } catch (e) { res.status(502).json({ error: e.message }); }
  });
  function zpaInput(body, session) {
    const b = body || {};
    const prefix = String(b.prefix || v2(session).prefix || '').trim();
    if (!PREFIX_RE.test(prefix)) throw Object.assign(new Error('Set a global prefix first.'), { status: 400 });
    return { prefix, domains: b.domains || '', tcpPorts: b.tcpPorts ?? '1-52, 54-65535', udpPorts: b.udpPorts ?? '1-52, 54-65535',
      settings: { ...APP_SEGMENT_DEFAULTS, ...(b.settings || {}) }, connectorGroupId: b.connectorGroupId || null, connectorLocation: b.connectorLocation ? require('./zpa').connectorLocation(b.connectorLocation) && b.connectorLocation : null, descriptions: b.descriptions || {},
      policies: { ...POLICY_DEFAULTS, ...(b.policies && typeof b.policies === 'object' ? { access: b.policies.access !== false, timeout: b.policies.timeout !== false, inspection: b.policies.inspection !== false, isolation: b.policies.isolation !== false } : {}) },
      isolationProfile: b.isolationProfile && typeof b.isolationProfile === 'object' ? {
        enabled: b.isolationProfile.enabled !== false,
        copyPaste: ['none', 'all', 'upstream', 'downstream'].includes(b.isolationProfile.copyPaste) ? b.isolationProfile.copyPaste : 'none',
        uploadDownload: ['none', 'all', 'upstream'].includes(b.isolationProfile.uploadDownload) ? b.isolationProfile.uploadDownload : 'none',
        allowPrinting: !!b.isolationProfile.allowPrinting, watermark: b.isolationProfile.watermark !== false,
        watermarkMessage: String(b.isolationProfile.watermarkMessage || 'Zscaler POV').replace(/[<>]/g, '').slice(0, 64) } : null,
      browserAccess: { domain: String((b.browserAccess || {}).domain || '').trim().slice(0, 253), port: String((b.browserAccess || {}).port || '443').trim(), certificateId: (b.browserAccess || {}).certificateId ? String(b.browserAccess.certificateId) : null, protocol: (b.browserAccess || {}).protocol === 'HTTP' ? 'HTTP' : 'HTTPS' },
      pra: { rdpHost: String((b.pra || {}).rdpHost || '').trim().slice(0, 253), sshHost: String((b.pra || {}).sshHost || '').trim().slice(0, 253), portalId: (b.pra || {}).portalId ? String(b.pra.portalId) : null },
      apps: Array.isArray(b.apps) ? b.apps.slice(0, 500).map(a => ({ name: String(a.name || ''), destinations: Array.isArray(a.destinations) ? a.destinations.map(String) : String(a.destinations || ''),
        tcpPorts: String(a.tcpPorts || ''), udpPorts: String(a.udpPorts || ''), row: a.row, settings: a.settings && typeof a.settings === 'object' ? a.settings : {} })) : null };
  }
  // ZPA bulk upload: parse a CSV (Application Name, Destinations, Ports) into applications and validate them
  app.post('/api/v2/zpa/parse-csv', requireAuth, (req, res) => {
    const text = String((req.body || {}).text || '');
    if (text.length > 2_000_000) return res.status(413).json({ error: 'The file is too large (2 MB limit).' });
    const parsed = parseBulkCsv(text);
    const v = validateBulkApps(parsed.apps);
    res.json({ apps: parsed.apps, errors: [...parsed.errors, ...v.errors] });
  });
  app.post('/api/v2/zpa/validate', (req, res) => { const v = validateZpaInput(req.body || {}); res.json({ errors: v.errors }); });
  app.post('/api/v2/zpa/plan', requireAuth, async (req, res) => {
    try {
      const input = zpaInput(req.body, req.session);
      const run = await runZpa(zpaOf(req.session), input, { dryRun: true, logger: req.session.logger });
      if (run.errors.length) return res.status(400).json({ error: run.errors.join(' '), errors: run.errors });
      res.json({ planId: rememberPlan(req.session, 'zpa', input), ledger: run.ledger, counts: countActions(run.ledger), warnings: run.warnings, names: run.names, followUps: run.followUps });
    } catch (e) { res.status(e.status || 502).json({ error: e.message }); }
  });
  app.post('/api/v2/zpa/apply', requireAuth, async (req, res) => {
    try {
      const input = zpaInput(req.body, req.session);
      const bad = checkPlan(req.session, 'zpa', input, req.body.planId);
      if (bad) return res.status(409).json({ error: bad });
      const run = await runZpa(zpaOf(req.session), input, { dryRun: false, logger: req.session.logger });
      const snapshot = snapshots.save({ product: 'zpa', prefix: input.prefix, undo: run.undo, tenant: req.session.client.vanityDomain || req.session.client.baseUrl });
      v2(req.session).runs.zpa.push({ at: new Date().toISOString(), ledger: run.ledger, warnings: run.warnings, secrets: run.secrets, names: run.names, followUps: run.followUps, input, snapshot });
      req.session.logger.log('V2_ZPA_APPLY', { counts: countActions(run.ledger), provisioningKey: run.secrets.provisioningKey ? '<redacted>' : 'not available' });
      // ZPA-04: the key goes to the browser once, for the masked reveal/copy field and the report
      res.json({ ledger: run.ledger, counts: countActions(run.ledger), warnings: run.warnings, names: run.names, followUps: run.followUps, snapshot,
        provisioningKey: run.secrets.provisioningKey || null });
    } catch (e) { res.status(e.status || 502).json({ error: e.message }); }
  });

  // ---------- Bulk managers (BRM) ----------
  app.get('/api/v2/zpa/objects', requireAuth, async (req, res) => {
    try { res.json(await listZpaObjects(zpaOf(req.session), String(req.query.prefix || ''))); }
    catch (e) { res.status(502).json({ error: e.message }); }
  });
  app.post('/api/v2/zpa/delete', requireAuth, async (req, res) => {
    try {
      const prefix = v2(req.session).prefix;
      if (!prefix) return res.status(400).json({ error: 'Set the global prefix first. The bulk manager only deletes objects named with it.' });
      // Never trust names from the browser: delete only objects that exist now and are named "<prefix>-…" (BRM-03)
      const current = (await listZpaObjects(zpaOf(req.session), prefix)).filter(o => !o.error);
      const allowed = new Map(current.map(o => [`${o.kind}:${o.id}`, o]));
      const asked = ((req.body || {}).items || []).map(i => `${i.kind}:${String(i.id)}`);
      const refused = asked.filter(k => !allowed.has(k));
      if (refused.length) return res.status(400).json({ error: `Only objects named "${prefix}-…" can be deleted here. Not allowed: ${refused.length} item(s).` });
      const items = asked.map(k => { const o = allowed.get(k); return { kind: o.kind, id: o.id, name: o.name }; });
      if (!items.length) return res.status(400).json({ error: 'Select at least one object.' });
      if (req.body.dryRun) { const r = await deleteZpaObjects(zpaOf(req.session), items, { dryRun: true, prefix }); return res.json({ planId: rememberPlan(req.session, 'zpa-del', items), ...r }); }
      const bad = checkPlan(req.session, 'zpa-del', items, req.body.planId);
      if (bad) return res.status(409).json({ error: bad });
      res.json(await deleteZpaObjects(zpaOf(req.session), items, { dryRun: false, logger: req.session.logger, prefix }));
    } catch (e) { res.status(502).json({ error: e.message }); }
  });

  // v2.12: Bulk Rule Manager for Private Access, Digital Experience and Client Connector (every object, like ZIA's)
  const bulk = require('./bulk');
  const bulkCtx = (req) => ({ zpa: zpaOf(req.session), zdx: req.session.zdxClient, zcc: req.session.zccClient, prefix: v2(req.session).prefix || '', logger: req.session.logger });
  const bulkNeeds = (req, product) => (product === 'zdx' && !req.session.zdxClient ? 'ZDX needs a OneAPI sign-in.' : product === 'zcc' && !req.session.zccClient ? 'Client Connector needs a OneAPI sign-in.' : null);
  app.get('/api/v2/bulk/:product/objects', requireAuth, async (req, res) => {
    const why = bulkNeeds(req, req.params.product); if (why) return res.status(400).json({ error: why });
    try { res.json(await bulk.inventory(req.params.product, bulkCtx(req))); }
    catch (e) { res.status(e.status || 502).json({ error: e.zdxMessage || e.message, rateLimitedUntil: e.rateLimitedUntil }); }
  });
  app.post('/api/v2/bulk/:product/delete', requireAuth, async (req, res) => {
    const product = req.params.product, b = req.body || {};
    const why = bulkNeeds(req, product); if (why) return res.status(400).json({ error: why });
    try {
      const key = (b.items || []).map(i => `${i.kind}:${String(i.id)}`).sort();
      if (!b.dryRun) { const bad = checkPlan(req.session, `bulk-${product}`, { key, includeOthers: !!b.includeOthers }, b.planId); if (bad) return res.status(409).json({ error: bad }); }
      const r = await bulk.remove(product, bulkCtx(req), b.items || [], { dryRun: !!b.dryRun, includeOthers: !!b.includeOthers });
      if (b.dryRun) return res.json({ planId: rememberPlan(req.session, `bulk-${product}`, { key, includeOthers: !!b.includeOthers }), ...r });
      req.session.logger.log('BULK_DELETE', { product, count: r.items.length, others: r.others.length });
      res.json(r);
    } catch (e) { res.status(e.status || 502).json({ error: e.zdxMessage || e.message, others: e.others, rateLimitedUntil: e.rateLimitedUntil }); }
  });

  app.get('/api/v2/zdx/objects', requireAuth, async (req, res) => {
    const zdx = req.session.zdxClient;
    if (!zdx) return res.status(400).json({ error: 'ZDX needs a OneAPI sign-in.' });
    const filter = String(req.query.filter || '').toLowerCase();
    const SYSTEM_COLLECTIONS = /^(Unified Communication Collection|Predefined Apps Collection|Custom Apps Collection)$/;
    try {
      const out = [];
      for (const a of await zdx.listApps()) {
        if (a.type === 'PREDEFINED') continue;
        if (filter && !String(a.name).toLowerCase().includes(filter)) continue;
        let probes = [];
        try { probes = await zdx.listAppMonitors(a.id); } catch (e) { /* count unknown */ }
        out.push({ kind: 'app', id: String(a.id), name: a.name, detail: `${a.type} application · ${probes.length} probe(s)` });
      }
      for (const c of await zdx.listCollections()) {
        if (SYSTEM_COLLECTIONS.test(c.name)) continue;
        if (filter && !String(c.name).toLowerCase().includes(filter)) continue;
        out.push({ kind: 'collection', id: String(c.id), name: c.name, detail: 'Collection' });
      }
      res.json(out);
    } catch (e) { res.status(502).json({ error: e.zdxMessage || e.message }); }
  });
  app.post('/api/v2/zdx/delete', requireAuth, async (req, res) => {
    const zdx = req.session.zdxClient;
    if (!zdx) return res.status(400).json({ error: 'ZDX needs a OneAPI sign-in.' });
    // Re-read the tenant: only custom applications and non-system collections can be deleted
    const SYSTEM = /^(Unified Communication Collection|Predefined Apps Collection|Custom Apps Collection)$/;
    let apps = [], cols = [];
    try { apps = (await zdx.listApps()).filter(a => a.type !== 'PREDEFINED'); cols = (await zdx.listCollections()).filter(c => !SYSTEM.test(c.name)); }
    catch (e) { return res.status(502).json({ error: e.zdxMessage || e.message }); }
    const allowed = new Map([...apps.map(a => [`app:${a.id}`, { kind: 'app', id: String(a.id), name: a.name }]), ...cols.map(c => [`collection:${c.id}`, { kind: 'collection', id: String(c.id), name: c.name }])]);
    const asked = ((req.body || {}).items || []).map(i => `${i.kind}:${String(i.id)}`);
    if (asked.some(k => !allowed.has(k))) return res.status(400).json({ error: 'Only custom applications and collections that still exist can be deleted.' });
    const items = asked.map(k => allowed.get(k)).sort((a, b) => (a.kind === b.kind ? 0 : a.kind === 'app' ? -1 : 1));   // applications (and probes) first
    if (!items.length) return res.status(400).json({ error: 'Select at least one object.' });
    if (req.body.dryRun) return res.json({ planId: rememberPlan(req.session, 'zdx-del', items), results: items.map(i => ({ ...i, action: 'DELETE' })) });
    const bad = checkPlan(req.session, 'zdx-del', items, req.body.planId);
    if (bad) return res.status(409).json({ error: bad });
    const results = [];
    for (const it of items) {
      try {
        if (it.kind === 'app') {
          const mons = await zdx.listAppMonitors(it.id).catch(() => []);
          const isPath = (m) => /TRACE|PATH/i.test(String(m.type || ''));
          for (const m of mons.filter(isPath)) await zdx.deleteMonitor(it.id, m.id);
          for (const m of mons.filter(x => !isPath(x))) await zdx.deleteMonitor(it.id, m.id);
          await zdx.deleteApp(it.id);
        } else await zdx.deleteCollection(it.id);
        results.push({ ...it, action: 'DELETED' });
        req.session.logger.log('ZDX_APPLY', { action: 'BULK_DELETE', kind: it.kind, id: it.id, name: it.name });
      } catch (e) { results.push({ ...it, action: 'FAILED', error: e.zdxMessage || e.message }); }
    }
    res.json({ results });
  });

  // ---------- Report (§9) ----------
  const reportFor = (req) => {
    const s = v2(req.session);
    const lic = s.licensing;
    return buildReport({ runs: s.runs, prefix: s.prefix || '', tenant: req.session.client.vanityDomain || req.session.client.baseUrl,
      licensing: lic, endpointWarning: lic ? lic.endpointDlpEnabledInZcc !== true : true, includeSecrets: (req.body || {}).includeSecrets !== false,
      tests: require('./pov-tests').runbook(s.runs, s.testResults || {}), posture: s.posture || null, shadow: s.lastShadow || null, coverage: s.coverageSummary || null });
  };
  app.post('/api/v2/report', requireAuth, (req, res) => {
    const report = reportFor(req);
    req.session.logger.log('V2_REPORT', { containsSecret: report.containsSecret });
    res.json(report);
  });
  // v2.8: the same report as a Word document
  app.post('/api/v2/report/docx', requireAuth, (req, res) => {
    try {
      const report = reportFor(req);
      const docx = require('./docx');
      const doc = docx.fromMarkdown(report.markdown);
      const buf = docx.build({ ...doc, landscape: true });
      const name = `${(v2(req.session).prefix || 'pov').toLowerCase()}-pov-report.docx`;
      req.session.logger.log('V2_REPORT', { containsSecret: report.containsSecret, format: 'docx' });
      res.set({ 'Content-Type': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'Content-Disposition': `attachment; filename="${name}"` });
      res.send(buf);
    } catch (e) { res.status(500).json({ error: e.message }); }
  });
  require('./routes22').register(app, requireAuth, { v2, rememberPlan, checkPlan, zpaOf, countActions, runZia, runZpa });
  require('./routes25').register(app, requireAuth, { v2, rememberPlan, checkPlan, countActions });
  require('./routes29').register(app, requireAuth, { v2, rememberPlan, checkPlan, countActions });
  require('./routes210').register(app, requireAuth, { v2 });
  require('./routes212').register(app, { requireAuth });
  app.get('/api/v2/runs', requireAuth, (req, res) => {
    const s = v2(req.session);
    res.json({ prefix: s.prefix || null, zia: s.runs.zia.length, zcc: s.runs.zcc.length, zpa: s.runs.zpa.length });
  });
}

function countActions(ledger) {
  const c = {};
  for (const e of ledger || []) c[e.action] = (c[e.action] || 0) + 1;
  return c;
}

module.exports = { registerV2Routes, hash };
