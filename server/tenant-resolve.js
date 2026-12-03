/**
 * Match a policy set to the connected tenant before dry run / apply (v1.9.0). Never changes the tenant.
 *  - Isolation profile: URL Isolate rules and Sandbox "Quarantine & Isolate" use the profile chosen on the
 *    Customize step (or named in a framework file), else the tenant's default profile. Profiles can only be
 *    created in the Isolation portal; the ZIA API reads them.
 *  - Isolate rules also need browser types (user agents): copied from an Isolate rule the tenant already has.
 *  - Cloud Firewall: deprecated or unknown network applications are dropped (ZIA refuses them); a rule left
 *    with none is skipped, because a firewall rule with no applications would match all traffic.
 *  - URL categories the tenant doesn't have are left out (an unknown category fails the whole rule).
 * Returns { template, info, warnings, errors }.
 */
const list = (r) => (Array.isArray(r) ? r : (r && (r.list || r.items)) || []);
const ISOLATE_USER_AGENTS = ['OPERA', 'FIREFOX', 'MSIE', 'MSEDGE', 'CHROME', 'SAFARI', 'MSCHREDGE'];

async function resolveForTenant(client, templateIn, { cbiProfile = null, useDefaultRules = false } = {}) {
  const template = JSON.parse(JSON.stringify(templateIn));
  const warnings = [], errors = [];
  const info = { cbi: null, firewallApps: null };
  const policies = template.policies || {};

  // ---- URL categories: drop ones this tenant doesn't have (one unknown category fails the whole rule)
  const urlRules = policies.urlFiltering || [];
  if (urlRules.length) {
    let cats = null;
    try { cats = list(await client.getUrlCategories()); } catch (e) { /* send as written */ }
    if (cats && cats.length) {
      const known = new Set(cats.map(c => c.id));
      for (const c of (template.customCategories || [])) { known.add(c.id); if (c.name) known.add(c.name); }   // v2.12: imported custom categories are named
      for (const r of urlRules) if (r.customCategoryName) known.add(r.customCategoryName);
      known.add('ANY');
      policies.urlFiltering = urlRules.filter(r => {
        if (!Array.isArray(r.urlCategories)) return true;
        const gone = r.urlCategories.filter(c => !known.has(c));
        if (!gone.length) return true;
        r.urlCategories = r.urlCategories.filter(c => known.has(c));
        warnings.push(`${r.name}: categories not in this tenant, left out: ${gone.join(', ')}`);
        if (!r.urlCategories.length) { warnings.push(`${r.name}: no categories left — rule skipped.`); return false; }
        return true;
      });
      if (!policies.urlFiltering.length) delete policies.urlFiltering;
    }
  }

  // ---- v2.12 DNS Control: what Zscaler's predefined DNS rules already do is not created again. A wizard rule keeps only the
  //      DNS tunnel apps and categories that no enabled predefined Block rule covers; a rule with nothing left is dropped.
  if (Array.isArray(policies.dnsSecurity) && policies.dnsSecurity.length) {
    let dns = null;
    try { dns = list(await client.apiCall('GET', '/api/v1/firewallDnsRules')); } catch (e) { /* plan as written */ }
    if (dns) {
      const pre = dns.filter(r => r.predefined === true && !r.defaultRule && r.state !== 'DISABLED'
        && /^BLOCK/.test(String(r.action || '')) && !(r.srcIps || []).length && !(r.locations || []).length && !(r.groups || []).length && !(r.users || []).length && !(r.departments || []).length);
      const anyProto = (r) => !(r.protocols || []).length || (r.protocols || []).includes('ANY_RULE');
      const coveredApps = new Map(), coveredCats = new Map();
      for (const r of pre) {
        for (const a of r.applications || []) coveredApps.set(a, r.name);
        for (const c of [...(r.destIpCategories || []), ...(r.resCategories || [])]) coveredCats.set(`${anyProto(r) ? 'ANY' : (r.protocols || []).join('+')}:${c}`, r.name);
      }
      info.dnsPredefined = pre.map(r => r.name);
      const catCovered = (rule, c) => coveredCats.get(`ANY:${c}`) || (rule.protocols || []).map(p => coveredCats.get(`${p}:${c}`)).find(Boolean);
      policies.dnsSecurity = policies.dnsSecurity.filter(r => {
        const by = new Set();
        let had = 0, left = 0;
        if (Array.isArray(r.applications) && r.applications.length) {
          had += r.applications.length;
          const keep = r.applications.filter(a => { const n = coveredApps.get(a); if (n) by.add(n); return !n; });
          left += keep.length; r.applications = keep;
        }
        if (Array.isArray(r.destIpCategories) && r.destIpCategories.length) {
          had += r.destIpCategories.length;
          const keep = r.destIpCategories.filter(c => { const n = catCovered(r, c); if (n) by.add(n); return !n; });
          left += keep.length; r.destIpCategories = keep;
        }
        if (!by.size) return true;
        if (!left) { (info.dnsDropped = info.dnsDropped || []).push(r.name); warnings.push(`${r.name}: not created; Zscaler's predefined DNS rule${by.size > 1 ? 's' : ''} ${[...by].map(n => `"${n}"`).join(', ')} already ${by.size > 1 ? 'do' : 'does'} this.`); return false; }
        warnings.push(`${r.name}: ${had - left} of ${had} entries are already blocked by ${[...by].map(n => `"${n}"`).join(', ')}; only the other ${left} are in this rule.`);
        return true;
      });
      if (!policies.dnsSecurity.length) delete policies.dnsSecurity;
    }
  }

  // ---- Isolation profile
  const isoRules = (policies.urlFiltering || []).filter(r => r.action === 'ISOLATE');
  const sbIso = (policies.sandbox || []).filter(r => r.firstTimeOperation === 'QUARANTINE_ISOLATE');
  if (isoRules.length || sbIso.length) {
    let profiles = [];
    try { profiles = list(await client.getCbiProfiles()); }
    catch (e) { warnings.push(`Could not read Cloud Browser Isolation profiles (${e.message}).`); }
    const named = [...isoRules, ...sbIso].map(r => r.cbiProfile).find(p => p && (p.id || p.name));
    const want = (cbiProfile && (cbiProfile.id || cbiProfile.name)) ? cbiProfile : named || null;
    let chosen = null;
    if (want) chosen = profiles.find(p => String(p.id) === String(want.id)) || profiles.find(p => p.name === want.name) || null;
    if (!chosen && profiles.length) {
      chosen = profiles.find(p => p.defaultProfile) || profiles[0];
      warnings.push(want ? `Isolation profile "${want.name}" is not in this tenant — using "${chosen.name}".`
        : `No isolation profile chosen — using "${chosen.name}"${chosen.defaultProfile ? ' (the default profile)' : ''}.`);
    }
    info.cbi = { available: profiles.map(p => ({ id: p.id, name: p.name, url: p.url, defaultProfile: !!p.defaultProfile })) };
    if (chosen) {
      const cbi = { id: chosen.id, name: chosen.name, url: chosen.url, ...(chosen.profileSeq !== undefined ? { profileSeq: chosen.profileSeq } : {}) };
      for (const r of [...isoRules, ...sbIso]) r.cbiProfile = cbi;
      Object.assign(info.cbi, cbi, { defaultProfile: !!chosen.defaultProfile });
    } else {
      for (const r of isoRules.filter(r => r.isolateFallback && !r.userChoice)) { r.action = r.isolateFallback; r.effectiveAction = r.isolateFallback; warnings.push(`${r.name}: this tenant has no Cloud Browser Isolation profile, so the rule uses ${r.isolateFallback === 'CAUTION' ? 'Caution' : r.isolateFallback} instead of Isolate.`); }
      const stuck = isoRules.filter(r => r.action === 'ISOLATE');
      if (stuck.length) errors.push(`This tenant has no Cloud Browser Isolation profile, so ${stuck.map(r => r.name).join(', ')} cannot Isolate. Create a profile in the Isolation portal, or set those rules back to Block / Allow.`);
      for (const r of sbIso) { r.firstTimeOperation = 'QUARANTINE'; delete r.cbiProfile; warnings.push(`${r.name}: no isolation profile in this tenant — first-time action falls back to Quarantine.`); }
    }
    if (isoRules.length) {
      let agents = null;
      try {
        const existing = list(await client.getUrlFilteringRules()).find(r => r.action === 'ISOLATE' && Array.isArray(r.userAgentTypes) && r.userAgentTypes.length);
        if (existing) agents = existing.userAgentTypes.slice();
      } catch (e) { /* default list */ }
      for (const r of isoRules) if (!r.userAgentTypes || !r.userAgentTypes.length) r.userAgentTypes = agents || ISOLATE_USER_AGENTS.slice();
    }
  }

  // ---- Cloud Firewall network applications
  const fw = policies.firewallFiltering || [];
  if (fw.some(r => Array.isArray(r.nwApplications) && r.nwApplications.length)) {
    let apps = null;
    try { apps = list(await client.getNetworkApplications()); }
    catch (e) { warnings.push(`Could not read the tenant's network applications (${e.message}); firewall rules are sent as written.`); }
    if (apps && apps.length) {
      const ok = new Set(apps.filter(a => !a.deprecated).map(a => a.id));
      const dep = new Set(apps.filter(a => a.deprecated).map(a => a.id));
      info.firewallApps = { checked: apps.length, deprecated: dep.size };
      policies.firewallFiltering = fw.filter(r => {
        if (!Array.isArray(r.nwApplications) || !r.nwApplications.length) return true;
        const keep = r.nwApplications.filter(a => ok.has(a));
        const gone = r.nwApplications.filter(a => !ok.has(a));
        if (gone.length) warnings.push(`${r.name}: left out ${gone.map(a => `${a}${dep.has(a) ? ' (deprecated)' : ' (not in this tenant)'}`).join(', ')}`);
        r.nwApplications = keep;
        if (!keep.length) { warnings.push(`${r.name}: none of its network applications are usable in this tenant — rule skipped.`); return false; }
        return true;
      });
      if (!policies.firewallFiltering.length) delete policies.firewallFiltering;
    }
  }
  // Rules left out because the tenant already does what they do: the run records them as No change with the reason, so the
  // dry run, the ledger and the POV test runbook still show them.
  const COV_CATEGORY = { firewallFiltering: 'Cloud Firewall', sslInspection: 'SSL Inspection', sandbox: 'Cloud Sandbox', dnsSecurity: 'DNS Security' };
  function coveredBy(category, name, notes) {
    const note = notes.find(n => n.startsWith(name + ':'));
    (template.covered = template.covered || []).push({ category, name, note: note ? note.slice(name.length + 1).trim() : 'Already enforced by the tenant\'s own rules.' });
  }
  for (const n of (info.dnsDropped || [])) coveredBy('DNS Security', n, warnings);
  // ---- v2.12.1 Cloud Firewall, SSL Inspection, Cloud Sandbox: rules the tenant's predefined and default rules already enforce
  //      are not created again (see v2/rule-coverage.js). Each dropped or trimmed rule gets a note naming the tenant rule that does it.
  const cov = require('./v2/rule-coverage');
  for (const [key, path, fn] of [['firewallFiltering', '/api/v1/firewallFilteringRules', cov.firewall], ['sslInspection', '/api/v1/sslInspectionRules', cov.ssl], ['sandbox', '/api/v1/sandboxRules', cov.sandbox]]) {
    if (!Array.isArray(policies[key]) || !policies[key].length) continue;
    let tenantRules = null;
    try { tenantRules = list(await client.apiCall('GET', path)); } catch (e) { continue; }
    const notes = [];
    const res = fn(policies[key], tenantRules, notes, { useDefaultRules });
    if (res.offer && res.offer.length) (info.defaultRuleOffer = info.defaultRuleOffer || []).push(...res.offer);
    if (res.defaultUpdates && res.defaultUpdates.length) (template.defaultRuleUpdates = template.defaultRuleUpdates || []).push(...res.defaultUpdates);
    const kept = new Set(res.rules.map(r => r.name));
    for (const r of policies[key]) if (!kept.has(r.name)) coveredBy(COV_CATEGORY[key], r.name, notes);
    policies[key] = res.rules;
    info.coverage = info.coverage || {};
    info.coverage[key] = { ...res.summary, notes };
    warnings.push(...notes);
    if (!policies[key].length) delete policies[key];
  }
  return { template, info, warnings, errors };
}

module.exports = { resolveForTenant, ISOLATE_USER_AGENTS };
