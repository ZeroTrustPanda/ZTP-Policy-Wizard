/**
 * v2.12 vendor import: read a customer's existing web-security policy from the files their vendor exports, into one model.
 *
 *   Palo Alto (NGFW / Panorama)  Device > Setup > Operations > Export named configuration snapshot (running-config.xml)
 *   Fortinet FortiGate           System > Configuration > Backup (.conf, plain text; an encrypted backup cannot be read)
 *   Netskope                     REST API v2 /api/v2/policy/urllist and /api/v2/profiles/customcategories (JSON), and
 *                                Policies > Real-time Protection > Export (JSON)
 *   Cisco Secure Access          Policies API /policies/v2/rules, destination lists and their destinations (JSON), content
 *                                categories (JSON, to name category ids), do-not-decrypt lists; destination list CSV downloads
 *
 * The model (all vendors):
 *   lists:       [{ key, name, urls[], ips[], regex[], description }]            custom URL categories / URL lists
 *   profiles:    [{ key, name, used, cats: [{ cat, label, action }], lists: [{ list, action }] }]   category actions (URL filtering profiles)
 *   urlRules:    [{ key, name, order, action, enabled, cats[], lists[] }]      rule-level URL decisions
 *   sslRules:    [{ key, name, order, action: 'DECRYPT'|'DO_NOT_DECRYPT', enabled, cats[], lists[] }]
 *   fwRules:     [{ key, name, order, action: 'ALLOW'|'BLOCK', enabled, apps[], services: [{ name, tcp[], udp[] }], dest[], countries[], any }]
 *   appRules:    [{ key, name, action, apps[] }]                                cloud app decisions (reviewed by hand)
 *   cats are { id, label } in the vendor's own terms; actions are BLOCK, CAUTION, ALLOW (allow and monitor/alert), ISOLATE.
 *   warnings:    things found but not carried over, with the reason
 */
'use strict';

// ---------------- a small XML reader (PAN-OS exports: elements, attributes, text; no DTDs) ----------------
function parseXml(src) {
  const root = { tag: '#root', attrs: {}, children: [], text: '' };
  const stack = [root];
  const re = /<!--[\s\S]*?-->|<!\[CDATA\[([\s\S]*?)\]\]>|<\?[\s\S]*?\?>|<!DOCTYPE[\s\S]*?>|<\/\s*([^\s>]+)\s*>|<([^\s/>]+)((?:\s+[^\s=>/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'))?)*)\s*(\/?)>|([^<]+)/g;
  const ent = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (m, d) => String.fromCharCode(+d)).replace(/&amp;/g, '&');
  let m;
  while ((m = re.exec(src))) {
    const top = stack[stack.length - 1];
    if (m[1] !== undefined) { top.text += m[1]; continue; }
    if (m[2]) { if (stack.length > 1 && top.tag === m[2]) stack.pop(); else for (let i = stack.length - 1; i > 0; i--) if (stack[i].tag === m[2]) { stack.length = i; break; } continue; }
    if (m[3]) {
      const attrs = {};
      String(m[4] || '').replace(/([^\s=]+)\s*=\s*("([^"]*)"|'([^']*)')/g, (x, k, v, a, b) => { attrs[k] = ent(a !== undefined ? a : b); return ''; });
      const node = { tag: m[3], attrs, children: [], text: '' };
      top.children.push(node);
      if (!m[5]) stack.push(node);
      continue;
    }
    if (m[6] !== undefined && m[6].trim()) top.text += ent(m[6]);
  }
  return root;
}
const kids = (n, tag) => (n ? n.children.filter(c => c.tag === tag) : []);
const kid = (n, tag) => kids(n, tag)[0] || null;
const path = (n, ...tags) => tags.reduce((x, t) => kid(x, t), n);
const members = (n) => (n ? kids(n, 'member').map(m => m.text.trim()).filter(Boolean) : []);
const txt = (n) => (n ? n.text.trim() : '');
/** Every node with this tag anywhere below n (depth first). */
function findAll(n, tag, out = []) { for (const c of n.children) { if (c.tag === tag) out.push(c); findAll(c, tag, out); } return out; }

// ---------------- URL list helpers ----------------
const IPV4 = /^(\d{1,3})(\.\d{1,3}){3}(\/\d{1,2})?$/;
function sortEntries(list, entries, kind) {
  for (let raw of entries) {
    raw = String(raw || '').trim();
    if (!raw) continue;
    if (kind === 'regex' || /[\\^$()|[\]{}+?]/.test(raw)) { list.regex.push(raw); continue; }
    if (IPV4.test(raw)) { list.ips.push(raw); continue; }
    list.urls.push(raw);
  }
  return list;
}
const newList = (key, name, description) => ({ key, name: String(name || key), urls: [], ips: [], regex: [], description: description || '' });

// ---------------- Palo Alto ----------------
const PALO_ACT = { block: 'BLOCK', 'block-url': 'BLOCK', continue: 'CAUTION', override: 'CAUTION', alert: 'ALLOW', allow: 'ALLOW' };
function parsePalo(files, warnings) {
  const model = emptyModel('PALO_ALTO');
  for (const f of files) {
    if (!/<\s*(config|response|entry)\b/i.test(f.text.slice(0, 4000))) { warnings.push(`${f.name}: not a PAN-OS XML configuration; skipped.`); continue; }
    const root = parseXml(f.text);
    // custom URL categories (vsys, shared, device groups)
    for (const cc of findAll(root, 'custom-url-category')) for (const e of kids(cc, 'entry')) {
      const type = txt(kid(e, 'type'));
      const key = e.attrs.name;
      if (/category match/i.test(type)) {
        // a custom category made of predefined categories: carried as a group of categories
        model.groups.push({ key, name: key, cats: members(kid(e, 'list')) });
        continue;
      }
      if (model.lists.some(l => l.key === key)) continue;
      model.lists.push(sortEntries(newList(key, key, txt(kid(e, 'description'))), members(kid(e, 'list'))));
    }
    // external dynamic lists can't be read from the file
    for (const edl of findAll(root, 'external-list')) for (const e of kids(edl, 'entry')) warnings.push(`External dynamic list "${e.attrs.name}" is fetched by the firewall from a URL and is not in the export; add its entries to a custom category by hand.`);
    // URL filtering profiles
    for (const uf of findAll(root, 'url-filtering')) for (const e of kids(uf, 'entry')) {
      if (!kids(e, 'block').length && !kids(e, 'alert').length && !kids(e, 'allow').length && !kids(e, 'continue').length && !kids(e, 'override').length) continue;   // a rule's profile reference, not a profile
      const p = { key: e.attrs.name, name: e.attrs.name, used: 0, cats: [], lists: [] };
      for (const [tag, act] of Object.entries(PALO_ACT)) for (const c of members(kid(e, tag))) {
        if (model.lists.some(l => l.key === c)) p.lists.push({ list: c, action: act });
        else p.cats.push({ cat: c, label: c, action: act });
      }
      if (!model.profiles.some(x => x.key === p.key)) model.profiles.push(p);
    }
    // address and service objects
    const addr = {}, svc = {};
    for (const a of findAll(root, 'address')) for (const e of kids(a, 'entry')) addr[e.attrs.name] = txt(kid(e, 'ip-netmask')) || txt(kid(e, 'ip-range')) || (txt(kid(e, 'fqdn')) ? `fqdn:${txt(kid(e, 'fqdn'))}` : '');
    for (const s of findAll(root, 'service')) for (const e of kids(s, 'entry')) {
      const tcp = txt(path(e, 'protocol', 'tcp', 'port')), udp = txt(path(e, 'protocol', 'udp', 'port'));
      if (tcp || udp) svc[e.attrs.name] = { name: e.attrs.name, tcp: tcp ? tcp.split(',') : [], udp: udp ? udp.split(',') : [] };
    }
    const groups = {};
    for (const g of findAll(root, 'address-group')) for (const e of kids(g, 'entry')) groups[e.attrs.name] = members(kid(e, 'static'));
    const expandAddr = (names) => names.flatMap(n => groups[n] ? groups[n].map(x => addr[x] || x) : [addr[n] || n]);
    // security rules (vsys rulebase, Panorama pre / post rulebase)
    let order = 0;
    for (const rb of [...findAll(root, 'pre-rulebase'), ...findAll(root, 'rulebase'), ...findAll(root, 'post-rulebase')]) {
      for (const r of kids(path(rb, 'security', 'rules'), 'entry')) {
        order++;
        const name = r.attrs.name, action = txt(kid(r, 'action')), enabled = txt(kid(r, 'disabled')) !== 'yes';
        const block = /deny|drop|reset/.test(action);
        const cats = members(kid(r, 'category')).filter(c => c !== 'any');
        const ufProf = members(path(r, 'profile-setting', 'profiles', 'url-filtering'));
        for (const p of ufProf) { const prof = model.profiles.find(x => x.key === p); if (prof && !block) prof.used++; }
        if (cats.length) {
          model.urlRules.push({ key: `rule:${name}`, name, order, action: block ? 'BLOCK' : 'ALLOW', enabled,
            cats: cats.filter(c => !model.lists.some(l => l.key === c)).map(c => ({ id: c, label: c })), lists: cats.filter(c => model.lists.some(l => l.key === c)) });
        }
        const apps = members(kid(r, 'application')).filter(a => a !== 'any');
        const services = members(kid(r, 'service')).filter(s => !/^(any|application-default|service-http|service-https)$/.test(s));
        const dst = expandAddr(members(kid(r, 'destination')).filter(d => d !== 'any'));
        const countries = dst.filter(d => /^[A-Z]{2}$/.test(d));
        if (!cats.length && (apps.length || services.length || dst.length)) {
          model.fwRules.push({ key: `fw:${name}`, name, order, action: block ? 'BLOCK' : 'ALLOW', enabled, apps,
            services: services.map(s => svc[s] || { name: s, tcp: /^\d/.test(s) ? [s] : [], udp: [] }),
            dest: dst.filter(d => !/^[A-Z]{2}$/.test(d) && !/^fqdn:/.test(d)), fqdn: dst.filter(d => /^fqdn:/.test(d)).map(d => d.slice(5)), countries });
        }
      }
      for (const r of kids(path(rb, 'decryption', 'rules'), 'entry')) {
        const name = r.attrs.name, action = txt(kid(r, 'action')), enabled = txt(kid(r, 'disabled')) !== 'yes';
        const cats = members(kid(r, 'category')).filter(c => c !== 'any');
        model.sslRules.push({ key: `ssl:${name}`, name, order: ++order, action: /no-decrypt/.test(action) ? 'DO_NOT_DECRYPT' : 'DECRYPT', enabled,
          cats: cats.filter(c => !model.lists.some(l => l.key === c)).map(c => ({ id: c, label: c })), lists: cats.filter(c => model.lists.some(l => l.key === c)) });
      }
    }
  }
  return model;
}

// ---------------- Fortinet ----------------
/** FortiOS backup → nested { 'config a b': { edits: { id: { set: {k: v}, sub: {...} } }, set: {} } } */
function parseFortiConf(text) {
  const root = { set: {}, sub: {}, edits: {} };
  const stack = [root];
  const words = (s) => (s.match(/"(?:[^"\\]|\\.)*"|\S+/g) || []).map(w => w.replace(/^"|"$/g, '').replace(/\\"/g, '"'));
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const top = stack[stack.length - 1];
    if (/^config\s+/.test(line)) { const k = line.slice(7).trim(); const n = top.sub[k] || (top.sub[k] = { set: {}, sub: {}, edits: {} }); stack.push(n); continue; }
    if (/^edit\s+/.test(line)) { const k = words(line.slice(5))[0]; const n = top.edits[k] || (top.edits[k] = { set: {}, sub: {}, edits: {} }); stack.push(n); continue; }
    if (line === 'next' || line === 'end') { if (stack.length > 1) stack.pop(); continue; }
    if (/^(set|append)\s+/.test(line)) { const w = words(line.replace(/^(set|append)\s+/, '')); const k = w.shift(); top.set[k] = line.startsWith('append') && top.set[k] ? [].concat(top.set[k], w) : (w.length > 1 ? w : w[0]); continue; }
    if (/^unset\s+/.test(line)) continue;
  }
  return root;
}
const FORTI_ACT = { block: 'BLOCK', warning: 'CAUTION', monitor: 'ALLOW', allow: 'ALLOW', authenticate: 'ALLOW', exempt: 'ALLOW', pass: 'ALLOW' };
const arr = (v) => (v === undefined ? [] : Array.isArray(v) ? v : [v]);
function findForti(node, key) {
  // `config` blocks can be nested under `config vdom / edit root`
  const out = [];
  (function walk(n) { for (const [k, v] of Object.entries(n.sub)) { if (k === key) out.push(v); walk(v); } for (const v of Object.values(n.edits)) walk(v); })(node);
  return out;
}
function parseForti(files, warnings) {
  const model = emptyModel('FORTINET');
  for (const f of files) {
    if (/^#?\s*FGBK|^#config-version=.*\n(?![\s\S]{0,400}config )/i.test(f.text.slice(0, 600)) && !/config /.test(f.text)) { warnings.push(`${f.name}: an encrypted FortiGate backup cannot be read. Back up again with encryption off.`); continue; }
    if (!/config\s+\w+/.test(f.text)) { warnings.push(`${f.name}: not a FortiGate configuration backup; skipped.`); continue; }
    const conf = parseFortiConf(f.text);
    // URL filter tables (custom URLs with their own actions)
    const tables = {};
    for (const uf of findForti(conf, 'webfilter urlfilter')) for (const [id, t] of Object.entries(uf.edits)) {
      const name = t.set.name || `urlfilter-${id}`;
      const byAct = {};
      for (const e of Object.values((t.sub.entries || { edits: {} }).edits)) {
        const act = FORTI_ACT[e.set.action || 'block'] || 'BLOCK';
        const key = `${name}:${act}`;
        if (!byAct[act]) { byAct[act] = newList(key, `${name} (${act.toLowerCase()})`, `FortiGate URL filter "${name}", ${e.set.action || 'block'} entries`); model.lists.push(byAct[act]); }
        const u = String(e.set.url || '');
        const kind = e.set.type === 'regex' ? 'regex' : 'simple';
        sortEntries(byAct[act], [e.set.type === 'wildcard' ? u.replace(/^\*\./, '.') : u], kind);
      }
      tables[id] = Object.entries(byAct).map(([act, l]) => ({ list: l.key, action: act }));
    }
    // web filter profiles
    for (const wp of findForti(conf, 'webfilter profile')) for (const [pname, p] of Object.entries(wp.edits)) {
      const prof = { key: pname, name: pname, used: 0, cats: [], lists: [] };
      const ftgd = p.sub['ftgd-wf'];
      for (const flt of Object.values(((ftgd && ftgd.sub.filters) || { edits: {} }).edits)) {
        const act = FORTI_ACT[flt.set.action || 'monitor'] || 'ALLOW';
        for (const c of arr(flt.set.category)) prof.cats.push({ cat: String(c), label: String(c), action: act });
      }
      const web = p.sub.web;
      const tid = web && web.set['urlfilter-table'];
      if (tid && tables[tid]) prof.lists.push(...tables[tid]);
      model.profiles.push(prof);
    }
    // wildcard FQDN objects (used by SSL exemptions)
    const wild = {};
    for (const w of findForti(conf, 'firewall wildcard-fqdn custom')) for (const [n, o] of Object.entries(w.edits)) wild[n] = o.set['wildcard-fqdn'];
    const addr = {};
    for (const a of findForti(conf, 'firewall address')) for (const [n, o] of Object.entries(a.edits)) {
      if (o.set.type === 'geography') addr[n] = { country: o.set.country };
      else if (o.set.type === 'fqdn') addr[n] = { fqdn: o.set.fqdn };
      else if (o.set.type === 'wildcard-fqdn') addr[n] = { fqdn: o.set['wildcard-fqdn'] };
      else if (o.set.subnet) { const [ip, mask] = arr(o.set.subnet); addr[n] = { ip: mask ? `${ip}/${maskBits(mask)}` : ip }; }
    }
    // SSL inspection exemptions
    for (const sp of findForti(conf, 'firewall ssl-ssh-profile')) for (const [pname, p] of Object.entries(sp.edits)) {
      const ex = p.sub['ssl-exempt'];
      if (!ex) continue;
      const cats = [], urls = [];
      for (const e of Object.values(ex.edits)) {
        if (e.set.type === 'fortiguard-category' || (!e.set.type && e.set['fortiguard-category'])) cats.push(...arr(e.set['fortiguard-category']).map(c => ({ id: String(c), label: String(c) })));
        else if (e.set.type === 'wildcard-fqdn') urls.push(...arr(e.set['wildcard-fqdn']).map(n => wild[n] || n));
        else if (e.set.type === 'address') urls.push(...arr(e.set.address).map(n => (addr[n] && (addr[n].fqdn || addr[n].ip)) || n));
      }
      if (!cats.length && !urls.length) continue;
      let lists = [];
      if (urls.length) { const l = sortEntries(newList(`ssl-exempt:${pname}`, `${pname} SSL exemptions`, `FortiGate SSL/SSH profile "${pname}" exemptions`), urls.map(u => String(u).replace(/^\*\./, '.'))); model.lists.push(l); lists = [l.key]; }
      model.sslRules.push({ key: `ssl:${pname}`, name: `${pname} exemptions`, order: model.sslRules.length + 1, action: 'DO_NOT_DECRYPT', enabled: true, cats, lists });
    }
    // custom services
    const svc = {};
    for (const s of findForti(conf, 'firewall service custom')) for (const [n, o] of Object.entries(s.edits)) {
      const ports = (v) => arr(v).flatMap(x => String(x).split(/\s+/)).map(x => x.split(':')[0]).filter(Boolean);
      svc[n] = { name: n, tcp: ports(o.set['tcp-portrange']), udp: ports(o.set['udp-portrange']) };
    }
    // firewall policies
    let order = 0;
    for (const pol of findForti(conf, 'firewall policy')) for (const [id, p] of Object.entries(pol.edits)) {
      order++;
      const name = p.set.name || `policy ${id}`, enabled = p.set.status !== 'disable';
      const block = p.set.action === 'deny';
      for (const wpName of arr(p.set['webfilter-profile'])) { const prof = model.profiles.find(x => x.key === wpName); if (prof && !block) prof.used++; }
      const dst = arr(p.set.dstaddr).filter(d => !/^all$/i.test(d)).map(d => addr[d] || { other: d });
      const services = arr(p.set.service).filter(s => !/^(ALL|HTTP|HTTPS|webproxy)$/i.test(s));
      if (!dst.length && !services.length) continue;
      model.fwRules.push({ key: `fw:${id}`, name, order, action: block ? 'BLOCK' : 'ALLOW', enabled, apps: [],
        services: services.map(s => svc[s] || { name: s, tcp: [], udp: [] }), dest: dst.filter(d => d.ip).map(d => d.ip), fqdn: dst.filter(d => d.fqdn).map(d => d.fqdn),
        countries: dst.filter(d => d.country).map(d => d.country), unresolved: dst.filter(d => d.other).map(d => d.other) });
    }
    if (findForti(conf, 'application list').length) warnings.push('FortiGate application control lists use FortiGuard application ids, which have no Zscaler equivalent by id; set the matching Cloud App Control actions in the Rules step.');
  }
  return model;
}
function maskBits(mask) { return String(mask).split('.').reduce((n, o) => n + ((+o).toString(2).match(/1/g) || []).length, 0); }

// ---------------- Netskope ----------------
const NS_ACT = (a) => { const s = String(a || '').toLowerCase(); return /block/.test(s) ? 'BLOCK' : /user alert|coach|warn/.test(s) ? 'CAUTION' : /isolat/.test(s) ? 'ISOLATE' : /allow|alert|bypass/.test(s) ? 'ALLOW' : null; };
const dataOf = (j) => (Array.isArray(j) ? j : Array.isArray(j && j.data) ? j.data : Array.isArray(j && j.result) ? j.result : j && j.data && Array.isArray(j.data.data) ? j.data.data : j && typeof j === 'object' && j.configurations ? null : null);
function parseNetskope(files, warnings) {
  const model = emptyModel('NETSKOPE');
  for (const f of files) {
    let j;
    try { j = JSON.parse(f.text); } catch (e) { if (/,/.test(f.text.split('\n')[0] || '')) { model.lists.push(...csvLists(f, warnings)); continue; } warnings.push(`${f.name}: not JSON or CSV; skipped.`); continue; }
    const conf = j && j.configurations;   // the Migrate2GSA-style complete backup
    const urlLists = conf ? conf.url_lists : null, cats = conf ? conf.custom_categories : null;
    const items = urlLists || cats || dataOf(j) || [];
    for (const it of conf ? [...(urlLists || []), ...(cats || [])] : items) {
      if (!it || typeof it !== 'object') continue;
      const d = it.data || it;
      if (Array.isArray(d.urls)) {   // URL list
        model.lists.push(sortEntries(newList(`list:${it.id || it.name}`, it.name, 'Netskope URL list'), d.urls, d.type === 'regex' ? 'regex' : 'simple'));
      } else if (d.inclusion || d.categories || d.exclusion) {   // custom category: URL lists plus predefined categories
        model.groups.push({ key: `cat:${it.id || it.name}`, name: it.name, cats: (d.categories || []).map(c => (c && (c.name || c.id)) || c),
          listRefs: (d.inclusion || []).map(x => `list:${(x && (x.id || x.name)) || x}`), excluded: (d.exclusion || []).map(x => `list:${(x && (x.id || x.name)) || x}`) });
      } else if (it.ruleName || it.rule_name || it.policyName || it.policy_name) {   // Real-time Protection export
        const name = it.ruleName || it.rule_name || it.policyName || it.policy_name;
        const act = NS_ACT(it.action || (it.actions && it.actions[0]));
        const enabled = !/disabled/i.test(String(it.status || 'Enabled'));
        const raw = [].concat(it.application || it.applications || it.category || it.categories || it.destination || []);
        const flat = raw.flatMap(x => (typeof x === 'string' ? x.split(/\s*,\s*/) : [x && (x.name || x.id)])).filter(Boolean);
        if (!act) { warnings.push(`Netskope rule "${name}": action "${it.action}" is not a block, alert or allow; left out.`); continue; }
        const catLike = flat.filter(x => !/^(any|all)$/i.test(x));
        if (/ssl|decrypt/i.test(String(it.policyType || it.type || ''))) { model.sslRules.push({ key: `ssl:${name}`, name, order: +(it.groupOrder || it.order || 0), action: /do not|bypass/i.test(String(it.action)) ? 'DO_NOT_DECRYPT' : 'DECRYPT', enabled, cats: catLike.map(c => ({ id: c, label: c })), lists: [] }); continue; }
        // category-looking names go to URL rules; app names (with a known app shape) go to the app list for review
        model.urlRules.push({ key: `rule:${name}`, name, order: +(it.groupOrder || it.order || 0), action: act, enabled, cats: catLike.map(c => ({ id: c, label: c })), lists: [], appsOrCats: true });
      }
    }
  }
  // resolve custom categories made of URL lists into one list each
  for (const g of model.groups.splice(0)) {
    const urls = g.listRefs.flatMap(k => (model.lists.find(l => l.key === k) || { urls: [] }).urls);
    const ips = g.listRefs.flatMap(k => (model.lists.find(l => l.key === k) || { ips: [] }).ips);
    if (urls.length || ips.length) model.lists.push({ ...newList(g.key, g.name, 'Netskope custom category'), urls, ips });
    if (g.cats.length) model.groups.push({ key: g.key, name: g.name, cats: g.cats });
    if (g.excluded.length) warnings.push(`Netskope custom category "${g.name}" excludes URL lists; Zscaler custom categories have no exclusions, so the exclusions were left out.`);
  }
  // RT rules that name a custom category use it as a list
  for (const r of model.urlRules) {
    const custom = r.cats.filter(c => model.lists.some(l => l.name === c.label));
    r.lists = custom.map(c => model.lists.find(l => l.name === c.label).key);
    r.cats = r.cats.filter(c => !custom.includes(c));
  }
  return model;
}
/** Destination list CSV downloads (Cisco and others): one column of domains or URLs; the file name names the list. */
function csvLists(f, warnings) {
  const rows = f.text.split(/\r?\n/).map(l => l.split(',').map(x => x.trim().replace(/^"|"$/g, ''))).filter(r => r.length && r[0]);
  if (!rows.length) return [];
  const head = rows[0].map(h => h.toLowerCase());
  const col = Math.max(0, head.findIndex(h => /destination|domain|url/.test(h)));
  const body = /destination|domain|url|type/.test(head.join(' ')) ? rows.slice(1) : rows;
  const typeCol = head.findIndex(h => h === 'type');
  const name = f.name.replace(/\.csv$/i, '');
  const l = newList(`csv:${name}`, name, 'Destination list (CSV)');
  sortEntries(l, body.map(r => r[col]).filter(Boolean), 'simple');
  if (typeCol >= 0 && body.some(r => /cidr|ipv6/i.test(r[typeCol] || ''))) warnings.push(`${f.name}: IPv6 entries are left out (Zscaler custom categories take IPv4).`);
  return [l];
}

// ---------------- Cisco Secure Access ----------------
const CISCO_ACT = (a) => { const s = String(a || '').toLowerCase(); return s === 'block' ? 'BLOCK' : s === 'warn' ? 'CAUTION' : s === 'isolate' ? 'ISOLATE' : s === 'allow' ? 'ALLOW' : null; };
function parseCisco(files, warnings) {
  const model = emptyModel('CISCO');
  const catNames = {}, listsById = {}, rules = [], dnd = [];
  for (const f of files) {
    let j;
    try { j = JSON.parse(f.text); } catch (e) { model.lists.push(...csvLists(f, warnings)); continue; }
    const items = Array.isArray(j) ? j : Array.isArray(j.data) ? j.data : Array.isArray(j.results) ? j.results : Array.isArray(j.rules) ? j.rules : [];
    for (const it of items) {
      if (!it || typeof it !== 'object') continue;
      if (it.ruleName !== undefined || it.ruleConditions) rules.push(it);
      else if (it.destination !== undefined && (it.type || it.comment !== undefined)) {   // destinations of one list: needs the list id
        const lid = String(it.destinationListId || j.destinationListId || f.name.replace(/\.json$/i, ''));
        (listsById[lid] = listsById[lid] || { id: lid, name: lid, entries: [] }).entries.push(it.destination);
      } else if (it.access !== undefined || it.isGlobal !== undefined || it.bundleTypeId !== undefined) {   // a destination list
        const lid = String(it.id);
        listsById[lid] = { ...(listsById[lid] || { entries: [] }), id: lid, name: it.name, access: it.access, entries: (listsById[lid] && listsById[lid].entries) || (it.destinations || []).map(d => d.destination || d) };
      } else if (it.name && it.id !== undefined && (it.type === 'content' || it.categoryType || it.legacyId !== undefined || /categor/i.test(f.name))) catNames[String(it.id)] = it.name;
      else if (it.name && (it.domains || it.destinations) && /decrypt/i.test(f.name + JSON.stringify(Object.keys(it)))) dnd.push(it);
    }
  }
  for (const l of Object.values(listsById)) model.lists.push(sortEntries(newList(`dl:${l.id}`, l.name || `Destination list ${l.id}`, `Cisco destination list${l.access ? ` (${l.access})` : ''}`), l.entries, 'simple'));
  for (const d of dnd) model.lists.push(sortEntries(newList(`dnd:${d.id || d.name}`, d.name, 'Cisco do-not-decrypt list'), (d.domains || d.destinations || []).map(x => x.destination || x), 'simple')) && model.sslRules.push({ key: `ssl:dnd:${d.id || d.name}`, name: d.name, order: 1, action: 'DO_NOT_DECRYPT', enabled: true, cats: [], lists: [`dnd:${d.id || d.name}`] });
  for (const r of rules) {
    const act = CISCO_ACT(r.ruleAction);
    const conds = r.ruleConditions || [];
    const val = (attr) => conds.filter(c => String(c.attributeName).endsWith(attr)).flatMap(c => [].concat(c.attributeValue)).map(String);
    const catIds = val('category_ids');
    const listIds = val('destination_list_ids');
    const apps = val('application_ids');
    const enabled = r.ruleIsEnabled !== false;
    if (!act) { warnings.push(`Cisco rule "${r.ruleName}": action "${r.ruleAction}" is not carried over.`); continue; }
    if (catIds.length || listIds.length) {
      const missing = catIds.filter(id => !catNames[id]);
      if (missing.length) warnings.push(`Cisco rule "${r.ruleName}": ${missing.length} content category id(s) have no name. Export the content categories list too (GET /policies/v2/contentCategories) so they can be mapped.`);
      model.urlRules.push({ key: `rule:${r.ruleId || r.ruleName}`, name: r.ruleName, order: +(r.rulePriority || 0), action: act, enabled,
        cats: catIds.map(id => ({ id, label: catNames[id] || `Category ${id}` })), lists: listIds.map(id => `dl:${id}`).filter(k => model.lists.some(l => l.key === k)) });
    }
    if (apps.length) model.appRules.push({ key: `app:${r.ruleId || r.ruleName}`, name: r.ruleName, action: act, apps });
    const settings = r.ruleSettings || [];
    if (settings.some(s => /decrypt/i.test(String(s.settingName)) && /false|disable|off|0/i.test(String(s.settingValue)))) warnings.push(`Cisco rule "${r.ruleName}" turns decryption off; check the SSL inspection exemptions after the import.`);
  }
  return model;
}

/** A custom category made of predefined categories (Palo "Category Match", Netskope custom category categories): rules and
 * profiles that name it get its categories instead. */
function expandGroups(model, warnings) {
  const g = new Map(model.groups.map(x => [x.key, x]));
  const byName = new Map(model.groups.map(x => [x.name, x]));
  const find = (c) => g.get(c.id) || byName.get(c.label);
  const expand = (cats) => cats.flatMap(c => { const grp = find(c); return grp ? grp.cats.map(x => ({ id: x, label: x })) : [c]; });
  for (const p of model.profiles) p.cats = p.cats.flatMap(c => { const grp = find({ id: c.cat, label: c.label }); return grp ? grp.cats.map(x => ({ cat: x, label: x, action: c.action })) : [c]; });
  for (const r of [...model.urlRules, ...model.sslRules]) {
    r.cats = expand(r.cats);
    // a rule that uses a list which is also a category group (Netskope) gets the group's categories too
    for (const k of r.lists || []) { const grp = g.get(k); if (grp) r.cats.push(...grp.cats.map(x => ({ id: x, label: x }))); }
  }
  for (const grp of model.groups) if (!model.profiles.some(p => p.cats.length) && !model.urlRules.length) warnings.push(`Category group "${grp.name}" is not used by a rule in the export.`);
}

function emptyModel(vendor) { return { vendor, lists: [], groups: [], profiles: [], urlRules: [], sslRules: [], fwRules: [], appRules: [] }; }

const PARSERS = { PALO_ALTO: parsePalo, FORTINET: parseForti, NETSKOPE: parseNetskope, CISCO: parseCisco };
function parse(vendor, files) {
  const p = PARSERS[vendor];
  if (!p) throw Object.assign(new Error('Pick Palo Alto, Fortinet, Cisco or Netskope.'), { status: 400 });
  const ok = (files || []).filter(f => f && typeof f.text === 'string' && f.text.trim());
  if (!ok.length) throw Object.assign(new Error('Add at least one exported file.'), { status: 400 });
  const warnings = [];
  const model = p(ok.map(f => ({ name: String(f.name || 'file').slice(0, 200), text: f.text })), warnings);
  expandGroups(model, warnings);
  model.warnings = warnings;
  model.files = ok.map(f => ({ name: String(f.name || 'file').slice(0, 200), bytes: f.text.length }));
  return model;
}

module.exports = { parse, parseXml, parseFortiConf, PARSERS };
