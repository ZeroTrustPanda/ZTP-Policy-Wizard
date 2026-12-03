/**
 * v2.12 vendor import: from the parsed model to a reviewed list of rows, and from the rows the SE kept to ZIA policy that the
 * normal dry run and apply create (custom URL categories, URL Filtering, SSL Inspection and Cloud Firewall rules).
 *
 *   review(model, { prefix, tenantCats })  → { rows, summary, checks }
 *   build(model, rows, decisions, { prefix }) → { customCategories, urlFiltering, sslInspection, firewallFiltering, notes }
 *
 * Row: { id, section, title, source, target, ids, action, confidence: exact|close|manual|covered|none, include, note }
 * Decisions (from the review): { [rowId]: { include, ids?, action?, useAs? } }
 */
'use strict';
const cat = require('./catalog');
const { shortRuleName } = require('../../templates');

const URL_MAX = 1024, TENANT_URL_LIMIT = 25000;
const SECTION = { list: 'Custom URL categories', category: 'URL category actions', urlRule: 'URL rules', sslRule: 'SSL inspection', fwRule: 'Firewall rules', appRule: 'Cloud applications' };

// Palo Alto App-IDs (and common names) → ZIA network applications (Cloud Firewall)
const APP_TO_NW = {
  ssh: 'SSH', 'ms-rdp': 'RDP', rdp: 'RDP', ftp: 'FTP', tftp: 'TFTP', dns: 'DNS', ntp: 'NTP', 'ms-ds-smb': 'SMB', smb: 'SMB', snmp: 'SNMP', 'snmp-base': 'SNMP',
  telnet: 'TELNET', bittorrent: 'BITTORRENT', tor: 'TOR', teamviewer: 'TEAMVIEWER', 'teamviewer-base': 'TEAMVIEWER', ldap: 'LDAP', ldaps: 'LDAPS', mysql: 'MYSQL',
  postgres: 'POSTGRES', 'mssql-db': 'TDS', 'mssql-mon': 'TDS', oracle: 'TNS', quic: 'QUIC', icmp: 'ICMP', ping: 'ICMP', ipsec: 'IPSEC', 'ipsec-esp': 'IPSEC',
  ike: 'ISAKMP', openvpn: 'OPENVPN', 'ms-teams': null, skype: 'SKYPE', zoom: 'ZOOM', webex: 'WEBEX', 'facebook-base': 'FACEBOOK', facebook: 'FACEBOOK',
  twitter: 'TWITTER', 'twitter-base': 'TWITTER', linkedin: 'LINKEDIN', 'linkedin-base': 'LINKEDIN', youtube: 'YOUTUBE', 'youtube-base': 'YOUTUBE',
  netflix: 'NETFLIX', spotify: 'SPOTIFY', dropbox: 'DROPBOX', 'dropbox-base': 'DROPBOX', 'box-base': 'BOXNET', 'google-drive-web': 'GOOGLE_DRIVE', telegram: 'TELEGRAM',
  'whatsapp-base': 'WHATSAPP', whatsapp: 'WHATSAPP', 'web-browsing': null, ssl: null, 'http-proxy': 'HTTP_PROXY', socks: 'SOCKS5', vnc: 'RFB', 'vnc-base': 'RFB',
  nfs: 'NFS', 'netbios-ns': 'NETBIOS', 'netbios-ss': 'NETBIOS', 'netbios-dg': 'NETBIOS', 'msrpc-base': 'MSRPC', msrpc: 'MSRPC', syslog: 'SYSLOG', radius: 'RADIUS',
  kerberos: 'KRB5', 'ms-update': null, 'gre': 'GRE', 'l2tp': 'L2TP', pptp: 'PPTP', anydesk: null, 'logmein': null, sip: 'SIP', rtp: 'RTP', rtsp: 'RTSP'
};
const COUNTRY = (c) => (/^[A-Z]{2}$/.test(String(c).toUpperCase()) ? `COUNTRY_${String(c).toUpperCase()}` : null);

function mapVendorCat(vendor, c, tenantIds) {
  let m;
  if (vendor === 'PALO_ALTO') m = cat.mapPalo(c.id) || { ids: [], conf: 'none', why: `"${c.label}" is not a PAN-DB category the wizard knows.` };
  else if (vendor === 'FORTINET') m = cat.mapForti(c.id);
  else m = cat.mapByName(c.label);
  const label = m.label || c.label;
  const missing = tenantIds ? m.ids.filter(id => !tenantIds.has(id)) : [];
  const ids = m.ids.filter(id => !missing.includes(id));
  const conf = m.conf === 'atp' ? 'covered' : m.conf === 'none' || !ids.length && m.conf !== 'atp' ? 'none' : missing.length ? 'close' : m.conf;
  const note = m.conf === 'atp' ? 'Security category: covered by Advanced Threat Protection, which this POV turns on.'
    : m.why || (missing.length ? `${missing.map(cat.name).join(', ')} is not on this tenant.` : undefined);
  return { label, ids, conf, note };
}

/** Clean a URL for a ZIA custom category; null when ZIA cannot take it (the reason in .why). */
function cleanUrl(u) {
  let s = String(u || '').trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//, '').replace(/^\*\./, '.').replace(/:\d+(?=\/|$)/, '');
  if (/^\*/.test(s) || /\*/.test(s.replace(/\/\*$/, ''))) return { why: `"${u}": ZIA takes a leading ".domain" wildcard only` };
  s = s.replace(/\/\*$/, '/');
  if (!s || s === '.' || /\s/.test(s)) return { why: `"${u}": not a host name` };
  if (s.length > URL_MAX) return { why: `"${u.slice(0, 40)}…": longer than ${URL_MAX} characters` };
  return { url: s };
}

function review(model, { prefix = 'ZTP', tenantCats = null } = {}) {
  const tenantIds = tenantCats ? new Set(tenantCats.map(c => c.id)) : null;
  const rows = [], checks = [];
  const add = (r) => { rows.push({ include: ['exact', 'close'].includes(r.confidence), ...r }); };
  // 1. custom lists → custom URL categories
  let urlTotal = 0;
  for (const l of model.lists) {
    const good = [], bad = [];
    for (const u of l.urls) { const c = cleanUrl(u); if (c.url) good.push(c.url); else bad.push(c.why); }
    const urls = [...new Set(good)];
    urlTotal += urls.length + l.ips.length;
    const used = model.profiles.some(p => p.lists.some(x => x.list === l.key)) || model.urlRules.some(r => r.lists.includes(l.key)) || model.sslRules.some(r => r.lists.includes(l.key));
    const note = [bad.length ? `${bad.length} entr${bad.length > 1 ? 'ies' : 'y'} left out (${bad.slice(0, 2).join('; ')}${bad.length > 2 ? '…' : ''})` : '',
      l.regex.length ? `${l.regex.length} regular expression${l.regex.length > 1 ? 's' : ''} left out (ZIA custom categories take hosts and paths, not regex)` : '',
      used ? '' : 'Not used by any rule in the export.'].filter(Boolean).join('. ');
    add({ id: `list:${l.key}`, section: 'list', title: l.name, source: `${l.urls.length + l.ips.length + l.regex.length} entries`, target: `Custom category ${migName(prefix, l.name)} · ${urls.length} URL(s)${l.ips.length ? `, ${l.ips.length} IP(s)` : ''}`,
      confidence: urls.length || l.ips.length ? (bad.length || l.regex.length ? 'close' : 'exact') : 'none', include: !!(urls.length || l.ips.length) && used, note: note || undefined, listKey: l.key, count: urls.length + l.ips.length });
  }
  if (urlTotal > TENANT_URL_LIMIT) checks.push({ level: 'error', text: `The custom categories hold ${urlTotal} URLs; ZIA allows ${TENANT_URL_LIMIT} across all custom categories. Leave some lists out.` });
  // 2. category actions from the URL filtering profile in use (the most used one is picked; the others are listed)
  const profiles = model.profiles.slice().sort((a, b) => b.used - a.used);
  const main = profiles[0];
  if (profiles.length > 1) checks.push({ level: 'info', text: `${profiles.length} URL filtering profiles in the export. "${main.name}" (used by ${main.used} rule${main.used === 1 ? '' : 's'}) is imported; the others: ${profiles.slice(1).map(p => p.name).join(', ')}.` });
  if (main) {
    for (const c of main.cats) {
      const m = mapVendorCat(model.vendor, { id: c.cat, label: c.label }, tenantIds);
      if (c.action === 'ALLOW' && m.conf !== 'covered') continue;   // allowed is ZIA's default: nothing to create
      add({ id: `cat:${main.key}:${c.cat}`, section: 'category', title: m.label, source: `${main.name}: ${c.action.toLowerCase()}`, action: c.action, ids: m.ids,
        target: m.ids.length ? m.ids.map(cat.name).join(', ') : '—', confidence: m.conf, note: m.note });
    }
    for (const x of main.lists) add({ id: `catlist:${main.key}:${x.list}`, section: 'category', title: (model.lists.find(l => l.key === x.list) || { name: x.list }).name, source: `${main.name}: ${x.action.toLowerCase()} (custom category)`,
      action: x.action, listKey: x.list, target: `${x.action} custom category`, confidence: 'exact' });
  }
  // 3. rule-level URL decisions
  for (const r of model.urlRules) {
    const mapped = r.cats.map(c => ({ c, m: mapVendorCat(model.vendor, c, tenantIds) }));
    const ids = [...new Set(mapped.flatMap(x => x.m.ids))];
    const unmapped = mapped.filter(x => x.m.conf === 'none');
    if (model.vendor === 'NETSKOPE' && unmapped.length) model.appRules.push({ key: `app:${r.key}`, name: r.name, action: r.action, apps: unmapped.map(x => x.c.label) });
    if (!ids.length && !r.lists.length) continue;
    const worst = mapped.some(x => x.m.conf === 'close') || unmapped.length ? 'close' : 'exact';
    add({ id: `url:${r.key}`, section: 'urlRule', title: r.name, source: `${r.action.toLowerCase()}${r.enabled ? '' : ' (disabled)'} · ${r.cats.length} categor${r.cats.length === 1 ? 'y' : 'ies'}${r.lists.length ? `, ${r.lists.length} custom` : ''}`,
      action: r.action, ids, lists: r.lists, target: `${r.action} ${[...ids.map(cat.name), ...r.lists.map(k => migName(prefix, (model.lists.find(l => l.key === k) || { name: k }).name))].slice(0, 4).join(', ')}${ids.length + r.lists.length > 4 ? '…' : ''}`,
      confidence: r.enabled ? worst : 'manual', note: [unmapped.length ? `Not mapped: ${unmapped.map(x => x.c.label).slice(0, 4).join(', ')}` : '', mapped.some(x => x.m.conf === 'covered') ? 'Security categories are covered by Advanced Threat Protection.' : '', r.enabled ? '' : 'Disabled in the old policy.'].filter(Boolean).join('. ') || undefined });
  }
  // 4. SSL inspection
  for (const r of model.sslRules) {
    const mapped = r.cats.map(c => mapVendorCat(model.vendor, c, tenantIds));
    const ids = [...new Set(mapped.flatMap(m => m.ids))];
    if (!ids.length && !r.lists.length) { add({ id: `ssl:${r.key}`, section: 'sslRule', title: r.name, source: r.action === 'DECRYPT' ? 'decrypt' : 'do not decrypt', target: '—', confidence: 'none', note: 'Nothing in it maps to Zscaler (addresses or objects only).' }); continue; }
    add({ id: `ssl:${r.key}`, section: 'sslRule', title: r.name, source: `${r.action === 'DECRYPT' ? 'decrypt' : 'do not decrypt'}${r.enabled ? '' : ' (disabled)'}`, action: r.action, ids, lists: r.lists,
      target: `${r.action === 'DECRYPT' ? 'Inspect' : 'Do not inspect'}: ${[...ids.map(cat.name), ...r.lists.map(k => migName(prefix, (model.lists.find(l => l.key === k) || { name: k }).name))].slice(0, 4).join(', ')}`,
      confidence: r.action === 'DECRYPT' ? 'manual' : r.enabled ? (mapped.some(m => m.conf !== 'exact') ? 'close' : 'exact') : 'manual',
      note: r.action === 'DECRYPT' ? 'The POV already inspects everything not exempted; a decrypt rule is usually not needed.' : undefined });
  }
  // 5. Cloud Firewall
  for (const r of model.fwRules) {
    const nw = r.apps.map(a => APP_TO_NW[String(a).toLowerCase()]).filter(Boolean);
    const unknownApps = r.apps.filter(a => !APP_TO_NW[String(a).toLowerCase()]);
    const countries = r.countries.map(COUNTRY).filter(Boolean);
    const services = r.services.filter(s => (s.tcp || []).length || (s.udp || []).length);
    const unresolved = [...unknownApps.map(a => `app ${a}`), ...(r.fqdn || []).map(f => `FQDN ${f}`), ...(r.unresolved || []).map(x => `object ${x}`), ...r.services.filter(s => !(s.tcp || []).length && !(s.udp || []).length).map(s => `service ${s.name}`)];
    if (!nw.length && !countries.length && !services.length && !r.dest.length) {
      add({ id: `fw:${r.key}`, section: 'fwRule', title: r.name, source: `${r.action.toLowerCase()}${r.enabled ? '' : ' (disabled)'}`, target: '—', confidence: 'none', note: `Nothing Zscaler can match: ${unresolved.slice(0, 4).join(', ') || 'no destination, app or port'}.` });
      continue;
    }
    add({ id: `fw:${r.key}`, section: 'fwRule', title: r.name, source: `${r.action.toLowerCase()}${r.enabled ? '' : ' (disabled)'}`, action: r.action, nw, countries, services, dest: r.dest,
      target: `${r.action === 'BLOCK' ? 'Block' : 'Allow'} ${[...nw, ...countries, ...services.map(s => s.name), ...r.dest].slice(0, 5).join(', ')}`,
      // blocks carry over by default; allows usually duplicate Zscaler's default allow and are left for review
      confidence: !r.enabled ? 'manual' : r.action === 'BLOCK' ? (unresolved.length ? 'close' : 'exact') : 'manual',
      note: [unresolved.length ? `Left out: ${unresolved.slice(0, 4).join(', ')}${unresolved.length > 4 ? '…' : ''}` : '', r.action === 'ALLOW' ? 'Zscaler\'s default firewall rule decides allowed traffic; import an allow only if a POV block rule would otherwise catch it.' : ''].filter(Boolean).join('. ') || undefined });
  }
  // 6. cloud apps: listed for the SE (set them in the Rules step's per-app actions)
  for (const r of model.appRules) add({ id: `app:${r.key}`, section: 'appRule', title: r.name, source: r.action.toLowerCase(), target: `${r.apps.length} app(s): ${r.apps.slice(0, 5).join(', ')}${r.apps.length > 5 ? '…' : ''}`,
    confidence: 'manual', include: false, note: `Cloud apps are not created from the export; set these apps' actions in Cloud App Control (Rules step).${r.apps.every(a => /^\d+$/.test(a)) ? ' The export names them by id only; look the ids up in the old console.' : ''}` });
  // names that collide after shortening
  const names = new Map();
  for (const r of rows.filter(x => ['urlRule', 'sslRule', 'fwRule'].includes(x.section))) { const n = ruleName(prefix, r.section, r.title); if (names.has(n)) checks.push({ level: 'warn', text: `"${r.title}" and "${names.get(n)}" shorten to the same rule name ${n}; the second gets a number.` }); names.set(n, r.title); }
  const count = (c) => rows.filter(r => r.confidence === c).length;
  const summary = { vendor: model.vendor, files: model.files, rows: rows.length, exact: count('exact'), close: count('close'), manual: count('manual'), covered: count('covered'), none: count('none'), warnings: model.warnings || [] };
  return { rows, summary, checks };
}

const clean = (s) => String(s || '').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
const migName = (prefix, n) => `${prefix}-MIG-${clean(n)}`.slice(0, 48);
const SHORT = { urlRule: 'URL', sslRule: 'SSL', fwRule: 'FW' };
const ruleName = (prefix, section, title) => shortRuleName(`${prefix}-MIG-${SHORT[section]}-${clean(title)}`);

/** Policy objects for the template, from the rows that are kept (decisions override include, ids and action). */
function build(model, rows, decisions = {}, { prefix = 'ZTP' } = {}) {
  const pick = rows.map(r => ({ ...r, ...(decisions[r.id] || {}) })).filter(r => r.include);
  const listByKey = Object.fromEntries(model.lists.map(l => [l.key, l]));
  const customCategories = [], urlFiltering = [], sslInspection = [], firewallFiltering = [], notes = [];
  const needLists = new Set();
  const used = new Set();
  const uniq = (n) => { let x = n, i = 2; while (used.has(x)) x = shortRuleName(`${n.slice(0, 27)}-${i++}`); used.add(x); return x; };
  // URL category actions → one rule per action
  const byAct = {};
  for (const r of pick.filter(x => x.section === 'category')) {
    const a = r.action || 'BLOCK';
    const t = byAct[a] || (byAct[a] = { ids: new Set(), lists: new Set() });
    for (const id of r.ids || []) t.ids.add(id);
    if (r.listKey) t.lists.add(r.listKey);
  }
  for (const [a, t] of Object.entries(byAct)) {
    for (const k of t.lists) needLists.add(k);
    const label = a === 'BLOCK' ? 'Block' : a === 'CAUTION' ? 'Caution' : a === 'ISOLATE' ? 'Isolate' : 'Allow';
    urlFiltering.push({ name: uniq(shortRuleName(`${prefix}-MIG-${label}-Categories`)), action: a, state: 'ENABLED', imported: true,
      urlCategories: [...t.ids, ...[...t.lists].map(k => migName(prefix, listByKey[k].name))],
      description: `Imported from ${VENDOR[model.vendor]}: the categories the old URL filtering profile set to ${label.toLowerCase()}.` });
  }
  for (const r of pick.filter(x => x.section === 'urlRule').sort((a, b) => 0)) {
    for (const k of r.lists || []) needLists.add(k);
    const cats = [...(r.ids || []), ...(r.lists || []).map(k => migName(prefix, listByKey[k].name))];
    if (!cats.length) continue;
    urlFiltering.push({ name: uniq(ruleName(prefix, 'urlRule', r.title)), action: r.action || 'BLOCK', state: 'ENABLED', imported: true, urlCategories: cats,
      description: `Imported from ${VENDOR[model.vendor]} rule "${r.title}".` });
  }
  for (const r of pick.filter(x => x.section === 'sslRule')) {
    for (const k of r.lists || []) needLists.add(k);
    const cats = [...(r.ids || []), ...(r.lists || []).map(k => migName(prefix, listByKey[k].name))];
    if (!cats.length) continue;
    sslInspection.push({ name: uniq(ruleName(prefix, 'sslRule', r.title)), action: r.action === 'DECRYPT' ? 'DECRYPT' : 'DO_NOT_DECRYPT', state: 'ENABLED', imported: true, urlCategories: cats, placeLast: false,
      description: `Imported from ${VENDOR[model.vendor]} decryption rule "${r.title}".` });
  }
  for (const r of pick.filter(x => x.section === 'fwRule')) {
    const rule = { name: uniq(ruleName(prefix, 'fwRule', r.title)), action: r.action === 'BLOCK' ? 'BLOCK_DROP' : 'ALLOW', state: 'ENABLED', imported: true,
      description: `Imported from ${VENDOR[model.vendor]} rule "${r.title}".` };
    if ((r.nw || []).length) rule.nwApplications = [...new Set(r.nw)];
    if ((r.countries || []).length) rule.destCountries = [...new Set(r.countries)];
    if ((r.dest || []).length) rule.destAddresses = [...new Set(r.dest)];
    if ((r.services || []).length) rule.customServices = r.services.map(s => ({ name: `${prefix}-MIG-SVC-${clean(s.name)}`.slice(0, 40), tcp: portList(s.tcp), udp: portList(s.udp) }));
    firewallFiltering.push(rule);
  }
  // custom categories: lists that were kept, plus lists a kept rule needs
  for (const r of pick.filter(x => x.section === 'list')) needLists.add(r.listKey);
  for (const k of needLists) {
    const l = listByKey[k];
    if (!l) continue;
    const urls = [...new Set(l.urls.map(u => cleanUrl(u).url).filter(Boolean))];
    if (!urls.length && !l.ips.length) { notes.push(`${l.name} has no usable entries; rules that use it skip it.`); continue; }
    customCategories.push({ name: migName(prefix, l.name), urls, ipRanges: l.ips.slice(), imported: true, description: `Imported from ${VENDOR[model.vendor]}: ${l.description || l.name}` });
  }
  // rules that point at a list with no usable entries lose that reference
  const have = new Set(customCategories.map(c => c.name));
  for (const r of [...urlFiltering, ...sslInspection]) r.urlCategories = r.urlCategories.filter(c => !/-MIG-/.test(c) || have.has(c));
  return { customCategories, urlFiltering: urlFiltering.filter(r => r.urlCategories.length), sslInspection: sslInspection.filter(r => r.urlCategories.length), firewallFiltering, notes };
}
function portList(ports) {
  return (ports || []).flatMap(p => String(p).split(/[,\s]+/)).filter(Boolean).map(p => { const [a, b] = p.split('-').map(Number); return b && b !== a ? { start: a, end: b } : a; }).filter(p => (typeof p === 'number' ? p > 0 && p < 65536 : p.start > 0 && p.end < 65536)).slice(0, 50);
}
const VENDOR = { PALO_ALTO: 'Palo Alto Networks', FORTINET: 'Fortinet', NETSKOPE: 'Netskope', CISCO: 'Cisco Secure Access' };

module.exports = { review, build, cleanUrl, mapVendorCat, VENDOR, SECTION, APP_TO_NW, migName };
