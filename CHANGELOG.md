# Changelog

## v2.0.0 → v2.12.3 — 2026-10-19 to 2026-12-03

Release notes for the whole 2.x line: [docs/release-notes/v2.12.3.md](docs/release-notes/v2.12.3.md).

### 2.12.3
- **ZCC bulk** (`v2/bulk.js`): app profile → forwarding profile link read from `onNetPolicy.id` (listByCompany has no `forwardingProfileId`); trusted networks record forwarding profiles with `predefinedTnAll` (`allTrustedBy`), shown in the detail and in the error when ZCC answers `{success:"false", errorCode:"3221"}`; delete errors carry ZCC's error code. Verified live: a ZPOVTEST trusted network could not be deleted while "MAC" used all trusted networks and was deleted once that was off (MAC restored identically).

### 2.12.2
- **Default firewall rule for block-all** (`useDefaultRules` on the POV and the ZIA payload → `resolveForTenant(…, { useDefaultRules })`): `rule-coverage.js` returns `offer` (shown in the dry run) and, with the option on, `defaultUpdates`; block-all is recorded as `COVERED` and `template.defaultRuleUpdates` makes the engine PUT the default rule with the new action, with `UPDATE` / `NO_CHANGE` in the ledger and an undo PUT of the previous rule. The SSL path exists but is off (`SSL_DEFAULT_EDITABLE = false`): live, ZIA returns 400 "Cannot edit Default SSL_TLS Inspection rule action". UI: `DefaultRulesToggle` on the Rules step, `DefaultRuleOffer` in the dry run (classic and guided).

### 2.12.1
- **Rule coverage** (`v2/rule-coverage.js`, called from `tenant-resolve.js`): Cloud Firewall, SSL Inspection and Cloud Sandbox plans are compared with the tenant's enabled, unscoped predefined rules and its default rule. Covered rules are dropped or trimmed; `template.covered` carries them to the engine, which records them as `COVERED` ("Already in tenant") with the tenant rule's name. DNS rules dropped by the 2.12 DNS check are recorded the same way. Cleanup ignores `COVERED` rows, so an older run's copy is still removed. Block-QUIC (`placeFirst`) and the Copilot SSL rule are never treated as covered by a default rule.

### 2.12.0
- **Import from an existing vendor** (`v2/migrate/`, `v2/routes212.js`, `VendorImport`): parsers for PAN-OS / Panorama XML (custom URL categories incl. Category Match groups, URL filtering profiles, security and decryption rules, address / service objects), FortiGate backups (URL filter tables, web filter profiles by FortiGuard id, SSL/SSH exemptions, wildcard FQDNs, firewall policies, services, geography addresses), Netskope (URL lists, custom categories, Real-time Protection JSON export) and Cisco Secure Access (Policies API rules, destination lists, content categories, do-not-decrypt lists, destination-list CSV). Category maps for PAN-DB, FortiGuard and name-based maps for Netskope / Cisco against the ZIA category ids, checked against the tenant's list. Review rows with confidence, include and re-point / action decisions; `build()` turns kept rows into custom categories, URL / SSL / firewall rules merged by `frameworks.generate` (`opts.migration`). Engine: imported custom categories are created or updated with their URLs and IP ranges, URL and SSL rules point at the new ids, firewall rules take destination addresses and port ranges. Import kept per session and in the open POV's folder. On a tenant without custom IP ranges (live 400 "Custom IP ranges are not enabled for this organization"), an imported category is created with its hosts and the left-out ranges are listed.
- **Bulk Rule Manager** (`v2/bulk.js`, `/api/v2/bulk/:product/objects|delete`, `BulkManagerAll`): ZPA, ZDX and new Client Connector inventories of every object with built-in / in-use information; deletes in product order with BLOCKED / SKIPPED; non-wizard objects need `includeOthers`; plan check before a real delete.
- **Client Connector install wizard** (`/api/v2/zcc/install/context`, `/api/v2/zcc/install/build-all`, `ZccInstallQuick`): cloud name from orgInformation, domain from intake, suggested policy token per platform from the POV's app profile; MSI, EXE and macOS commands and scripts in one build.
- **POVs** (`povs.js`, `routes24.js`): archived list, restore, delete forever (live or archived); sidebar delete choice.
- **URL classes** (`templates.js`): NEWS_AND_MEDIA, SPECIALIZED_SHOPPING, ONLINE_AUCTIONS, OTHER_SHOPPING_AND_AUCTIONS out of the bandwidth / productivity classes.
- **Microsoft / Google shop** (intake `workspace`, `WORKSPACE_APP_ACTIONS`, per-app rules for Outlook (Office 365, app id `WINDOWS_LIVE_HOTMAIL`), Gmail (`GOOGLE_WEBMAIL`) and OneDrive, checked live): seeds per-app Cloud App Control actions from what the tenant offers and the ZDX predefined probes.
- **DNS** (`tenant-resolve.js`): wizard DNS rules lose tunnel apps and categories that enabled predefined Block rules already cover; a fully covered rule is dropped with a note.
- **DLP** (`zia-engine.js` `runDlp`): `reusePredefined` on a custom dictionary uses the tenant's predefined dictionary of that kind instead of creating one.

### 2.11.1
- **Live check on a real tenant** of 2.9 to 2.11 (Internet Access, block pages, leftovers, ZDX apps with several probes); results in the release notes.
- **Block and caution pages** (`v2/eun.js`): the live API names the company name and logo switches `displayCompName` / `displayCompLogo`, not `displayCompanyName` / `displayCompanyLogo`. Both are sent and whichever the tenant returns is used, so the "not offered by this tenant" warning no longer appears and the portal logo is turned off when the page has its own.
- **ZDX** (`zdx-routes.js` `zdxError`): "Rejected: restricted url" now says ZDX refuses probes to that address (Zscaler's own sites) and to use the customer's host.

### 2.11.0
- **App catalog** (`server/v2/app-catalog.js`, `GET /api/v2/app-catalog?vertical=`): categories and apps with `verticals`, optional `collection`, `zpa` rows `{ name, placeholder, tcp, udp, on }` and `zdx` rows `{ name, placeholder|fill, port, path, on }`; `mine` marks the vertical's apps.
- **UI** `AppCatalogPicker` (search, other-vertical switch, categories as collapsible sections, per-row tick, host with the placeholder as hint, ports / port), `catalogToZpa` and `catalogToZdx`. ZPA: catalog rows are merged with the typed / CSV rows (`allApps`); `catalog` saved in the payload for resume; guided start = the wildcard only. ZDX: catalog apps sent as `custom` entries with `probes` and `collection`; predefined apps grouped (`ZDX_PREDEF_GROUPS`).
- **ZDX multi-probe apps** (`zdx-routes.js`): `custom[].probes[]` (`name`, `url`, `port`) and `custom[].collection`. Probe names exact (`<name>`, `<name> CloudPath`); `withPort` puts a non-default port in the URL; CloudPath `tcpPort` = the row's port. Missing named collections are created in the setup step. An existing app gets only the probes it lacks (matched by host and port). Rollback deletes every probe created in the run, and the app only if it was new. The single `{ name, url }` shape is unchanged.
- **Intake:** `suggestPrefix` = first three letters/digits, upper case, padded with X; intake input limited to three; presets no longer prefill ZPA apps or ZDX custom apps (counts come from the catalog).
- **Frameworks:** `HHS_CPG.json`, `HICP_405D.json` (healthcare DLP, objectives and areas mapped to the goals / practices); listed after HITRUST; AI Guard uses the HIPAA profile for them.
- ZPA: an application row with no destinations says to enter the customer's host names.

### 2.10.2
- **macOS app profile** (`zcc-app-profile-templates.js`): removed `pacUrl` (recommended.pac), `failCloseTunnelExit`, `prioritizeDnsExclusionsOff`, `packetCaptureExtrasOff`; bypass apps = the Windows six; added `enableCli` and `zpaReauthNotice`; `baseApply` sets `pac_url: ''`. `planAppProfile` reports a stored PAC URL that differs from the body as a change, so re-runs clear it.
- **Forwarding profile:** the default name is `<prefix>-FWD-BestPractice` for both platforms (no per-platform rename), so the macOS app profile links to the same forwarding profile as Windows.

### 2.10.1
- **AI Guard SSL** (`aiguard.js` step 6): no `<prefix>-AIG-Inspect`. Uses the shared `<prefix>-SSL-Inspect-Copilot` rule and `<prefix>-Copilot-Domains` group (`copilotSslRule`, `sslBody`, engine `placeFirst`); NO_CHANGE when the rule is enabled, DECRYPT and above every predefined rule; keeps an interception certificate set by the Internet Access run. Warns when no Inspect All rule exists. An existing AIG-Inspect is deleted (Undo: POST). Runbook test `aiguard-copilot` matches the shared rule.

### 2.10.0
- **Per-app Cloud App Control** (`templates.js` `CAC_APPS`): one rule per app (`CAC-App-Facebook|X|LinkedIn|ChatGPT|Copilot|Gemini|Claude|GDrive|Dropbox|Box`) replaces the grouped granular rules; Slack unchanged. `appActions` input (`{ APP: [actions] }`) in `generate()` (`cleanAppActions`: upper-case names of the rule type, one verb per operation); chosen actions drop the fallback set and get a generated description; Claude (`actions: null`) only in the plan when chosen, always in the catalog. Catalog rows carry `appId`, `ruleType`, `actions`, `defaultActions`.
- **`GET /api/v2/zia/cac-apps`** (`routes210.js`): `availableActions` per app, grouped into operations and verbs (conditional access left out); empty list → whole-app web-use actions; `defaults` = first set if offered, else the fallback set. Cached 10 minutes per session.
- **SSL** (`copilotSslRule`): `<prefix>-SSL-Inspect-Copilot` (DECRYPT, TLS 1.2) in Strict, Balanced-based and ZTH eBook profiles, matched by `<prefix>-Copilot-Domains` (DSTN_DOMAIN, created / updated before the SSL rules); `sslBody` sends `destIpGroups`; `isSslCatchAll` ignores it.
- **Engine `placeFirst`:** created at order 1 (refused → right after the predefined rules, with a warning), moved back to 1 on re-runs when a predefined rule sits above it; the order counter shifts by one after each top insert. Used by Block-QUIC and Inspect Copilot.
- **Firewall:** Allow-Web and Allow-NTP removed from every profile (and from the locked set and the compliance map).
- **ZPA** (`zpa.js` `LOCATIONS`, `connectorLocation`): `connectorLocation` `{ id }` or a custom city with country code and coordinates (validated); compared on re-runs when chosen (San Jose stays create-only otherwise). `GET /api/v2/zpa/locations`.
- **UI:** Actions editor per app on the Rules page (operation × verb, Not set, Reset, summary); location picker with custom entry on the ZPA page.

### 2.9.0
- **Geo-block** (`templates.js`): `geoFirewallRules` makes one outbound rule (`-FW-Geo-Block-Out`); `-FW-Geo-Block-In` and its compliance-map entry removed.
- **Leftover cleanup** (`ZiaEngine.cleanup`, `runZia({ cleanup })`): after the upserts, every rule list the run worked on (`rulePaths`) is checked for rules named `<prefix>-…` that are not in this run's ledger (default, predefined and `<prefix>-AIG-…` rules excluded). Dry run: `DELETE` rows with `leftover: true`. Apply: `keepLeftovers` (`"category|name"`, not part of the plan hash: keeping only removes deletions) → `KEPT`; others are deleted and recorded in Undo as `POST` with the full body. Tagged rules with another prefix produce a warning only. Opt-in: only the ZIA plan / apply / verify calls pass `cleanup` (drift check does not). Write forecast counts deletions.
- **Snapshots:** `POST` undo steps send their body (`CREATE AGAIN` / `CREATED AGAIN` in the results).
- **AI Guard** (`aiguard.js`): step 5 reuses an enabled, unscoped, non-predefined firewall rule that blocks QUIC (network service or application) with no broad allow above it; step 6 reuses a non-predefined, unscoped DECRYPT rule with no criteria above every Do Not Decrypt rule. Reused rules show as `NO_CHANGE` with a note.
- **Overlaps** (`frameworks.js` `dedupeOverlaps`): UCaaS apps out of Allow-Collab; DNS DoH rule dropped when CAC-Block-DoH is enabled. `zia-areas.js` orders DLP block rules bulk → combined → simple. ZTH eBook URL rules: NEWLY_REG_DOMAINS only in Caution-New-Domains, ANONYMIZER only in Block-Legal-Liability. CAC exception descriptions.
- **End User Notifications** (`server/v2/eun.js`, `routes29.js`): `GET /api/v2/eun`, `POST /api/v2/eun/preview|plan|apply`. Theme → `<style>` + heading + message (+ inline logo) in `customText` / `cautionCustomText`; `displayReason`, `displayCompanyName`, `displayCompanyLogo`, `supportEmail`, `supportPhone`, `orgPolicyLink` written only when the tenant returns them. Validation: colours, font list, lengths, https policy link, CSS without markup / `@import` / `expression()` / remote `url()`, logo PNG/JPEG/GIF by magic bytes and ≤ 10 240 bytes. Uses `ZiaEngine.upsertSettings` (diff, Undo, activation); a refused PUT with the logo is retried without it. Warns when the tenant uses its own hosted page.
- **UI:** Internet Access › Block Page & Logo (theme builder, in-browser logo compression with canvas, download for the portal, Advanced CSS, sandboxed preview iframe, dry run / apply); dry run Leftover panel with Keep boxes (guided POV and Internet Access POV).

### 2.8.0
- **Shadow check** (`server/v2/shadow.js`): every planned rule body (the engine's new `planned` record) is compared with the customer's enabled rules above it in the same list (URL, Cloud Firewall, DNS, File Type, Cloud App Control per type, SSL). Shadowed / partial / duplicate (same outcome counts as duplicate); certain matches only; scoped rules counted, Zscaler-managed rules skipped. Returned by `POST /api/v2/zia/plan` as `shadow` and kept with the POV.
- **Tenant-aware apply** (`routes.js`): the dry run stores a tenant signature (every list the engine read: id, order, state, modified time, plus the planned actions). Apply plans again and returns 409 with `changed` when it differs. After the apply the run is planned once more and `verify` lists any object that does not match.
- **Engine** (`zia-engine.js`): `[ZTP POV]` provenance tag on every description (trimmed descriptions keep it; `isOurs()`); an existing object is read again before PUT and skipped if its modified time changed; a create that timed out is looked up by name before it is sent again; `planned`, `lists` and `fingerprint` in the result.
- **ZIA write budget** (`zia-client.js`): writes counted per API client (about 400 an hour; stops with a clear message), Cloud App Control / Endpoint DLP / activation paced to about 10 a minute; `writeBudget()`; reads sent as POST (URL lookup, available actions) are not counted. The dry run returns a `forecast`.
- **Manual steps** in the plan, the apply result and the report's follow-ups.
- **Prove it** (`prove.js`): `trace` (Client Connector / PAC bypass, SSL decision, deciding rule), `expect` and `agrees`; default rules (negative order) are evaluated last (fixes firewall and DNS results on tenants whose default rules have order -1 / -3); DoH agreement uses the Cloud App Control rule.
- **Coverage** (`server/v2/coverage.js`, `GET /api/v2/coverage`): SSL exemptions, Client Connector DNS / IP exclusions and VPN gateways (all app profiles), PAC DIRECT rules (read, never run). Facts cached five minutes per session.
- **Posture score** (`server/v2/posture.js`, `GET|POST /api/v2/posture` with `stage: start|end`): 40 read-only checks, refused reads excluded, four-part findings, maturity; start / end kept with the POV, compared in the report.
- **DLP:** engines with `{KEY}` expressions (AND, OR, AND NOT, counts; confirmed on ZTH that ZIA rejects a sum); new dictionaries DOB_LABEL, HEALTH_PLAN_ID, PHI_SENSITIVE, CLINICAL_NOTES, CUI_LEGACY, CUI_DECONTROL, SRC_ANCHOR, SRC_SIGNAL, SECRETS_KEYS; PHI-Sensitive / PHI-Narrative / PHI-Bulk for HIPAA, HITRUST and ZTH eBook; CUI-Markings and Credentials rules combined; Source-Code (monitor) on Strict, Balanced, SOX, NIST and federal profiles; `defaultAction` and `severity` per block rule.
- **SaaS and Email DLP** (scope `saasDlp`, `emailDlp`): one monitor rule per onboarded SaaS app type (`/casbDlpRules`, needs a cloud app tenant), outbound Email DLP (`/emailDlpRules`); unlicensed or no tenant → SKIPPED with the reason.
- **Profiles:** GLBA, SOC2, ISO_27001, NIST_CSF_2 (objectives → controls); compliance pack `alignment` (Aligned / Partial / Gaps) and Word files (`mapping-docx`, `testplan-docx`).
- **Word** (`server/v2/docx.js`, no dependencies): `POST /api/v2/report/docx` and the compliance pack.
- **UI:** dry run shows the shadow check, forecast and portal steps; the done page shows the check after apply; Prove it has an expected result and a Why row; POV page tab Posture & coverage; Word buttons; scope lists SaaS and Email Data Protection; About › Credits (Jason Smith, Mike Preissner).

### 2.7.0
- **Compliance mapping** (`server/v2/compliance-map.js`): rule → objectives → the profile's controls (`objectives` in each `server/frameworks/<id>.json`); unmapped rules carry a reason (best practice, differentiator, operational, privacy, weakens). Attached to every rule and setting in `generate()` and the rule catalog.
- **Federal profiles:** `FEDRAMP_MOD`, `FEDRAMP_HIGH`, `CMMC_L2`, `FED_ZT`, `IRS_1075`, `GOVRAMP`; 800-53 ids checked against the SP 800-53B OSCAL baselines; `FTI_MARKINGS` custom dictionary; `vertical` on every compliance profile; `FEDERAL` intake preset; `IRS_1075` AI Guard profile.
- **One compliance pane:** Customer intake groups profiles by vertical; the guided Internet Access step skips the baseline page (old resume points land on Rules); AI Guard follows the intake profile.
- **Compliance pack** (`server/v2/compliance-pack.js`; `GET /api/v2/compliance-pack?povId=`, `GET|POST /api/v2/compliance-pack/file/:id`): mapping report, policy export, test plan by control; profile DLP files in the test kit (`cp-<profile>-<rule>`).
- **Fix:** ZTH eBook DLP rules cited controls outside its catalog.

### 2.6.1
- **Licence model** (`server/v2/entitlements.js`): subscriptions → scope licensed / not licensed, editions (firewall, DNS tunnels, sandbox, DLP, isolation, ZDX) and edition notes. Decisions only; no quantities.
- **Readiness:** the core ZIA features (on by default in the scope) are prerequisites and fail when not licensed; edition lines for Cloud Firewall, DNS tunnel detection, Data Protection, Cloud Browser Isolation and the ZDX tier.
- **Scope:** every item is Not licensed when its subscription is missing; Sandbox Advanced needs ZSEC_WEB_ABA_ADV (Sandbox Standard comes with ATP) and hides Standard when present; edition notes under the items.
- **Cloud Firewall Standard** (`fitToEditions` in `frameworks.js`): geo-block and QUIC rebuilt on network services (prefixed RDP service created), application-based rules left out and listed (`licenceSkipped`); the engine resolves network service names and clears network applications on these rules.
- **DNS:** tunnel rules need Advanced Cloud Firewall.
- **ZDX:** tier choice (from a subscription when listed, else picked), ZDX Standard POV template, call-quality apps need Advanced, M365 Microsoft-only, Lite no probes; enforced in the dry run too.
- **SKU printout:** labels for every known SKU.

### 2.6.0
- **API keys per POV (memory only):** "Add key and switch" on each POV page, automatic tenant switch when a POV is opened, key count in the header, **Forget key**. Sessions expire after 12 hours idle instead of 1 hour after sign-in. Nothing is written to disk.
- **Prove it** (`server/v2/prove.js`, `POST /api/v2/prove` with `type`, `GET /api/v2/prove/catalog`): URL filtering, threat, cloud apps, firewall (destination, port, protocol), DNS and DoH; built-in destinations plus your own; on every runbook test and on the POV page's new **Prove it & test kit** tab.
- **Test kit** (`server/v2/test-kit.js`, `GET /api/v2/test-kit`, `GET /api/v2/test-kit/file/:id`): follows the POV scope (else what was created, else licences). DLP per vertical + generic PII, EICAR + AMTSO links, unique sandbox PDF.
- **ZPA bulk delete:** new order (detach from segment group first; access → app protection → isolation policy → isolation profile → app protection profile → timeout → PRA console → app segment → segment group → server group → connector group → provisioning key), policy rules split by type, per-object "used by", unselected dependencies held back with "Select it too", knock-on skips.
- **Readiness:** API permissions per product from the token's `service-info` claim and the ZIA / ZPA / ZCC role definitions (`server/v2/permissions.js`); SKU printout with CSV and print (`skuTable` in `licences.js`); edition detection hook for Sandbox / DLP Standard vs Advanced (SKU ids pending).
- **Fixes:** the Active POVs list refreshes when you open it; link buttons are no longer underlined; the bulk manager's columns no longer wrap mid-word.

### 2.5.2
- **Fix: Allow in ZIA now includes Claude (CLAUDE_AI, ANTHROPIC_AI), OpenAI, Grok AI and Glean.** On ZTH, `availableActions` returns an empty list for these apps, but ZIA accepts them with `ALLOW_AI_ML_WEB_USE` (verified live). An empty list is no longer treated as "no Allow"; an app is left out only when ZIA lists actions and Allow is not among them.

### 2.5.1
- **AI compliance profile** for AI Guard: HIPAA, HITRUST, PCI DSS, GDPR, CJIS, FERPA, SOX, NIST 800-171, NIST 800-53 or General. The default comes from the POV baseline.
  - It creates detection policy `<prefix>-AIG-Compliance` with prompt and response detectors and the profile's PII entities.
  - It creates policy control `<prefix>-AIG-Compliance-Apps` for the LLM providers of the apps sent to AI Guard, placed after the existing controls.
  - Monitor (the default) or Block per POV. Prompt injection, malicious URLs and hidden text are always blocked.
- **Allow in ZIA:** you pick the AI apps to allow above Block / Caution / Isolate rules.
  - `<prefix>-AIG-Allow-AI` (Cloud App Control, AI & ML, order 1). Apps are checked against ZIA's available actions first.
  - When a URL rule would stop the apps, `<prefix>-AIG-Allow-URL` (a custom URL category and an Allow rule at order 1).
  - The dry run names the rules it overrides for those apps.
- **Fix:** the ZTH tier's `Caution-AI` URL rule targeted `OTHER_INFORMATION_TECHNOLOGY`, which also cautioned `*.cloud.microsoft`. It now targets `AI_ML_APPS`.
- **Restore** handles AI Guard objects (`/aiguard/v1`) as well as ZIA ones.
- **POV Tests:** added *AI compliance profile catches sensitive data* and *Sanctioned AI apps allowed*.
- **Verified live on ZTH:**
  - a policy create needs both detector lists
  - accepted detectors and actions
  - the order of policy controls
  - the full create, re-run, Monitor → Block and cleanup cycle

### 2.5.0
- **AI Guard** (a licensed SKU that needs ZIA):
  - It is a fourth product on *Build the POV*. Turning it on turns ZIA on; ZIA can run without it.
  - The guided step comes after Internet Access, and also has its own page under ZIA.
- **Checks:**
  - The AI Guard API is reachable (`GET /aiguard/v1/detections/policies`, the "zguard" check).
  - The Gen AI Security subscription (`ZS_DP_GEN_AI`).
  - The existing Proxy Chaining certificates, AI Guard proxies and gateways.
- **Builds:**
  - the AI Guard CA (upload a `.pem` or reuse)
  - the proxy (`forward.prod.zsaiguard.net:9443` by default, `forward.zseclipse.net` accepted)
  - a `DSTN_DOMAIN` wildcard group of the AI apps
  - a QUIC Block/ICMP firewall rule
  - an SSL **Inspect** rule at order 1, above every Do Not Decrypt rule (including *Office 365 One Click*)
  - Gen AI prompt capture for the chosen apps
  - a Proxy Chaining forwarding rule to the gateway
- **Manual gateway step:** proxy gateways are read-only in the API, so the gateway is shown as a *Manual step* with the portal settings, and the forwarding rule follows on the next run.
- **Reuse:** if ZIA already has an AI Guard proxy and gateway, choosing its certificate reuses them.
- **Records and follow-ups:**
  - Runs, the summary report, POV Tests (chain, Copilot, QUIC) and Restore include AI Guard.
  - The uploaded certificate is never logged and is kept in the POV only as "uploaded".
  - Follow-ups added: AI Guard portal settings, WebSocket inspection for Copilot, `NODE_EXTRA_CA_CERTS` for Claude Code.
- **Light theme:** green on white is the default; dark mode is a toggle in the sidebar.
- **About page:** the tool, the author (Steven Hajny, Zscaler Distinguished Sales Engineer, linkedin.com/in/stevenzhajny) and the version history.
- **Line icons** replace the emoji in the sidebar and on the product cards.
- **New API:** `GET /api/v2/aiguard/context`, `POST /api/v2/aiguard/plan`, `POST /api/v2/aiguard/apply`.

### 2.4.0
- **Active POVs** (sidebar): each POV is a local folder (`ZTP-Wizard/povs/<id>/pov.json`). It holds:
  - the plan
  - the exact resume point of the guided flow
  - every run (ledger, restore point)
  - test results and customer success criteria
  - the timeline (kickoff, check-ins, end), notes and follow-ups (the wizard adds its own).
- **Status:** moves on by itself (Planning → Built after the first apply → Testing after the first test result) and can be set by hand. A POV untouched for 7 days is flagged quiet.
- **POV home:** Overview, What the tool did, Tests & success criteria, Timeline & notes, with export, Save as template and Archive.
- **Tenant guard:**
  - A POV stores only its vanity domain and cloud.
  - Opening it while signed in to another tenant is refused.
  - When signed out, picking a POV pre-fills that tenant's sign-in.
- **No secrets are written:** credentials, provisioning keys, tamper / one-time passwords and tokens are scrubbed. A resumed POV gets a new tamper password and says so.
- **Saved templates** of a POV's choices (no customer, tenant, prefix, host names or secrets), and New POV from a template.
- **New API:**
  - `/api/v2/povs`: list, create, open, close, update, archive, export, import.
  - `/api/v2/pov-templates`.
  - On this computer, the POV list can be read before signing in.
- **Fix:** date fields follow the dark theme.

### 2.3.1
- **Private Access:** the application name, destinations and TCP / UDP ports are editable in the ZPA table, for preset apps and CSV uploads. Validation runs as you type. **+ Add application** adds a row by hand.
- **Layout:** the interface adapts to the window size:
  - The content column fills the window.
  - Wide tables scroll inside their card instead of spilling past it.
  - The ZPA table's fields shrink to fit.
  - Fields stack on narrow windows.
  - Checked at 1024, 1366 and 1920 px.

### 2.3.0
- **Guided POV:** Tenant readiness → Build the POV (ZIA / ZPA / ZDX) → Customer intake → Client Connector → Internet Access → Private Access → Digital Experience → one dry run and apply. The existing wizards run in guided mode.
- **Customer intake:** name, prefix (generated from the name, editable), internal domain (saved for ZPA), preset and baseline. The global prefix bar has been removed.
- **Presets:**
  - ZPA gets a `*.domain` wildcard plus Active Directory, file shares, intranet and an RDP jump host, then the vertical's apps.
  - ZDX gets apps for the market segment, plus Outlook Online.
  - New Education preset.
- **Licensing:** the whole tenant is compared with a fully licensed POV tenant.
  - Missing core licences are cautions; optional ones are info.
  - Trials ending within 21 days are flagged.
  - ZPA AppProtection / PRA flags are checked.
- **One Bulk Rule Manager** for ZIA, ZPA and ZDX, above Policy Catalog.

### 2.2.0
- **POV Start:**
  - Tenant readiness.
  - Customer intake with presets.
  - One dry run / one apply across the products in scope.
  - Live progress.
- **POV Tests:** a runbook with Pass / Fail / Skip, *Prove it* for URLs, and a synthetic DLP test kit.
- **Client Connector:** a Devices & Install page with one-time passwords and the Deployment Toolkit install builder (MSI / EXE / macOS parameters, `.bat` / `.command` scripts).
- **Private Access:**
  - access policy for everyone
  - Browser Access
  - POV isolation profile (copy / paste, upload / download, printing, watermark).
- **Restore & Drift:** snapshots of every ZIA / ZPA apply, restore after a dry run, and a drift check with before / after values.
- **Also:** field-level differences in dry runs, rate-limit countdowns with automatic retry, rule search / filter / shortcuts, and an update badge.

### 2.1.0
- **ZIA:**
  - The SSL inspect-remaining rule is always last (below *Zscaler Recommended Exemptions*) with TLS 1.2 minimum.
  - DoH is inspected, with risky lookups blocked.
  - DNS goes to the Zscaler Trusted Resolver.
  - SSH / RDP / FTP to and from high-risk countries is dropped.
- **ZPA:**
  - timeout policy
  - AppProtection inspection (OWASP CRS, tenant's current version)
  - browser isolation policy
  - optional PRA RDP / SSH consoles.
- **Client Connector:** a tamper protection password for logout, exit, uninstall and turning off ZIA / ZPA / ZDX.
- **ZDX:** Teams, Zoom and Webex in the POV template (Zoom / Webex are skipped without a prefix).

### 2.0.0
- **Everywhere:**
  - A global prefix, with update-in-place re-runs.
  - A mandatory dry run (Create / Update / No change); an apply that doesn't match it is refused.
  - Automatic ZIA activation.
  - Licensing read from the tenant.
  - A summary report.
- **ZIA:**
  - Scope → Baseline Framework (9 compliance frameworks or Strict / Balanced / Permissive / Zero Trust Hospital) → Rules → Dry run → Apply.
  - DLP Monitor / Block with custom dictionaries, Endpoint DLP, Sandbox Standard / Advanced, AI Prompt Capture and UCaaS.
  - Granular Cloud App Control.
  - Isolate for Miscellaneous / Unknown.
  - ATP defaults.
- **Client Connector:**
  - Predefined bypass apps read live.
  - VPN / IP / DNS lists validated.
  - ZPA reauthentication on.
  - Two IPv6 switches.
- **ZPA (new):** a wizard creating the connector group, provisioning key, segment and server groups, and application segment(s). Optional CSV bulk upload.
- **Bulk managers** for ZPA and ZDX.
- **Standalone builds** for Windows x64, macOS Apple silicon and macOS Intel.

### Fixed during live testing (2.x)
- **ZIA:**
  - ZIA API sessions that end before the token are renewed.
  - A failed rule gives back its order.
  - Timed-out reads and writes are retried once.
  - Descriptions are clamped to 255 bytes.
  - Cloud App Control actions and Cloud Sandbox file types match what ZIA accepts.
  - DNS gateway redirects use `REDIR_REQ_KEEP_SENDER`.
- **ZCC:**
  - A domain in an IP list is refused in the dry run.
  - Re-runs report No change correctly.
  - Rate-limit waits are capped with a clear message.
- **ZPA:**
  - Subnet + Continuous health checks are refused in the dry run.
  - Policy rules are read through `/policySet/rules/policyType/…` (no duplicates on re-run).
  - Inspection profiles use the tenant's current OWASP version.
  - Isolation profiles are created through the Cloud Browser Isolation API.
- **Standalone:** the first Mac build crashed at start because of the build machine's log folder.

## v1.9.0 — 2026-10-14

### ✨ New
- **Rules step (was Allow / Block):** every rule in every ZIA policy type has an on/off switch, with *All on / All off* per type. Switched-off rules are not created, and the plan lists them.
- **Isolate for URL rules:** next to Allow / Block, any URL rule can be set to Isolate (Cloud Browser Isolation).
- **Isolation profile picker** on Customize. It defaults to the tenant's Default Isolation Profile; **↻ Refresh** loads profiles created later in the Isolation portal. It is used by Isolate rules and Sandbox *Quarantine & Isolate*. 1.8 picked a profile on its own, through an endpoint that returns 404, so Quarantine & Isolate always fell back to Quarantine.
- **SSL interception certificate picker** on Customize, for the Inspect rules the run creates. The list comes from the tenant's intermediate CA certificates, plus certificates already used by rules, plus manual ID entry.
- **SSL Certificate Manager** (new ZIA page): shows each SSL rule's certificate. Select rules, preview, then move them between certificates in bulk and activate.
- **Frameworks:**
  - *Save framework* downloads `.ztp-framework.json`.
  - *Load a saved framework* applies it in another tenant; isolation profile and certificate are matched by name.
  - *Capture this tenant's policies* reads the tenant's rules (URL with custom categories, Firewall, SSL, Sandbox, DNS, File Type) into a framework (read-only).

### 🐛 Fixed (found on live tenants)
- Rule names longer than 31 characters were rejected; names are now shortened.
- A URL category the tenant doesn't have failed the whole rule; missing categories are now left out with a warning.
- Deprecated firewall network applications were rejected ("Deprecated network applications are not allowed"); they are dropped, and a rule left with no applications is skipped rather than created as match-all.
- SSL rules failed with "Rule with rank 7 is not allowed at order 1"; they now go right after Zscaler's predefined rules, or at the end if the tenant refuses that spot.
- Sandbox rules failed with "ANY/NONE/null are not valid entries"; file types and protocols are now named explicitly.
- A Do Not Inspect rule left with no categories is skipped (it would have exempted all traffic).

## v1.8.2 — 2026-10-12

### 🐛 Fixed
- **ZDX wizard failed on brand-new ZDX tenants:** the dry run stopped with `Custom app "zscaler.com": collection — No "Custom Apps Collection" in this tenant`. A new ZDX tenant only has the *Unified Communication* and *Predefined Apps* collections; ZDX creates the *Custom Apps Collection* when the first custom app is added in the portal, and the API requires every custom app to belong to a collection. The wizard now plans a **ZDX tenant setup** step that creates the missing collection first (`POST /zdx/v1/config/collections`), then creates the apps in it. If the setup step fails, the apps are skipped so nothing half-built is left behind. The same applies to a missing *Predefined Apps Collection*. Verified live on a fresh tenant.

## v1.8.1 — 2026-10-12

### 🐛 Fixed
- **macOS profiles failed on every tenant except ZTH:** creating a macOS app profile, and with it the forwarding profile created in the same run, failed on other tenants. The macOS *Zscaler POV Best Practice* template set notification template ID 2221, which exists only in the ZTH lab tenant. ZCC rejects the whole profile (`{"success":"false"}`) when the ID doesn't exist, and the wizard then rolled back the new forwarding profile, so both looked broken. The setting is removed, and new macOS profiles keep the portal default (Legacy Notification Settings). The macOS template now has 16 settings. Reproduced and verified on a second tenant.

## v1.8.0 — 2026-10-12

### ✨ New: Digital Experience (ZDX) module
- **Set up probes:** a guided Template → Applications & Probes → Review → Dry Run → Apply flow, the same as the ZIA and Mobile Admin wizards.
- **Zscaler POV Best Practice template:** Microsoft Login (Zscaler predefined app) and zscaler.com (custom app), each with a Web probe and a CloudPath probe, for all users.
- **Predefined apps:** turn on any Zscaler-maintained app (Microsoft 365, Teams, SharePoint, OneDrive, Zoom, Okta, Box, Salesforce, ServiceNow, Webex). Apps not yet set up are created with the customer's tenant prefix, and ZDX adds its own probes.
- **Custom apps:** add any URL with a Web probe and an optional CloudPath probe; choose the interval and CloudPath protocol.
- **Dry run:** shows the tenant's current state and the exact steps in order; anything already on is skipped.
- **Apply:** reads every app and probe back to verify it, and removes a custom app again if any of its steps fail.
- **Manage apps & probes:** turn apps and probes on or off, delete custom apps and probes (name confirmation, CloudPath before Web).
- **API routes:** `/api/zdx/catalog`, `/api/zdx/dryrun`, `/api/zdx/apply`, `/api/zdx/overview`, plus app and probe activate / deactivate / delete.

Requires the ZDX scope on the OneAPI client.

## v1.7.1 — 2026-10-12

### Changed
- **Wording follows the Zscaler POV best practice guide:** the Mobile Admin create wizard is now titled *Create Zscaler Client Connector App Profile and Forwarding Profile* and describes what it builds as the common Mobile Admin settings for Client Connector.
- **Templates renamed:** the Best Practice templates (forwarding profile, Windows and macOS app profiles) are now called **Zscaler POV Best Practice**. No screen refers to the lab reference profiles any more.
- **Steps explain the concepts:** the Forwarding Profile step explains what a forwarding profile is, and the App Profile step explains what an app profile is.
- **macOS creates its own forwarding profile:** macOS now also defaults to creating a new forwarding profile instead of linking an existing one named "MAC", so it works the same on any tenant.
- **Notification template flagged:** the macOS notification template setting (ID 2221) is marked **REVIEW**, because template IDs differ per tenant.

## v1.7.0 — 2026-10-11

This release covers everything since **v1.5.2**: the Allow / Block step for ZIA policies (v1.6.0), and a Mobile Admin (Zscaler Client Connector) wizard that creates forwarding profiles and Windows / macOS app profiles from best-practice templates (v1.6.0 – v1.7.0). Every ZCC write path was verified against a live tenant.

### Upgrade
1. Stop the running wizard.
2. Pull this release (or download the source zip) over your existing folder. Your `logs/` folder is kept.
3. Run `npm start`, then hard-refresh the browser (Ctrl+Shift+R). The header should show **v1.7.0**.

No new dependencies.

---

### ✨ New

#### Mobile Admin: create a forwarding profile first, then the app profile (v1.7.0)
- **The create flow is now:** Platform → **Forwarding Profile** → App Profile → Customize → Review → Dry Run → Apply. The forwarding profile comes first because every app profile has to point at one.
- **New or existing:** on the forwarding step you can **create a new forwarding profile** or **link an existing one**.
  - Windows defaults to creating a new one.
  - macOS defaults to the existing **MAC** forwarding profile.
- **Best Practice forwarding template:** built from the reference **"Windows"** forwarding profile. It has 8 settings, each of which can be switched off:
  - ZIA: Tunnel on every network type (On-Trusted, VPN-Trusted, Off-Trusted, Split VPN-Trusted). The portal default is Tunnel with Local Proxy.
  - Redirect web traffic to the Client Connector listening proxy.
  - Use Z-Tunnel 2.0 for proxied web traffic.
  - Drop IPv6 traffic, including on IPv6-only networks. Flagged **REVIEW**.
  - Latency-based ZEN selection.
  - No automatic configuration script (PAC) in the system proxy.
  - ZPA: Tunnel on VPN-Trusted networks.
  - ZPA latency-based server selection.
- **Portal Default (blank) forwarding template:** creates exactly what the portal creates with defaults.
- **What Apply does:**
  1. Creates the forwarding profile and reads back every setting.
  2. Creates the app profile, links it to the new forwarding profile and confirms the link.
  3. If the app profile fails, deletes the new forwarding profile again, so a failed run leaves nothing behind.
- **Dry run and review show both profiles:** the dry run lists separate pre-flight checks for each (name valid, name not already used, template) and the create order. Review shows both profiles and every setting with its portal default.
- **Delete forwarding profiles** from *Edit existing profiles*. The delete is refused while any Windows or macOS app profile still uses the forwarding profile.

#### Mobile Admin: macOS app profiles (v1.6.1)
- **Platform picker:** choose Windows or macOS in the create wizard.
- **macOS Best Practice template:** built from the reference **MAC** app profile. It has 17 settings:
  - SSL certificate, block iCloud Private Relay, fail-close on tunnel exit off.
  - Recommended PAC URL, domain inclusions `*`, prioritize DNS exclusions off.
  - Flow-based tunnel, reconnect on wake.
  - Teams / Zoom / Windows 365-AVD IP bypass.
  - Notification framework, switch focus to notifications, notification template.
  - Re-enable Internet Security after 60 minutes.
  - Modern UI.
  - Local packet capture on, extra automatic packet capture settings off.
  - Applies to all users.
- **Manual settings:** settings the public API does not accept are marked **MANUAL**. Today that is macOS *Modern UI*. After create, the wizard tells you exactly what to set in the portal.
- **macOS profiles listed for delete** in *Edit existing profiles*.

#### Mobile Admin: create Windows app profiles from a template (v1.6.0)
- **New flow:** *Create from template* follows the same Template → Customize → Review → Dry Run → Apply flow as the ZIA wizard.
- **Windows Best Practice template:** built from the reference **PerfectPolicy** app profile. It has 12 settings:
  - SSL certificate, WFP driver, Zscaler CLI.
  - Prioritize IPv4, parallel IPv4/IPv6 setting.
  - Domain profile detection, domain inclusions `*`.
  - Microsoft 365 / Teams / Zoom / SharePoint / Exchange / Windows 365-AVD IP bypass.
  - Notification framework, switch focus to notifications.
  - ZPA re-authentication notice 30 minutes before expiry.
  - Applies to all users.
- **Portal Default (blank) app profile template:** creates exactly what the portal creates with defaults.
- **Customize:** set the name and description, choose whether the profile is enabled after creation (off by default), and switch each template setting on or off.
- **Review:** every setting with its new value, the portal default, and what it does.
- **Dry run** (read-only):
  - Checks the name is valid and not already used.
  - Checks the forwarding profile exists.
  - Checks the bypass app definitions exist in your tenant.
  - Shows where the new profile lands in the rule order, directly above Default.
- **Apply:** creates the profile, reads it back and verifies every setting. Logged as `ZCC_DRY_RUN` / `ZCC_APPLY` in the audit log.
- **Delete app profiles** from *Edit existing profiles*. You have to confirm the exact profile name, and Default is protected.

#### ZIA: Allow / Block step (v1.6.0)
- **New step after Customize:** choose **Tier default / Allow all / Block all** for each policy type: URL Filtering, Cloud Firewall, DNS, File Type Control, Cloud App Control and DLP.
- **Per-rule overrides:** expand a policy type to flip individual rules between Allow and Block.
- **Weakening warnings:** rules set to Allow that the tier would restrict are flagged **WEAKENED** in Review and in the Dry Run, and logged as `ACTION_OVERRIDES` at apply time.
- **Locked baseline rules:** `ZTP-Allow-Web` and `ZTP-Allow-NTP` are locked, so baseline internet access can't be blocked by accident.

#### New API routes
| Method | Route | Purpose |
|---|---|---|
| GET | `/api/zcc/fwd-templates` | Forwarding profile templates |
| POST | `/api/zcc/forwarding-profiles/dryrun` | Plan a forwarding profile (read-only) |
| POST | `/api/zcc/forwarding-profiles` | Create + verify a forwarding profile |
| DELETE | `/api/zcc/forwarding-profiles/:id?confirmName=` | Delete (refused while in use) |
| GET | `/api/zcc/templates/:platform` | App profile templates (`windows` / `macos`) |
| GET | `/api/zcc/app-profiles/:platform` | List app profiles for a platform |
| POST | `/api/zcc/app-profiles/:platform/dryrun` | Plan an app profile (and optional new forwarding profile) |
| POST | `/api/zcc/app-profiles/:platform` | Create + verify (forwarding profile first when `newForwardingProfile` is set) |
| DELETE | `/api/zcc/app-profiles/:id?confirmName=&platform=` | Delete an app profile |

---

### 🐛 Fixed
- **App profile PATCH was rejected:** *Edit existing profiles* sent flat keys, and ZCC answered HTTP 400 "No valid fields". It now sends settings nested in `policyExtension` with the required `policyId` and `deviceType`.
- **Silent ZCC failures were reported as success:** ZCC write endpoints answer HTTP 200 with `{"success":"false"}` when they reject a body. All ZCC writes now check this and show a real error:
  - app profile create, update, PATCH, activate and delete
  - forwarding profile edit, create and delete
- **App profile create never worked:** minimal or SDK-shaped create bodies were always rejected. Creates now send the full body the Mobile Admin portal sends, captured from the console for Windows and macOS.
- **Forwarding profile create returned HTTP 400:** ZCC only creates when the body carries `id: "-1"`. The client now sends it.
- **Linked forwarding profile was read from the wrong field:** ZCC returns the link as `onNetPolicy`, not `forwardingProfileId`. The app profile list, verification and the in-use check now read `onNetPolicy`.
- **Alert banners cut off bold text:** banners with bold words wrapped badly. They now render correctly.

### ⚠️ Known limitations
- **macOS Modern UI can't be set through the API:** the public ZCC API ignores it on create, update and PATCH. The wizard marks it MANUAL and reminds you to set it in the portal.
- **Notification template ID is tenant-specific:** the macOS template uses ID 2221 from the reference tenant. Change it, or switch the setting off, for other tenants.
- **Reference profile IDs come from the ZTH lab tenant:** PerfectPolicy, MAC, "Windows" forwarding profile and the MAC forwarding profile (39325). Templates are matched by setting, not by ID. The only ID-based link is the recommended MAC forwarding profile, which falls back to matching by name.

## Earlier releases

See the Version History table in README.md for v1.5.2 and earlier.
