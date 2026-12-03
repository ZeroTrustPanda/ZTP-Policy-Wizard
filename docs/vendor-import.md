# Import from an existing vendor (2.12)

On the Internet Access scope step, **Import from an existing vendor** reads the customer's current web-security policy from the file their vendor exports, maps it to Zscaler, and shows every item for review before anything goes into the plan. The kept items are added to the same dry run and apply as the rest of the POV, are named `PREFIX-MIG-…`, and Undo removes them.

Nothing is sent to the old vendor: the wizard reads files you upload. No vendor credentials are needed.

## What to export

| Vendor | How to export | Files |
|---|---|---|
| **Palo Alto Networks** (NGFW or Panorama) | Device (or Panorama) › Setup › Operations › **Export named configuration snapshot** › `running-config.xml` | One XML file |
| **Fortinet FortiGate** | Admin menu › Configuration › **Backup** › Local PC, **encryption off** | One `.conf` file |
| **Cisco Secure Access** | With a Secure Access API key: `GET /policies/v2/rules`, `GET /policies/v2/destinationlists` and each list's `/destinations`, and the content categories list. Or download each destination list as CSV (Resources › Destination Lists). | Several `.json` / `.csv` files, uploaded together |
| **Netskope** | REST API v2: `GET /api/v2/policy/urllist` and `GET /api/v2/profiles/customcategories`; Policies › Real-time Protection › Export › **JSON** | Several `.json` files, uploaded together |

Files up to 35 MB in total. For a very large Panorama, export the device group that carries the internet policy.

## What is read and where it goes

| Old vendor | Zscaler |
|---|---|
| Custom URL categories, URL lists, URL filter tables, destination lists | Custom URL categories `PREFIX-MIG-<name>` with the same hosts. `*.example.com` becomes `.example.com`; paths are kept; IPv4 addresses and CIDRs go to the category's IP ranges. |
| The URL filtering profile in use (the one most allow rules use) | One URL Filtering rule per action: `PREFIX-MIG-Block-Categories`, `-Caution-Categories`, `-Isolate-Categories`, `-Allow-Categories` (allow only for custom categories). |
| Rules that match URL categories (Palo security rules with categories, Cisco access rules, Netskope Real-time Protection rules) | One URL Filtering rule each, `PREFIX-MIG-URL-<rule>`. |
| Decryption rules and SSL exemptions (Palo no-decrypt rules, FortiGate SSL/SSH profile exemptions, Cisco do-not-decrypt lists) | SSL Inspection Do Not Inspect rules `PREFIX-MIG-SSL-<rule>`, above Inspect-Remaining. |
| Firewall rules with apps, ports, IP destinations or countries | Cloud Firewall rules `PREFIX-MIG-FW-<rule>` (apps to Zscaler network applications, ports to custom network services, country objects to destination countries). Block rules are kept by default; allow rules are listed for review, because Zscaler's default firewall rule already allows what the POV does not block. |
| Cloud app controls (Netskope apps, Cisco application rules) | Listed only. Set those apps' actions in Cloud App Control on the Rules step. |

Order in ZIA: imported URL rules go first in URL Filtering, because they carry the customer's own decisions; imported SSL exemptions sit above Inspect-Remaining; imported firewall rules come after the POV's.

## Category mapping

Each vendor category is mapped to Zscaler URL categories with a confidence shown in the review:

- **Exact**: same meaning (for example PAN-DB `gambling` → Gambling, FortiGuard 36 News and Media → News and Media).
- **Check**: the nearest Zscaler category, or some entries were left out (for example FortiGuard Dating → Other Society and Lifestyle, a regex in a URL list).
- **Review**: carried over only if you tick it (allow firewall rules, decrypt rules, disabled rules).
- **Covered by ATP**: security categories (malware, phishing, command and control, spam, crypto mining). Advanced Threat Protection is on in every POV, so no URL rule is needed.
- **Not mapped**: nothing in Zscaler URL filtering matches (Palo Alto risk ratings, FortiGuard "Secure Websites", private IP ranges). Pick a category in the review or leave it out.

Every category row can be pointed at another Zscaler category and given another action in the review. Categories the tenant does not have are reported and left out.

## Checks before the dry run

- Wildcards in the middle of a host (`*bad*.example`) and regular expressions are left out and counted: ZIA custom categories take hosts with an optional leading `.`, and paths.
- The total number of custom URLs is checked against ZIA's 25,000 limit.
- Rule names are shortened to ZIA's 31 characters; names that collide get a number.
- External dynamic lists (Palo) are fetched by the firewall and are not in the export: they are listed so their entries can be added by hand.
- An encrypted FortiGate backup cannot be read: back up again with encryption off.
- IPv4 addresses and CIDRs in a URL list go to the category's IP ranges, which need Zscaler's custom IP ranges feature. On a tenant without it, the category is created with its host names only and the apply lists the ranges that were left out (put them in a firewall destination group, or ask Zscaler to enable the feature).
