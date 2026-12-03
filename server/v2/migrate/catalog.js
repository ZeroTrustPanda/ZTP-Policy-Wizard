/**
 * v2.12 vendor import: Zscaler URL categories and the maps from Palo Alto, Fortinet, Netskope and Cisco categories to them.
 *
 * Zscaler ids come from the ZIA API reference (Firewall Filtering Rules: destIpCategories / URL categories). At run time the
 * tenant's own list (GET /urlCategories/lite) is preferred, so a category the tenant does not have is reported instead of sent.
 *
 * Every map entry is [zscalerIds, confidence]:
 *   'exact'  same meaning
 *   'close'  nearest Zscaler category; worth a look in the review
 *   'atp'    a security category: covered by Advanced Threat Protection, which every POV turns on (no URL rule needed)
 *   'none'   nothing in Zscaler URL filtering matches (left out, with the reason)
 */
'use strict';

// Zscaler URL categories: id → display name (security categories marked atp: they are not used in URL Filtering rules)
const ZIA = {
  OTHER_ADULT_MATERIAL: 'Other Adult Material', ADULT_THEMES: 'Adult Themes', LINGERIE_BIKINI: 'Lingerie/Bikini', NUDITY: 'Nudity',
  PORNOGRAPHY: 'Pornography', SEXUALITY: 'Sexuality', ADULT_SEX_EDUCATION: 'Adult Sex Education', K_12_SEX_EDUCATION: 'K-12 Sex Education',
  SOCIAL_ADULT: 'Social Adult', OTHER_BUSINESS_AND_ECONOMY: 'Other Business and Economy', CORPORATE_MARKETING: 'Corporate Marketing',
  FINANCE: 'Finance', PROFESSIONAL_SERVICES: 'Professional Services', CLASSIFIEDS: 'Classifieds', TRADING_BROKARAGE_INSURANCE: 'Trading, Brokerage, Insurance',
  OTHER_DRUGS: 'Other Drugs', MARIJUANA: 'Marijuana', OTHER_EDUCATION: 'Other Education', CONTINUING_EDUCATION_COLLEGES: 'Continuing Education/Colleges',
  HISTORY: 'History', K_12: 'K-12', REFERENCE_SITES: 'Reference Sites', SCIENCE_AND_TECHNOLOGY: 'Science/Technology',
  OTHER_ENTERTAINMENT_AND_RECREATION: 'Other Entertainment/Recreation', ENTERTAINMENT: 'Entertainment', TELEVISION_AND_MOVIES: 'Television/Movies',
  MUSIC: 'Music', STREAMING_MEDIA: 'Streaming Media', RADIO_STATIONS: 'Radio Stations', GAMBLING: 'Gambling', OTHER_GAMES: 'Other Games',
  SOCIAL_NETWORKING_GAMES: 'Social Networking Games', OTHER_GOVERNMENT_AND_POLITICS: 'Other Government and Politics', GOVERNMENT: 'Government',
  POLITICS: 'Politics', MILITARY: 'Military', HEALTH: 'Health', OTHER_ILLEGAL_OR_QUESTIONABLE: 'Other Illegal or Questionable',
  COPYRIGHT_INFRINGEMENT: 'Copyright Infringement', COMPUTER_HACKING: 'Computer Hacking', QUESTIONABLE: 'Questionable', PROFANITY: 'Profanity',
  MATURE_HUMOR: 'Mature Humor', ANONYMIZER: 'Anonymizer', OTHER_INFORMATION_TECHNOLOGY: 'Other Information Technology', TRANSLATORS: 'Translators',
  IMAGE_HOST: 'Image Host', FILE_HOST: 'File Host', SHAREWARE_DOWNLOAD: 'Shareware Download', WEB_BANNERS: 'Web Banners', WEB_HOST: 'Web Host',
  WEB_SEARCH: 'Web Search', PORTALS: 'Portals', SAFE_SEARCH_ENGINE: 'Safe Search Engine', CDN: 'CDN', OSS_UPDATES: 'OS and Software Updates',
  DNS_OVER_HTTPS: 'DNS Over HTTPS Services', OTHER_INTERNET_COMMUNICATION: 'Other Internet Communication', INTERNET_SERVICES: 'Internet Services',
  DISCUSSION_FORUMS: 'Discussion Forums', ONLINE_CHAT: 'Online Chat', EMAIL_HOST: 'Web Mail', BLOG: 'Blogs', P2P_COMMUNICATION: 'Peer-to-Peer Site',
  REMOTE_ACCESS: 'Remote Access Tools', WEB_CONFERENCING: 'Web Conferencing', JOB_SEARCH: 'Job/Employment Search',
  MILITANCY_HATE_AND_EXTREMISM: 'Militancy/Hate and Extremism', OTHER_MISCELLANEOUS: 'Other Miscellaneous', MISCELLANEOUS_OR_UNKNOWN: 'Miscellaneous or Unknown',
  NEWLY_REG_DOMAINS: 'Newly Registered Domains', NON_CATEGORIZABLE: 'Non-Categorizable', NEWS_AND_MEDIA: 'News and Media', OFFICE_365: 'Office 365',
  OTHER_RELIGION: 'Other Religion', TRADITIONAL_RELIGION: 'Traditional Religion', CULT: 'Cult', ALT_NEW_AGE: 'Alternative Beliefs',
  OTHER_SECURITY: 'Other Security', ADWARE_OR_SPYWARE: 'Adware/Spyware Sites', ENCR_WEB_CONTENT: 'Encrypted Web Content', MALICIOUS_TLD: 'Suspicious Domains',
  DYNAMIC_DNS: 'Dynamic DNS Host', OTHER_SHOPPING_AND_AUCTIONS: 'Other Shopping and Auctions', SPECIALIZED_SHOPPING: 'Online Shopping',
  REAL_ESTATE: 'Real Estate', ONLINE_AUCTIONS: 'Online Auctions', OTHER_SOCIAL_AND_FAMILY_ISSUES: 'Other Social and Family Issues', SOCIAL_ISSUES: 'Social Issues',
  FAMILY_ISSUES: 'Family Issues', OTHER_SOCIETY_AND_LIFESTYLE: 'Other Society and Lifestyle', ART_CULTURE: 'Art/Culture', ALTERNATE_LIFESTYLE: 'Lifestyle',
  HOBBIES_AND_LEISURE: 'Hobbies/Leisure', DINING_AND_RESTAURANT: 'Dining/Restaurant', ALCOHOL_TOBACCO: 'Alcohol/Tobacco', SOCIAL_NETWORKING: 'Social Networking',
  SPECIAL_INTERESTS: 'Special Interests/Social Organizations', SPORTS: 'Sports', TASTELESS: 'Tasteless', TRAVEL: 'Travel', VEHICLES: 'Vehicles',
  VIOLENCE: 'Violence', WEAPONS_AND_BOMBS: 'Weapons/Bombs', AI_ML_APPS: 'AI & ML Applications', GENERAL_AI_ML: 'General AI & ML',
  NEWLY_REVIVED_DOMAINS: 'Newly Revived Domains'
};
const name = (id) => ZIA[id] || id;

// ---------------- Palo Alto Networks (PAN-DB category names as they appear in the XML) ----------------
const E = 'exact', C = 'close', A = 'atp', N = 'none';
const PALO = {
  'abortion': [['SOCIAL_ISSUES'], C], 'abused-drugs': [['OTHER_DRUGS'], E], 'adult': [['OTHER_ADULT_MATERIAL', 'ADULT_THEMES', 'PORNOGRAPHY'], E],
  'alcohol-and-tobacco': [['ALCOHOL_TOBACCO'], E], 'auctions': [['ONLINE_AUCTIONS'], E], 'business-and-economy': [['OTHER_BUSINESS_AND_ECONOMY', 'CORPORATE_MARKETING'], E],
  'command-and-control': [[], A], 'computer-and-internet-info': [['OTHER_INFORMATION_TECHNOLOGY'], E], 'content-delivery-networks': [['CDN'], E],
  'copyright-infringement': [['COPYRIGHT_INFRINGEMENT'], E], 'cryptocurrency': [['FINANCE'], C], 'dating': [['OTHER_SOCIETY_AND_LIFESTYLE', 'SOCIAL_ADULT'], C],
  'dynamic-dns': [['DYNAMIC_DNS'], E], 'educational-institutions': [['CONTINUING_EDUCATION_COLLEGES', 'K_12'], E], 'entertainment-and-arts': [['ENTERTAINMENT', 'ART_CULTURE'], E],
  'extremism': [['MILITANCY_HATE_AND_EXTREMISM'], E], 'financial-services': [['FINANCE'], E], 'gambling': [['GAMBLING'], E], 'games': [['OTHER_GAMES', 'SOCIAL_NETWORKING_GAMES'], E],
  'government': [['GOVERNMENT'], E], 'grayware': [[], A], 'hacking': [['COMPUTER_HACKING'], E], 'health-and-medicine': [['HEALTH'], E],
  'home-and-garden': [['HOBBIES_AND_LEISURE'], C], 'hunting-and-fishing': [['HOBBIES_AND_LEISURE'], C], 'insufficient-content': [['MISCELLANEOUS_OR_UNKNOWN'], C],
  'internet-communications-and-telephony': [['OTHER_INTERNET_COMMUNICATION'], E], 'internet-portals': [['PORTALS'], E], 'job-search': [['JOB_SEARCH'], E],
  'legal': [['PROFESSIONAL_SERVICES'], C], 'malware': [[], A], 'military': [['MILITARY'], E], 'motor-vehicles': [['VEHICLES'], E], 'music': [['MUSIC'], E],
  'newly-registered-domain': [['NEWLY_REG_DOMAINS'], E], 'news': [['NEWS_AND_MEDIA'], E], 'not-resolved': [['MISCELLANEOUS_OR_UNKNOWN'], C],
  'nudity': [['NUDITY'], E], 'online-storage-and-backup': [['FILE_HOST'], E], 'parked': [['MISCELLANEOUS_OR_UNKNOWN'], C], 'peer-to-peer': [['P2P_COMMUNICATION'], E],
  'personal-sites-and-blogs': [['BLOG'], E], 'philosophy-and-political-advocacy': [['POLITICS'], E], 'phishing': [[], A], 'private-ip-addresses': [[], N],
  'proxy-avoidance-and-anonymizers': [['ANONYMIZER'], E], 'questionable': [['QUESTIONABLE'], E], 'real-estate': [['REAL_ESTATE'], E],
  'recreation-and-hobbies': [['HOBBIES_AND_LEISURE'], E], 'reference-and-research': [['REFERENCE_SITES'], E], 'religion': [['TRADITIONAL_RELIGION', 'OTHER_RELIGION'], E],
  'search-engines': [['WEB_SEARCH'], E], 'sex-education': [['ADULT_SEX_EDUCATION'], E], 'shareware-and-freeware': [['SHAREWARE_DOWNLOAD'], E],
  'shopping': [['SPECIALIZED_SHOPPING', 'OTHER_SHOPPING_AND_AUCTIONS'], E], 'social-networking': [['SOCIAL_NETWORKING'], E], 'society': [['OTHER_SOCIETY_AND_LIFESTYLE'], E],
  'sports': [['SPORTS'], E], 'stock-advice-and-tools': [['TRADING_BROKARAGE_INSURANCE'], E], 'streaming-media': [['STREAMING_MEDIA'], E],
  'swimsuits-and-intimate-apparel': [['LINGERIE_BIKINI'], E], 'training-and-tools': [['OTHER_EDUCATION'], E], 'translation': [['TRANSLATORS'], E],
  'travel': [['TRAVEL'], E], 'unknown': [['MISCELLANEOUS_OR_UNKNOWN'], E], 'weapons': [['WEAPONS_AND_BOMBS'], E], 'web-advertisements': [['WEB_BANNERS'], E],
  'web-based-email': [['EMAIL_HOST'], E], 'web-hosting': [['WEB_HOST'], E], 'high-risk': [[], N], 'medium-risk': [[], N], 'low-risk': [[], N],
  'ransomware': [[], A], 'encrypted-dns': [['DNS_OVER_HTTPS'], E], 'real-time-detection': [[], A], 'artificial-intelligence': [['AI_ML_APPS'], E],
  'scanning-activity': [[], A], 'compromised-website': [[], A], 'remote-access': [['REMOTE_ACCESS'], E], 'marijuana': [['MARIJUANA'], E],
  'newly-observed-domain': [['NEWLY_REG_DOMAINS'], C]
};

// ---------------- Fortinet (FortiGuard web filter category ids) ----------------
const FORTI_NAMES = {
  1: 'Drug Abuse', 2: 'Alternative Beliefs', 3: 'Hacking', 4: 'Illegal or Unethical', 5: 'Discrimination', 6: 'Explicit Violence', 7: 'Abortion',
  8: 'Other Adult Materials', 9: 'Advocacy Organizations', 11: 'Gambling', 12: 'Extremist Groups', 13: 'Nudity and Risque', 14: 'Pornography',
  15: 'Dating', 16: 'Weapons (Sales)', 17: 'Advertising', 18: 'Brokerage and Trading', 19: 'Freeware and Software Downloads', 20: 'Games',
  23: 'Web-based Email', 24: 'File Sharing and Storage', 25: 'Streaming Media and Download', 26: 'Malicious Websites', 28: 'Entertainment',
  29: 'Arts and Culture', 30: 'Education', 31: 'Finance and Banking', 33: 'Health and Wellness', 34: 'Job Search', 35: 'Medicine', 36: 'News and Media',
  37: 'Social Networking', 38: 'Political Organizations', 39: 'Reference', 40: 'Global Religion', 41: 'Search Engines and Portals', 42: 'Shopping',
  43: 'General Organizations', 44: 'Society and Lifestyles', 46: 'Sports', 47: 'Travel', 48: 'Personal Vehicles', 49: 'Business',
  50: 'Information and Computer Security', 51: 'Government and Legal Organizations', 52: 'Information Technology', 53: 'Armed Forces',
  54: 'Dynamic Content', 55: 'Meaningless Content', 56: 'Web Hosting', 57: 'Marijuana', 58: 'Folklore', 59: 'Proxy Avoidance', 61: 'Phishing',
  62: 'Plagiarism', 63: 'Sex Education', 64: 'Alcohol', 65: 'Tobacco', 66: 'Lingerie and Swimsuit', 67: 'Sports Hunting and War Games',
  68: 'Web Chat', 69: 'Instant Messaging', 70: 'Newsgroups and Message Boards', 71: 'Digital Postcards', 72: 'Peer-to-peer File Sharing',
  75: 'Internet Radio and TV', 76: 'Internet Telephony', 77: 'Child Education', 78: 'Real Estate', 79: 'Restaurant and Dining',
  80: 'Personal Websites and Blogs', 81: 'Secure Websites', 82: 'Content Servers', 83: 'Child Sexual Abuse', 84: 'Web-based Applications',
  85: 'Domain Parking', 86: 'Spam URLs', 87: 'Personal Privacy', 88: 'Dynamic DNS', 89: 'Auction', 91: 'Newly Registered Domain',
  92: 'Charitable Organizations', 93: 'Remote Access', 94: 'Web Analytics', 95: 'Online Meeting', 96: 'Terrorism', 97: 'URL Shortening',
  98: 'Crypto Mining', 99: 'Potentially Unwanted Program', 100: 'Artificial Intelligence Technology', 101: 'Cryptocurrency', 0: 'Unrated'
};
const FORTI = {
  1: [['OTHER_DRUGS'], E], 2: [['ALT_NEW_AGE'], E], 3: [['COMPUTER_HACKING'], E], 4: [['OTHER_ILLEGAL_OR_QUESTIONABLE'], E], 5: [['MILITANCY_HATE_AND_EXTREMISM'], C],
  6: [['VIOLENCE'], E], 7: [['SOCIAL_ISSUES'], C], 8: [['OTHER_ADULT_MATERIAL', 'ADULT_THEMES'], E], 9: [['SPECIAL_INTERESTS'], C], 11: [['GAMBLING'], E],
  12: [['MILITANCY_HATE_AND_EXTREMISM'], E], 13: [['NUDITY'], E], 14: [['PORNOGRAPHY'], E], 15: [['OTHER_SOCIETY_AND_LIFESTYLE', 'SOCIAL_ADULT'], C],
  16: [['WEAPONS_AND_BOMBS'], E], 17: [['WEB_BANNERS'], E], 18: [['TRADING_BROKARAGE_INSURANCE'], E], 19: [['SHAREWARE_DOWNLOAD'], E], 20: [['OTHER_GAMES'], E],
  23: [['EMAIL_HOST'], E], 24: [['FILE_HOST'], E], 25: [['STREAMING_MEDIA'], E], 26: [[], A], 28: [['ENTERTAINMENT'], E], 29: [['ART_CULTURE'], E],
  30: [['OTHER_EDUCATION', 'CONTINUING_EDUCATION_COLLEGES'], E], 31: [['FINANCE'], E], 33: [['HEALTH'], E], 34: [['JOB_SEARCH'], E], 35: [['HEALTH'], E],
  36: [['NEWS_AND_MEDIA'], E], 37: [['SOCIAL_NETWORKING'], E], 38: [['POLITICS'], E], 39: [['REFERENCE_SITES'], E], 40: [['TRADITIONAL_RELIGION', 'OTHER_RELIGION'], E],
  41: [['WEB_SEARCH', 'PORTALS'], E], 42: [['SPECIALIZED_SHOPPING', 'OTHER_SHOPPING_AND_AUCTIONS'], E], 43: [['SPECIAL_INTERESTS'], C],
  44: [['OTHER_SOCIETY_AND_LIFESTYLE'], E], 46: [['SPORTS'], E], 47: [['TRAVEL'], E], 48: [['VEHICLES'], E], 49: [['OTHER_BUSINESS_AND_ECONOMY'], E],
  50: [['OTHER_INFORMATION_TECHNOLOGY'], C], 51: [['GOVERNMENT'], E], 52: [['OTHER_INFORMATION_TECHNOLOGY'], E], 53: [['MILITARY'], E], 54: [['CDN'], C],
  55: [['MISCELLANEOUS_OR_UNKNOWN'], C], 56: [['WEB_HOST'], E], 57: [['MARIJUANA'], E], 58: [['ALT_NEW_AGE'], C], 59: [['ANONYMIZER'], E], 61: [[], A],
  62: [['QUESTIONABLE'], C], 63: [['ADULT_SEX_EDUCATION'], E], 64: [['ALCOHOL_TOBACCO'], E], 65: [['ALCOHOL_TOBACCO'], E], 66: [['LINGERIE_BIKINI'], E],
  67: [['HOBBIES_AND_LEISURE'], C], 68: [['ONLINE_CHAT'], E], 69: [['ONLINE_CHAT'], E], 70: [['DISCUSSION_FORUMS'], E], 71: [['OTHER_ENTERTAINMENT_AND_RECREATION'], C],
  72: [['P2P_COMMUNICATION'], E], 75: [['RADIO_STATIONS', 'TELEVISION_AND_MOVIES'], E], 76: [['OTHER_INTERNET_COMMUNICATION'], E], 77: [['K_12'], E],
  78: [['REAL_ESTATE'], E], 79: [['DINING_AND_RESTAURANT'], E], 80: [['BLOG'], E], 81: [[], N], 82: [['CDN'], E], 83: [[], N], 84: [['INTERNET_SERVICES'], C],
  85: [['MISCELLANEOUS_OR_UNKNOWN'], C], 86: [[], A], 87: [['OTHER_INFORMATION_TECHNOLOGY'], C], 88: [['DYNAMIC_DNS'], E], 89: [['ONLINE_AUCTIONS'], E],
  91: [['NEWLY_REG_DOMAINS'], E], 92: [['SPECIAL_INTERESTS'], C], 93: [['REMOTE_ACCESS'], E], 94: [['INTERNET_SERVICES'], C], 95: [['WEB_CONFERENCING'], E],
  96: [['MILITANCY_HATE_AND_EXTREMISM'], E], 97: [['INTERNET_SERVICES'], C], 98: [[], A], 99: [[], A], 100: [['AI_ML_APPS'], E], 101: [['FINANCE'], C],
  0: [['MISCELLANEOUS_OR_UNKNOWN'], E]
};
const NONE_WHY = { 'private-ip-addresses': 'Private addresses never reach Zscaler Internet Access.', 'high-risk': 'Palo Alto risk ratings have no URL category in Zscaler; Zscaler uses Page Risk and Advanced Threat Protection instead.',
  'medium-risk': 'Palo Alto risk ratings have no URL category in Zscaler; Zscaler uses Page Risk and Advanced Threat Protection instead.', 'low-risk': 'Palo Alto risk ratings have no URL category in Zscaler.',
  81: 'FortiGuard "Secure Websites" is any HTTPS site; Zscaler has no such category (SSL inspection decides).', 83: 'Child sexual abuse content is always blocked by Zscaler.' };

// ---------------- Netskope and Cisco (by name): keyword rules, first match wins ----------------
// Each: [regex on the vendor's category name, zscalerIds, confidence]
const BY_NAME = [
  [/child (sexual )?abuse/i, [], N], [/porn/i, ['PORNOGRAPHY'], E], [/lingerie|swimsuit/i, ['LINGERIE_BIKINI'], E], [/nudity|risque|non-sexual nudity/i, ['NUDITY'], E],
  [/sex(ual)? education/i, ['ADULT_SEX_EDUCATION'], E], [/adult|mature/i, ['OTHER_ADULT_MATERIAL', 'ADULT_THEMES'], E],
  [/phish|malware|malicious|botnet|command.?and.?control|c2\b|spyware|ransom|crypto.?min|spam|compromised|grayware|potentially unwanted|dns.?tunnel|security risk|newly seen/i, [], A],
  [/newly registered|newly observed/i, ['NEWLY_REG_DOMAINS'], E], [/dynamic dns|dynamic and residential/i, ['DYNAMIC_DNS'], E],
  [/proxy|anonymi|filter avoidance|personal vpn/i, ['ANONYMIZER'], E], [/hack/i, ['COMPUTER_HACKING'], E], [/gambl|lotter/i, ['GAMBLING'], E],
  [/marijuana|cannabis/i, ['MARIJUANA'], E], [/drug/i, ['OTHER_DRUGS'], E], [/alcohol|tobacco/i, ['ALCOHOL_TOBACCO'], E],
  [/weapon/i, ['WEAPONS_AND_BOMBS'], E], [/terror|extrem|hate/i, ['MILITANCY_HATE_AND_EXTREMISM'], E], [/violence|gore/i, ['VIOLENCE'], E],
  [/illegal|unethical|criminal/i, ['OTHER_ILLEGAL_OR_QUESTIONABLE'], E], [/plagiar|cheating/i, ['QUESTIONABLE'], C], [/copyright|illegal download|piracy/i, ['COPYRIGHT_INFRINGEMENT'], E],
  [/peer|p2p|torrent/i, ['P2P_COMMUNICATION'], E], [/parked/i, ['MISCELLANEOUS_OR_UNKNOWN'], C], [/uncategori|unknown|not actionable|unrated|unclassified/i, ['MISCELLANEOUS_OR_UNKNOWN'], E],
  [/generative ai|artificial intelligence|\bai\b/i, ['AI_ML_APPS'], E], [/web.?mail|webmail|organizational email/i, ['EMAIL_HOST'], E],
  [/cloud storage|online storage|file (sharing|transfer|storage)|document sharing/i, ['FILE_HOST'], E], [/social network|social media|professional networking/i, ['SOCIAL_NETWORKING'], E],
  [/stream.*(video|audio|media)|video stream|audio stream|streaming/i, ['STREAMING_MEDIA'], E], [/radio|podcast/i, ['RADIO_STATIONS'], E], [/tv|movie|television/i, ['TELEVISION_AND_MOVIES'], E],
  [/online video|video sharing|\bvideo\b/i, ['STREAMING_MEDIA'], C], [/music/i, ['MUSIC'], E], [/news/i, ['NEWS_AND_MEDIA'], E], [/shopping|retail|e-?commerce/i, ['SPECIALIZED_SHOPPING', 'OTHER_SHOPPING_AND_AUCTIONS'], E], [/auction/i, ['ONLINE_AUCTIONS'], E],
  [/game/i, ['OTHER_GAMES'], E], [/sport/i, ['SPORTS'], E], [/travel|transportation/i, ['TRAVEL'], E], [/real estate/i, ['REAL_ESTATE'], E],
  [/job|career|employment/i, ['JOB_SEARCH'], E], [/dating|personals/i, ['OTHER_SOCIETY_AND_LIFESTYLE', 'SOCIAL_ADULT'], C],
  [/search engine|portal/i, ['WEB_SEARCH', 'PORTALS'], E], [/translat/i, ['TRANSLATORS'], E], [/advertis|web ads/i, ['WEB_BANNERS'], E],
  [/remote access/i, ['REMOTE_ACCESS'], E], [/online meeting|web conferenc|collaboration/i, ['WEB_CONFERENCING'], C], [/chat|instant messag/i, ['ONLINE_CHAT'], E],
  [/forum|message board|newsgroup|online communit/i, ['DISCUSSION_FORUMS'], E], [/blog|personal site/i, ['BLOG'], E], [/telephony|voip/i, ['OTHER_INTERNET_COMMUNICATION'], E],
  [/software update|os update/i, ['OSS_UPDATES'], E], [/freeware|shareware|software download/i, ['SHAREWARE_DOWNLOAD'], E], [/content delivery|cdn|infrastructure/i, ['CDN'], E],
  [/web hosting|hosting/i, ['WEB_HOST'], E], [/dns over https|encrypted dns|doh/i, ['DNS_OVER_HTTPS'], E], [/crypto/i, ['FINANCE'], C],
  [/brokerage|trading|stock|insurance/i, ['TRADING_BROKARAGE_INSURANCE'], E], [/financ|bank|accounting/i, ['FINANCE'], E], [/health|medic|nutrition|pharma/i, ['HEALTH'], E],
  [/government|law|legal/i, ['GOVERNMENT'], E], [/politic|advocacy/i, ['POLITICS'], E], [/military|armed forces/i, ['MILITARY'], E],
  [/k-?12|child education|safe for kids/i, ['K_12'], E], [/educat|school|college|universit/i, ['OTHER_EDUCATION', 'CONTINUING_EDUCATION_COLLEGES'], E],
  [/reference|research|museum/i, ['REFERENCE_SITES'], E], [/science|technology/i, ['SCIENCE_AND_TECHNOLOGY'], E], [/religio|paranormal|astrolog|folklore/i, ['TRADITIONAL_RELIGION', 'ALT_NEW_AGE'], C],
  [/computer|internet|information technology|saas|b2b|software/i, ['OTHER_INFORMATION_TECHNOLOGY'], C], [/business|economy|marketing/i, ['OTHER_BUSINESS_AND_ECONOMY'], E],
  [/entertain|arts|culture|humor/i, ['ENTERTAINMENT', 'ART_CULTURE'], C], [/hobb|recreation|hunting|nature|pets|animals|fashion|food|recipe|restaurant|dining/i, ['HOBBIES_AND_LEISURE'], C],
  [/vehicle|automotive|motor/i, ['VEHICLES'], E], [/society|lifestyle|social science|charit|non-?governmental|ngo/i, ['OTHER_SOCIETY_AND_LIFESTYLE'], C]
];

function mapPalo(cat) {
  const k = String(cat || '').toLowerCase();
  const m = PALO[k];
  if (m) return { ids: m[0], conf: m[1], why: NONE_WHY[k] };
  return null;   // a custom category or something new: the caller decides
}
function mapForti(id) {
  const m = FORTI[Number(id)];
  if (m) return { ids: m[0], conf: m[1], why: NONE_WHY[Number(id)], label: FORTI_NAMES[Number(id)] };
  return { ids: [], conf: N, why: `FortiGuard category ${id} is not known to the wizard (a category group or a newer category).`, label: FORTI_NAMES[Number(id)] || `Category ${id}` };
}
function mapByName(label) {
  for (const [re, ids, conf] of BY_NAME) if (re.test(String(label || ''))) return { ids, conf, why: conf === N ? 'Always blocked by Zscaler, or no Zscaler URL category matches.' : undefined };
  return { ids: [], conf: N, why: 'No Zscaler URL category matches this name; pick one in the review or leave it out.' };
}

module.exports = { ZIA, name, PALO, FORTI, FORTI_NAMES, mapPalo, mapForti, mapByName };
