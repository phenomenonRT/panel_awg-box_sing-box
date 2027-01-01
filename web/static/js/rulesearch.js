// Поиск по шаблонам наборов правил и подписи к спискам Throne (имена там вида geoip-ad).
const SOURCE_RE = /githubusercontent\.com\/([^/]+\/[^/]+)\//;

const regions = (code) => {
  try {
    const d = new Intl.DisplayNames([code], { type: 'region', fallback: 'none' });
    return (cc) => d.of(cc.toUpperCase()) || '';
  } catch { return () => ''; }
};
const ruName = regions('ru'), enName = regions('en');

// Описание списка: что внутри, чьи это адреса и откуда он. words — по чему ещё искать.
export function describe(name, base, lang) {
  const m = /^(geoip|geosite)-(.*)$/.exec(name);
  const kind = m ? m[1] : '';
  const rest = m ? m[2] : name;
  const parts = [kind === 'geoip' ? 'IP-адреса' : kind === 'geosite' ? 'домены' : ''];
  const words = [];
  // двухбуквенный код страны: только у geoip, в geosite такие имена значат другое (vk, st…)
  const cc = kind === 'geoip' ? /^([a-z]{2})(?=$|[-@_])/.exec(rest) : null;
  if (cc) {
    const ru = ruName(cc[1]), en = enName(cc[1]);
    parts.push(lang === 'ru' ? ru : en);
    words.push(ru, en);
  }
  const src = SOURCE_RE.exec(base || '');
  if (src) parts.push(src[1]);
  return { parts: parts.filter(Boolean), words: words.filter(Boolean) };
}

// Насколько имя подходит под запрос: меньше — лучше, -1 — не подходит. Все слова запроса должны найтись.
export function rank(query, name, words = []) {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return 3;
  const full = name.toLowerCase();
  const short = full.replace(/^(geoip|geosite)-/, '');
  const extra = words.map((w) => w.toLowerCase());
  const tokens = [full, short, ...full.split(/[^a-zа-яё0-9]+/), ...extra.flatMap((w) => w.split(/[^a-zа-яё0-9]+/))].filter(Boolean);
  const hay = [full, ...extra].join(' ');
  let worst = 0;
  for (const t of terms) {
    let r;
    if (full === t || short === t) r = 0;
    else if (tokens.includes(t)) r = 1;
    else if (tokens.some((x) => x.startsWith(t))) r = 2;
    else if (t.length >= 3 && hay.includes(t)) r = 3; // по двум буквам внутри слова совпадает почти всё
    else return -1;
    worst = Math.max(worst, r);
  }
  return worst;
}
