// Отбор узлов при импорте: по протоколу, транспорту, портам и имени, с учётом того, что умеет выбранное ядро.
import { h, clear, note, field, fgrid, modal } from './ui.js';

const AMNEZIA_TYPES = ['awg', 'mieru', 'snell'];
export const coreSupports = (n, core) => core === 'amnezia' || !(AMNEZIA_TYPES.includes(n.type) || n.network === 'xhttp');
const netOf = (n) => (['vless', 'vmess', 'trojan'].includes(n.type) ? n.network || 'tcp' : '');

// Что внутри протокола; '' — выбирать не из чего. То же, что securityOf в internal/subs/filter.go.
export function securityOf(n) {
  if (['vless', 'vmess', 'trojan'].includes(n.type)) return (n.reality ? 'reality' : n.tls ? 'tls' : 'none') + (String(n.flow || '').includes('vision') ? '-vision' : '');
  return n.type === 'shadowsocks' && n.method ? 'ss:' + n.method.toLowerCase() : '';
}
const SECURITY = { reality: 'Reality', 'reality-vision': 'Reality + Vision', tls: 'TLS', 'tls-vision': 'TLS + Vision', none: 'без TLS', 'none-vision': 'без TLS + Vision' };
export const securityLabel = (k) => SECURITY[k] || (k.startsWith('ss:') ? 'SS ' + k.slice(3) : k);

// «443, 8000-9000» → [[443,443],[8000,9000]]; нераспознанные куски пропускаются.
function parsePorts(text) {
  return String(text || '').split(/[,; ]+/).map((p) => {
    const m = /^(\d+)(?:-(\d+))?$/.exec(p);
    return m ? [Number(m[1]), Number(m[2] || m[1])] : null;
  }).filter(Boolean);
}

// «NL, DE» → ['nl', 'de']: части имени через запятую, без учёта регистра.
const wordsOf = (text) => String(text || '').toLowerCase().split(',').map((w) => w.trim()).filter(Boolean);

export function matches(n, f) {
  if (!f) return true;
  if (f.types && f.types.length && !f.types.includes(n.type)) return false;
  if (f.networks && f.networks.length && netOf(n) && !f.networks.includes(netOf(n))) return false;
  if (f.security && f.security.length && securityOf(n) && !f.security.includes(securityOf(n))) return false;
  const want = parsePorts(f.ports);
  if (want.length) {
    const have = [...(n.port ? [[n.port, n.port]] : []), ...(n.server_ports || []).flatMap((p) => parsePorts(p))];
    if (!have.some(([a, b]) => want.some(([c, d]) => a <= d && c <= b))) return false;
  }
  const name = String(n.name || '').toLowerCase();
  const words = wordsOf(f.name), banned = wordsOf(f.exclude);
  if (banned.some((w) => name.includes(w))) return false;
  return !words.length || words.some((w) => name.includes(w));
}

export const applyFilter = (nodes, f, core) => nodes.filter((n) => coreSupports(n, core) && matches(n, f));

// Окно отбора; lead — необязательная строка над списком (например, куда попадут узлы). Возвращает { nodes, filter } (filter = null, если ничего не ограничено) или null при отмене.
export function pickNodes(nodes, core, typeNames, initial, title, lead) {
  const usable = nodes.filter((n) => coreSupports(n, core));
  const count = (key) => usable.reduce((m, n) => { const k = key(n); if (k) m.set(k, (m.get(k) || 0) + 1); return m; }, new Map());
  const types = count((n) => n.type), nets = count(netOf), secs = count(securityOf);
  const ini = initial || {};
  const offTypes = new Set(ini.types ? [...types.keys()].filter((t) => !ini.types.includes(t)) : []);
  const offNets = new Set(ini.networks ? [...nets.keys()].filter((t) => !ini.networks.includes(t)) : []);
  const offSecs = new Set(ini.security ? [...secs.keys()].filter((t) => !ini.security.includes(t)) : []);
  // пустой список значит «без ограничения», поэтому «сняты все галочки» записывается как ['-']
  const allowed = (all, off) => { const on = [...all.keys()].filter((t) => !off.has(t)); return on.length ? on : ['-']; };
  const f = { ports: ini.ports || '', name: ini.name || '', exclude: ini.exclude || '' };
  const filter = () => {
    const out = {};
    if (offTypes.size) out.types = allowed(types, offTypes);
    if (offNets.size) out.networks = allowed(nets, offNets);
    if (offSecs.size) out.security = allowed(secs, offSecs);
    if (f.ports.trim()) out.ports = f.ports.trim();
    if (f.name.trim()) out.name = f.name.trim();
    if (f.exclude.trim()) out.exclude = f.exclude.trim();
    return Object.keys(out).length ? out : null;
  };
  // сняты все галочки группы — это «ничего», а не «без ограничения»
  const chosen = () => usable.filter((n) => !offTypes.has(n.type) && !offNets.has(netOf(n)) && !offSecs.has(securityOf(n)) && matches(n, { ports: f.ports, name: f.name, exclude: f.exclude }));

  const total = h('p', { style: 'margin:8px 0 0' });
  const preview = h('ul', { class: 'pick-list small' });
  const paint = () => {
    const list = chosen();
    clear(total).append(h('b', 'Будет добавлено: ' + list.length + ' из ' + nodes.length));
    clear(preview).append(...list.slice(0, 200).map((n) => h('li', h('span', n.name), h('span', { class: 'mute' }, [typeNames[n.type] || n.type, securityOf(n) && securityLabel(securityOf(n)), netOf(n), n.port].filter(Boolean).join(' · ')))));
  };
  const boxes = (title, map, off, label) => (map.size < 2 ? null : h('div', { style: 'margin-bottom:10px' }, h('h3', title),
    h('div', { class: 'row', style: 'gap:6px' }, [...map].map(([k, c]) => h('label', { class: 'chip' },
      h('input', { type: 'checkbox', checked: !off.has(k), onchange: (e) => { if (e.target.checked) off.delete(k); else off.add(k); paint(); } }),
      h('span', label(k), ' ', h('span', { class: 'small mute' }, String(c))))))));
  const input = (key, ph) => h('input', { type: 'text', value: f[key], placeholder: ph, autocomplete: 'off', spellcheck: 'false', oninput: (e) => { f[key] = e.target.value; paint(); } });
  const skipped = nodes.length - usable.length;
  const body = h('div',
    lead || null,
    skipped ? note('warn', 'Выбранное ядро не умеет часть узлов (' + skipped + '): AmneziaWG, mieru, Snell и xhttp работают только на amnezia-box.') : null,
    boxes('Протокол', types, offTypes, (k) => typeNames[k] || k),
    boxes('Транспорт', nets, offNets, (k) => k),
    boxes('Шифрование и защита', secs, offSecs, securityLabel),
    fgrid(field('Порты', input('ports', '443, 8000-9000'), 'Через запятую, можно диапазоны. Пусто — любые.'),
      field('Имя содержит', input('name', 'NL, DE'), 'Части имени через запятую: подойдёт любая. Пусто — любые.'),
      field('Имя не содержит', input('exclude', '⏳, Trial, Expire'), 'Узел, в имени которого есть любая из этих частей, не берётся. Действует и при обновлении подписки.')),
    total, preview);
  paint();

  return new Promise((resolve) => {
    let result = null;
    modal({
      title: title || 'Какие узлы добавить', body, wide: true, onclose: () => resolve(result),
      buttons: [{ text: 'Отмена' }, { text: initial !== undefined ? 'Применить' : 'Добавить', primary: true, onclick: () => { const picked = chosen(); if (!picked.length) return false; result = { nodes: picked, filter: filter() }; } }],
    });
  });
}
