import { apd, h, clear, pageHead, field, badge, note, why, toastErr, confirmBox, fmtBytes, fmtDur } from '../ui.js';
import { get, api } from '../api.js';
import { tr } from '../i18n.js';
import { ring, topParts } from '../rings.js';

const SHOWN = 200; // строк таблицы за раз
const pct = (n, total) => (total ? (n > 0 && n / total < 0.01 ? '<1' : Math.round((n / total) * 100)) + '%' : '0%');

// Выход соединения: «direct» либо узел (первый в цепочке — конечный узел).
function outOf(c) {
  const ch = c.chains || [];
  return ch.includes('direct') ? 'direct' : (ch[0] || '—');
}
const outLabel = (o) => (o === 'direct' ? 'напрямую (мимо VPN)' : o);
const hostOf = (c) => (c.metadata && (c.metadata.host || c.metadata.destinationIP)) || '—';
const clientOf = (c) => (c.metadata && c.metadata.sourceIP) || '—';
const netOf = (c) => ((c.metadata && c.metadata.network) || '').toUpperCase();

// Группировка: [{key, label, n, up, down}] по убыванию числа соединений.
function group(conns, keyOf, labelOf) {
  const m = new Map();
  for (const c of conns) {
    const k = keyOf(c);
    const g = m.get(k) || { key: k, label: labelOf(k), n: 0, up: 0, down: 0 };
    g.n++; g.up += c.upload || 0; g.down += c.download || 0;
    m.set(k, g);
  }
  return [...m.values()].sort((a, b) => b.n - a.n || (b.up + b.down) - (a.up + a.down));
}

export default async function (root) {
  let conns = [], totals = { up: 0, down: 0 }, coreOn = true, live = true, alive = true, timer = 0;
  let sort = { k: 'down', d: -1 };
  const f = { q: '', out: '', net: '', rule: '', host: '', client: '' };
  const ctl = new AbortController();
  const stats = h('div', { class: 'lv-stats' });
  const cards = h('div', { class: 'lv-cards' });
  const filterBox = h('div', { class: 'card' });
  const chips = h('div', { class: 'lv-chips' });
  const tableBox = h('div');
  const selOut = h('select', { 'aria-label': 'Выход', onchange: (e) => { f.out = e.target.value; draw(true); } });
  const selNet = h('select', { 'aria-label': 'Сеть', onchange: (e) => { f.net = e.target.value; draw(true); } });
  const selRule = h('select', { 'aria-label': 'Правило', onchange: (e) => { f.rule = e.target.value; draw(true); } });
  const q = h('input', { type: 'text', class: 'cq', placeholder: 'Поиск: хост, IP, клиент, порт, правило', 'aria-label': 'Поиск', oninput: (e) => { f.q = e.target.value.trim().toLowerCase(); draw(true); } });
  const liveDot = h('span', { class: 'badge ok' }, 'в реальном времени');
  const liveBtn = h('button', { class: 'btn sm', type: 'button', onclick: () => { live = !live; liveBtn.textContent = live ? 'Пауза' : 'Продолжить'; liveDot.className = live ? 'badge ok' : 'badge'; liveDot.textContent = live ? 'в реальном времени' : 'на паузе'; if (live) tick(); } }, 'Пауза');

  // Какое правило сработало и куда оно направило: «rule_set=geosite-youtube => route(Группа)»; без совпадения — «final».
  const ruleOf = (c) => {
    const ch = c.chains || [], to = ch.length ? ch[ch.length - 1] : '';
    const r = !c.rule || /^(match|final)$/i.test(c.rule) ? 'final' : c.rule + (c.rulePayload ? '=' + c.rulePayload : '');
    return r + (to ? ' => route(' + to + ')' : '');
  };
  const match = (c) => {
    if (f.out && outOf(c) !== f.out) return false;
    if (f.net && netOf(c) !== f.net) return false;
    if (f.rule && ruleOf(c) !== f.rule) return false;
    if (f.host && hostOf(c) !== f.host) return false;
    if (f.client && clientOf(c) !== f.client) return false;
    if (f.q) {
      const m = c.metadata || {};
      const hay = [m.host, m.destinationIP, m.destinationPort, m.sourceIP, m.sourcePort, outLabel(outOf(c)), ruleOf(c), (c.chains || []).join(' ')].join(' ').toLowerCase();
      if (!hay.includes(f.q)) return false;
    }
    return true;
  };

  function fillSelect(sel, key, values, label) {
    if (f[key] && !values.includes(f[key])) f[key] = '';
    clear(sel).append(h('option', { value: '' }, tr('Все')), values.map((v) => h('option', { value: v }, tr(label ? label(v) : v))));
    sel.value = f[key];
  }

  // Карточка верхней статистики: число, подпись и (если есть что показать) маленькое кольцо.
  function stat(title, value, sub, mini) {
    return h('div', { class: 'lv-stat' }, h('div', { class: 'lv-sb' }, h('div', { class: 'lv-st' }, title), h('div', { class: 'lv-sv' }, value), h('div', { class: 'small mute' }, sub)), mini || null);
  }

  function drawStats() {
    const tcp = conns.filter((c) => netOf(c) === 'TCP').length, udp = conns.filter((c) => netOf(c) === 'UDP').length;
    const sum = totals.up + totals.down;
    const netMini = tcp && udp ? ring([
      { key: 'tcp', label: 'TCP', value: tcp, color: 'var(--lv2)', tip: 'TCP: ' + tcp + ' (' + pct(tcp, tcp + udp) + ')' },
      { key: 'udp', label: 'UDP', value: udp, color: 'var(--lv1)', tip: 'UDP: ' + udp + ' (' + pct(udp, tcp + udp) + ')' }], { size: 46, name: 'TCP и UDP' }) : null;
    const dirMini = totals.up > 0 && totals.down > 0 ? ring([
      { key: 'down', label: '↓', value: totals.down, color: 'var(--lv3)', tip: 'Входящий: ' + fmtBytes(totals.down) + ' (' + pct(totals.down, sum) + ')' },
      { key: 'up', label: '↑', value: totals.up, color: 'var(--lv1)', tip: 'Исходящий: ' + fmtBytes(totals.up) + ' (' + pct(totals.up, sum) + ')' }], { size: 46, name: 'Входящий и исходящий трафик' }) : null;
    clear(stats).append(
      stat('Активные соединения', String(conns.length), tcp || udp ? 'TCP ' + tcp + ' · UDP ' + udp : 'нет данных', netMini),
      stat('Входящий трафик', '↓ ' + fmtBytes(totals.down), 'с запуска ядра' + (sum ? ', ' + pct(totals.down, sum) + ' от общего' : '')),
      stat('Исходящий трафик', '↑ ' + fmtBytes(totals.up), 'с запуска ядра' + (sum ? ', ' + pct(totals.up, sum) + ' от общего' : '')),
      stat('Всего передано', fmtBytes(sum), 'с запуска ядра', dirMini));
  }

  // Карточка аналитики: кольцо или круг, легенда (подпись, число, доля, трафик). Одна группа — обычная строка, а не пустая диаграмма.
  function card(title, list, kind, key, onPick) {
    const total = conns.length;
    const head = h('div', { class: 'lv-ch' }, h('b', title), h('span', { class: 'small mute' }, String(list.length)));
    if (!list.length) return h('section', { class: 'card lv-card' }, head, h('div', { class: 'lv-empty' }, 'Нет данных'));
    const parts = topParts(list, 3);
    const tip = (g) => g.label + ': ' + g.n + ' соед. (' + pct(g.n, total) + ') · ↑ ' + fmtBytes(g.up) + ' · ↓ ' + fmtBytes(g.down);
    const colorOf = new Map(parts.filter((p) => !p.rest).map((p) => [p.key, p.color]));
    const legend = parts.map((p) => h('div', { class: 'lv-lr', title: tip(p) }, h('i', { style: 'background:' + p.color }), h('span', { class: 'lv-ln' }, p.label), h('span', { class: 'lv-lv mono' }, pct(p.n, total))));
    // полный список групп: подпись, трафик и число соединений; нажатие оставляет в таблице только их
    const buckets = h('div', { class: 'lv-buckets' }, list.slice(0, 60).map((g) => h('button', { type: 'button', class: 'lv-bk' + (f[key] === g.key ? ' on' : ''), title: tip(g) + ' — нажмите, чтобы показать только их', onclick: () => onPick(g.key) },
      h('i', { style: 'background:' + (colorOf.get(g.key) || 'var(--mute)') }), h('span', { class: 'lv-ln' }, g.label),
      h('span', { class: 'lv-lt mono' }, '↑' + fmtBytes(g.up) + ' · ↓' + fmtBytes(g.down)), h('b', { class: 'lv-cn mono' }, String(g.n)))));
    if (list.length < 2) {
      return h('section', { class: 'card lv-card' }, head, h('div', { class: 'lv-cb' }, h('div', { class: 'lv-legend' }, legend)), buckets, h('div', { class: 'small mute lv-note' }, 'Всё в одной группе, поэтому диаграмма не нужна.'));
    }
    const chart = ring(parts.map((p) => ({ key: p.key, label: p.label, value: p.n, color: p.color, rest: p.rest, tip: tip(p) })), {
      size: kind === 'donut' ? 104 : 96, pie: kind === 'pie', name: title, center: { main: String(total), sub: 'соед.' }, onPick, active: f[key] || null });
    return h('section', { class: 'card lv-card' }, head, h('div', { class: 'lv-cb' }, chart, h('div', { class: 'lv-legend' }, legend)), buckets);
  }

  async function close(ids) {
    try {
      for (const id of ids) await api('DELETE', 'api/clash/connections/' + encodeURIComponent(id));
      conns = conns.filter((c) => !ids.includes(c.id));
      draw(true);
    } catch (e) { toastErr(e); }
  }

  function chip(label, key) {
    return h('button', { class: 'chip on', type: 'button', title: 'Снять фильтр', onclick: () => { f[key] = ''; draw(true); } }, label, h('small', '×'));
  }

  function draw(force) {
    const shown = conns.filter(match);
    drawStats();
    if (!coreOn) {
      clear(cards).append(note('warn', 'Ядро не запущено: активных соединений нет.'));
      clear(chips); clear(tableBox);
      return;
    }
    fillSelect(selOut, 'out', [...new Set(conns.map(outOf))].sort(), outLabel);
    fillSelect(selNet, 'net', [...new Set(conns.map(netOf).filter(Boolean))].sort());
    fillSelect(selRule, 'rule', [...new Set(conns.map(ruleOf))].sort());
    // пока курсор над диаграммой, не перерисовываем её: иначе подсказка пропадает каждые 2 секунды
    if (force === true || !cards.matches(':hover') || !cards.childElementCount) {
      clear(cards).append(
        card('По выходу', group(conns, outOf, outLabel), 'donut', 'out', (k) => { f.out = f.out === k ? '' : k; draw(true); }),
        card('По хосту', group(conns, hostOf, (k) => k), 'donut', 'host', (k) => { f.host = f.host === k ? '' : k; draw(true); }),
        card('По клиенту', group(conns, clientOf, (k) => k), 'donut', 'client', (k) => { f.client = f.client === k ? '' : k; draw(true); }));
    }
    clear(chips).append(f.out ? chip('Выход: ' + outLabel(f.out), 'out') : null, f.host ? chip('Хост: ' + f.host, 'host') : null, f.client ? chip('Клиент: ' + f.client, 'client') : null);
    const reset = () => { f.out = f.net = f.rule = f.host = f.client = f.q = ''; q.value = ''; draw(true); };
    const filtered = shown.length !== conns.length;
    const val = { net: netOf, src: (c) => (c.metadata || {}).sourceIP || '', dst: hostOf, out: (c) => outLabel(outOf(c)), rule: ruleOf, up: (c) => c.upload || 0, down: (c) => c.download || 0, age: (c) => -new Date(c.start || 0) }[sort.k];
    const rows = shown.slice().sort((a, b) => { const x = val(a), y = val(b); return (typeof x === 'number' ? x - y : String(x).localeCompare(String(y))) * sort.d; }).slice(0, SHOWN);
    clear(tableBox).append(h('div', { class: 'row', style: 'margin:0 0 8px;justify-content:space-between' },
      h('span', { class: 'small mute' }, filtered ? 'Показано ' + shown.length + ' из ' + conns.length : 'Соединений: ' + conns.length, shown.length > SHOWN ? ' (в таблице первые ' + SHOWN + ')' : ''),
      h('span', { class: 'row' },
        filtered ? h('button', { class: 'btn sm', type: 'button', onclick: reset }, 'Сбросить фильтры') : null,
        shown.length ? h('button', { class: 'btn sm danger', type: 'button', onclick: async () => { if (await confirmBox('Закрыть ' + shown.length + ' соед.? Приложения откроют их заново.', 'Закрыть')) close(shown.map((c) => c.id)); } }, filtered ? 'Закрыть найденные' : 'Закрыть все') : null)),
      rows.length ? h('div', { class: 'tw' }, h('table', { class: 'lvt' },
        h('thead', h('tr', [['net', 'Сеть'], ['src', 'Источник'], ['dst', 'Назначение'], ['out', 'Выход'], ['rule', 'Правило'], ['up', '↑'], ['down', '↓'], ['age', 'Время']].map(([k, t]) => h('th', { class: 'sortable' + (k === 'up' || k === 'down' ? ' num' : ''), 'aria-sort': sort.k === k ? (sort.d > 0 ? 'ascending' : 'descending') : 'none' },
          h('button', { type: 'button', class: 'lv-sort', onclick: () => { sort = sort.k === k ? { k, d: -sort.d } : { k, d: k === 'up' || k === 'down' || k === 'age' ? -1 : 1 }; draw(true); } }, t + (sort.k === k ? (sort.d > 0 ? ' ▲' : ' ▼') : '')))), h('th'))),
        h('tbody', rows.map((c) => {
          const m = c.metadata || {};
          const port = (x) => (x ? h('span', { class: 'mute' }, ':' + x) : null);
          return h('tr',
            h('td', h('span', { class: 'lv-proto ' + (netOf(c) === 'UDP' ? 'udp' : 'tcp') }, netOf(c) || '—')),
            h('td', h('div', { class: 'mono' }, m.sourceIP || '—', port(m.sourcePort))),
            h('td', { style: 'overflow-wrap:anywhere' }, h('div', { class: 'mono' }, m.host || m.destinationIP || '—', port(m.destinationPort)), m.host && m.destinationIP ? h('div', { class: 'small mute mono' }, m.destinationIP) : null),
            h('td', { title: outLabel(outOf(c)) }, outOf(c) === 'direct' ? badge('напрямую', 'warn') : badge(outOf(c), 'acc')),
            h('td', { class: 'small', title: ruleOf(c) }, h('span', { class: 'badge' + (/^final/.test(ruleOf(c)) ? '' : ' acc') }, ruleOf(c))),
            h('td', { class: 'num mono nowrap' }, fmtBytes(c.upload)), h('td', { class: 'num mono nowrap' }, fmtBytes(c.download)),
            h('td', { class: 'nowrap small mono' }, c.start ? fmtDur((Date.now() - new Date(c.start)) / 1000) : '—'),
            h('td', h('button', { class: 'btn sm', type: 'button', title: 'Закрыть соединение', 'aria-label': 'Закрыть соединение', onclick: () => close([c.id]) }, '×')));
        })))) : h('div', { class: 'empty' }, conns.length ? 'Ничего не найдено. Измените запрос или сбросьте фильтры.' : 'Активных соединений нет.'));
  }

  async function load() {
    try {
      const r = await get('api/clash/connections', { signal: ctl.signal });
      if (!alive) return;
      coreOn = true;
      conns = r.connections || [];
      totals = { up: r.uploadTotal || 0, down: r.downloadTotal || 0 };
    } catch (e) {
      if (e.name === 'AbortError' || !alive) return;
      coreOn = false; conns = []; totals = { up: 0, down: 0 };
    }
    draw();
  }
  function tick() {
    clearTimeout(timer);
    if (!alive) return;
    (live && !document.hidden ? load() : Promise.resolve()).finally(() => { if (alive) timer = setTimeout(tick, 2000); });
  }

  clear(filterBox).append(h('div', { class: 'cq-wrap', style: 'max-width:none;margin-bottom:10px' }, q),
    h('div', { class: 'lv-fcols' }, field('Выход', selOut), field('Сеть', selNet), field('Правило', selRule)), chips);
  apd(root, pageHead('Все соединения', 'Что сейчас открыто через ядро: куда, откуда, каким выходом и сколько передано.'),
    why('Как это работает и зачем нужно',
      h('p', null, 'Список обновляется каждые 2 секунды из ядра (тот же источник, что и «Подключения» на обзоре, но с разбивкой и фильтрами). Карточки сверху показывают сводку; три кольцевые и круговые диаграммы — какой выход, хост и клиент занимают больше всего соединений. Наведите курсор на сегмент, чтобы увидеть точные числа; нажатие на сегмент или строку легенды оставляет в таблице только эти соединения, повторное нажатие снимает фильтр.'),
      h('p', null, '«Напрямую (мимо VPN)» — соединение идёт без VPN, любой другой выход — это узел или группа. Так видно, что именно и откуда идёт мимо VPN. Трафик в верхних карточках считается с запуска ядра, а в диаграммах и таблице — по соединениям, которые открыты сейчас. Крестик закрывает одно соединение, кнопка «Закрыть все» — все показанные; приложения откроют их заново, поэтому закрытие пригодится, когда нужно применить новое правило к уже открытым соединениям.'),
      h('p', null, 'Диаграмма рисуется, только если в ней хотя бы две группы; иначе показываются обычные числа. Данные только в памяти ядра и не сохраняются; «Пауза» останавливает обновление, чтобы спокойно рассмотреть список.')),
    h('div', { class: 'row', style: 'margin:0 0 10px;gap:10px' }, liveDot, h('span', { class: 'grow' }), liveBtn),
    stats, cards, filterBox, tableBox);
  draw(true);
  tick();
  return () => { alive = false; clearTimeout(timer); ctl.abort(); };
}
