import { apd, h, clear, pageHead, field, badge, note, why, toast, toastErr, confirmBox, fmtBytes, fmtDur } from '../ui.js';
import { get, api } from '../api.js';

const COLORS = ['var(--lv1)', 'var(--lv2)', 'var(--lv3)', 'var(--mute)'];
const SHOWN = 200; // строк таблицы за раз

// Выход соединения: «напрямую» либо узел (первый в цепочке — конечный узел).
function outOf(c) {
  const ch = c.chains || [];
  return ch.includes('direct') ? 'direct' : (ch[0] || '—');
}
const outLabel = (o) => (o === 'direct' ? 'напрямую (мимо VPN)' : o);
const hostOf = (c) => (c.metadata && (c.metadata.host || c.metadata.destinationIP)) || '—';
const clientOf = (c) => (c.metadata && c.metadata.sourceIP) || '—';
const netOf = (c) => ((c.metadata && c.metadata.network) || '').toUpperCase();

// Кольцо из долей: числа и цвета берутся из кода, а не от пользователя, поэтому разметка безопасна.
function donut(parts, total) {
  const R = 36, C = 2 * Math.PI * R;
  let off = 0;
  const seg = parts.map((p, i) => {
    const len = total ? (p.n / total) * C : 0;
    const s = `<circle cx="50" cy="50" r="${R}" fill="none" stroke="${COLORS[i]}" stroke-width="14" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 50 50)"/>`;
    off += len;
    return s;
  }).join('');
  const el = h('div', { class: 'lv-donut', 'aria-hidden': 'true' });
  el.innerHTML = `<svg viewBox="0 0 100 100" width="96" height="96"><circle cx="50" cy="50" r="${R}" fill="none" stroke="var(--line)" stroke-width="14"/>${seg}</svg>`;
  el.append(h('div', { class: 'lv-dn' }, h('b', String(total)), h('span', 'соед.')));
  return el;
}

// Группировка: [{key, n, up, down}] по убыванию числа соединений.
function group(conns, keyOf) {
  const m = new Map();
  for (const c of conns) {
    const k = keyOf(c);
    const g = m.get(k) || { key: k, n: 0, up: 0, down: 0 };
    g.n++; g.up += c.upload || 0; g.down += c.download || 0;
    m.set(k, g);
  }
  return [...m.values()].sort((a, b) => b.n - a.n || (b.up + b.down) - (a.up + a.down));
}

export default async function (root) {
  let conns = [], totals = { up: 0, down: 0 }, coreOn = true, live = true, alive = true, timer = 0;
  const f = { q: '', out: '', net: '', rule: '' };
  const ctl = new AbortController();
  const sum = h('div', { class: 'lv-sum' });
  const cards = h('div', { class: 'lv-cards' });
  const filterBox = h('div', { class: 'card' });
  const tableBox = h('div');
  const selOut = h('select', { 'aria-label': 'Выход', onchange: (e) => { f.out = e.target.value; draw(); } });
  const selNet = h('select', { 'aria-label': 'Сеть', onchange: (e) => { f.net = e.target.value; draw(); } });
  const selRule = h('select', { 'aria-label': 'Правило', onchange: (e) => { f.rule = e.target.value; draw(); } });
  const q = h('input', { type: 'text', class: 'cq', placeholder: 'Поиск: хост, IP, клиент, порт, правило', 'aria-label': 'Поиск', oninput: (e) => { f.q = e.target.value.trim().toLowerCase(); draw(); } });
  const liveBtn = h('button', { class: 'btn sm', type: 'button', onclick: () => { live = !live; liveBtn.textContent = live ? 'Пауза' : 'Продолжить'; liveDot.className = live ? 'badge ok' : 'badge'; liveDot.textContent = live ? 'в реальном времени' : 'на паузе'; if (live) tick(); } }, 'Пауза');
  const liveDot = h('span', { class: 'badge ok' }, 'в реальном времени');

  const ruleOf = (c) => c.rule ? c.rule + (c.rulePayload ? ' ' + c.rulePayload : '') : '—';
  const match = (c) => {
    if (f.out && outOf(c) !== f.out) return false;
    if (f.net && netOf(c) !== f.net) return false;
    if (f.rule && ruleOf(c) !== f.rule) return false;
    if (f.q) {
      const m = c.metadata || {};
      const hay = [m.host, m.destinationIP, m.destinationPort, m.sourceIP, m.sourcePort, outLabel(outOf(c)), ruleOf(c), (c.chains || []).join(' ')].join(' ').toLowerCase();
      if (!hay.includes(f.q)) return false;
    }
    return true;
  };

  function fillSelect(sel, cur, values, label) {
    const keep = values.includes(cur) ? cur : '';
    if (keep !== cur) { f[sel === selOut ? 'out' : sel === selNet ? 'net' : 'rule'] = ''; }
    clear(sel).append(h('option', { value: '' }, 'Все'), values.map((v) => h('option', { value: v, selected: v === keep }, label ? label(v) : v)));
    sel.value = keep;
  }

  function card(title, list, keyOf, label, onPick) {
    const top = list.slice(0, 3), rest = list.slice(3);
    const parts = top.map((g) => ({ n: g.n }));
    if (rest.length) parts.push({ n: rest.reduce((a, g) => a + g.n, 0) });
    const total = conns.length;
    const legend = h('div', { class: 'lv-leg' }, ...parts.map((p, i) => h('div', { class: 'lv-lr' },
      h('i', { style: 'background:' + COLORS[i] }), h('span', { class: 'lv-ln' }, i < top.length ? label(top[i].key) : 'Остальные'), h('em', total ? Math.round((p.n / total) * 100) + '%' : '0%'))));
    return h('section', { class: 'card lv-card' },
      h('div', { class: 'lv-ch' }, h('b', title), h('span', { class: 'small mute' }, String(list.length))),
      h('div', { class: 'lv-cb' }, donut(parts, total), legend),
      h('div', { class: 'lv-list' }, list.slice(0, 30).map((g) => h('button', { type: 'button', class: 'lv-row', title: 'Показать только эти соединения', onclick: () => onPick(g.key) },
        h('span', { class: 'lv-rn' }, label(g.key)), h('span', { class: 'lv-rv mono' }, '↑ ' + fmtBytes(g.up) + ' · ↓ ' + fmtBytes(g.down) + ' · ' + g.n)))));
  }

  async function close(ids) {
    try {
      for (const id of ids) await api('DELETE', 'api/clash/connections/' + encodeURIComponent(id));
      conns = conns.filter((c) => !ids.includes(c.id));
      draw();
    } catch (e) { toastErr(e); }
  }

  function draw() {
    const shown = conns.filter(match);
    clear(sum).append(h('span', null, 'Всего: ', h('b', String(conns.length)), ' соединений'),
      h('span', { class: 'mono' }, '↑ ' + fmtBytes(totals.up) + '  ↓ ' + fmtBytes(totals.down)), liveDot, liveBtn);
    if (!coreOn) {
      clear(cards).append(note('warn', 'Ядро не запущено: активных соединений нет.'));
      clear(tableBox);
      return;
    }
    fillSelect(selOut, f.out, [...new Set(conns.map(outOf))].sort(), outLabel);
    fillSelect(selNet, f.net, [...new Set(conns.map(netOf).filter(Boolean))].sort());
    fillSelect(selRule, f.rule, [...new Set(conns.map(ruleOf))].sort());
    const reset = () => { f.out = f.net = f.rule = ''; f.q = ''; q.value = ''; draw(); };
    clear(cards).append(
      card('По выходу', group(conns, outOf), outOf, outLabel, (k) => { f.out = k; draw(); }),
      card('По хосту', group(conns, hostOf), hostOf, (k) => k, (k) => { q.value = k; f.q = k.toLowerCase(); draw(); }),
      card('По клиенту', group(conns, clientOf), clientOf, (k) => k, (k) => { q.value = k; f.q = k.toLowerCase(); draw(); }));
    const filtered = shown.length !== conns.length;
    const rows = shown.slice().sort((a, b) => new Date(b.start) - new Date(a.start)).slice(0, SHOWN);
    clear(tableBox).append(h('div', { class: 'row', style: 'margin:0 0 8px;justify-content:space-between' },
      h('span', { class: 'small mute' }, filtered ? 'Показано ' + shown.length + ' из ' + conns.length : 'Соединений: ' + conns.length, shown.length > SHOWN ? ' (в таблице первые ' + SHOWN + ')' : ''),
      h('span', { class: 'row' },
        filtered ? h('button', { class: 'btn sm', type: 'button', onclick: reset }, 'Сбросить фильтры') : null,
        shown.length ? h('button', { class: 'btn sm danger', type: 'button', onclick: async () => { if (await confirmBox('Закрыть ' + shown.length + ' соед.? Приложения откроют их заново.', 'Закрыть')) close(shown.map((c) => c.id)); } }, filtered ? 'Закрыть найденные' : 'Закрыть все') : null)),
      rows.length ? h('div', { class: 'tw' }, h('table', { class: 'lvt' },
        h('thead', h('tr', ['', 'Сеть', 'Источник', 'Назначение', 'Выход', 'Правило', '↑', '↓', 'Время'].map((t) => h('th', t)))),
        h('tbody', rows.map((c) => {
          const m = c.metadata || {};
          const dstMain = (m.host || m.destinationIP || '—') + (m.destinationPort ? ':' + m.destinationPort : '');
          return h('tr',
            h('td', h('button', { class: 'btn sm', type: 'button', title: 'Закрыть соединение', 'aria-label': 'Закрыть соединение', onclick: () => close([c.id]) }, '×')),
            h('td', badge(netOf(c) || '—', '')),
            h('td', { class: 'mono', style: 'overflow-wrap:anywhere' }, (m.sourceIP || '—') + (m.sourcePort ? ':' + m.sourcePort : '')),
            h('td', { style: 'overflow-wrap:anywhere' }, h('div', { class: 'mono' }, dstMain), m.host && m.destinationIP ? h('div', { class: 'small mute mono' }, m.destinationIP) : null),
            h('td', outOf(c) === 'direct' ? badge('напрямую', '') : badge(outOf(c), 'acc')),
            h('td', { class: 'small' }, ruleOf(c)),
            h('td', { class: 'num mono nowrap' }, fmtBytes(c.upload)), h('td', { class: 'num mono nowrap' }, fmtBytes(c.download)),
            h('td', { class: 'nowrap small' }, c.start ? fmtDur((Date.now() - new Date(c.start)) / 1000) : '—'));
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
      coreOn = false; conns = [];
    }
    draw();
  }
  function tick() {
    clearTimeout(timer);
    if (!alive) return;
    (live && !document.hidden ? load() : Promise.resolve()).finally(() => { if (alive) timer = setTimeout(tick, 2000); });
  }

  clear(filterBox).append(h('div', { class: 'cq-wrap', style: 'max-width:none;margin-bottom:10px' }, q),
    h('div', { class: 'cols' }, field('Выход', selOut), field('Сеть', selNet), field('Правило', selRule)));
  apd(root, pageHead('Все соединения', 'Что сейчас открыто через ядро: куда, откуда, каким выходом и сколько передано.'),
    why('Как это работает и зачем нужно',
      h('p', null, 'Список обновляется каждые 2 секунды из ядра (тот же источник, что и «Подключения» на обзоре, но с разбивкой и фильтрами). Три карточки сверху показывают, какой выход, хост и клиент занимают больше всего соединений; нажатие на строку в карточке оставляет в таблице только их.'),
      h('p', null, '«Напрямую (мимо VPN)» — соединение идёт без VPN, любой другой выход — это узел или группа. Так видно, что именно и откуда идёт мимо VPN. Крестик закрывает одно соединение, кнопка «Закрыть все» — все показанные; приложения откроют их заново, поэтому закрытие пригодится, когда нужно применить новое правило к уже открытым соединениям.'),
      h('p', null, 'Данные только в памяти ядра и не сохраняются; «Пауза» останавливает обновление, чтобы спокойно рассмотреть список.')),
    sum, cards, filterBox, tableBox);
  draw();
  tick();
  return () => { alive = false; clearTimeout(timer); ctl.abort(); };
}
