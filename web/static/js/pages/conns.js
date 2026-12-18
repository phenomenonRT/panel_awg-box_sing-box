import { apd, h, clear, pageHead, badge, note, why, toast, toastErr, fmtDur } from '../ui.js';
import { get } from '../api.js';
import * as st from '../state.js';

const S = st.S;
const isIP = (v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || v.includes(':');

function ago(ms) {
  const sec = (Date.now() - ms) / 1000;
  return sec < 5 ? 'только что' : fmtDur(sec) + ' назад';
}

// Куда отправлять «в VPN»: тот же выход, что уже стоит в правилах для VPN; иначе первая группа или узел.
function vpnOut(s) {
  const count = {};
  for (const r of s.rules) if (r.outbound && r.outbound !== 'direct' && r.outbound !== 'block') count[r.outbound] = (count[r.outbound] || 0) + 1;
  const used = Object.keys(count).sort((a, b) => count[b] - count[a])[0];
  return used || (s.groups.find((g) => g.type === 'selector') || s.groups[0] || s.nodes[0] || {}).name || '';
}

// Правило для адреса: домен с поддоменами или один IP. Ставится первым, чтобы его не перебили более широкие правила.
function setRoute(c, out) {
  const s = S.settings;
  const type = isIP(c.dest) ? 'ip_cidr' : 'domain_suffix';
  const value = type === 'ip_cidr' ? c.dest + (c.dest.includes(':') ? '/128' : '/32') : c.dest;
  const old = s.rules.find((r) => r.type === type && r.values && r.values.length === 1 && r.values[0] === value);
  if (old) { old.outbound = out; s.rules.splice(s.rules.indexOf(old), 1); s.rules.unshift(old); } else s.rules.unshift({ type, values: [value], outbound: out, note: 'добавлено из «Соединений»' });
  st.touch();
}

export default async function (root) {
  let items = [], core = '', onlyErr = false, alive = true, timer = 0;
  const body = h('tbody');
  const info = h('div');

  function actions(c) {
    const s = S.settings;
    const out = vpnOut(s);
    if (c.via === 'direct') {
      if (!out) return h('span', { class: 'small mute' }, 'нет узла или группы для VPN');
      return h('button', { class: 'btn sm', onclick: () => { setRoute(c, out); toast('Правило добавлено: ' + c.dest + ' → ' + out + '. Сохраните настройки.', 'ok', 8000); draw(); } }, 'Через VPN');
    }
    return h('button', { class: 'btn sm', onclick: () => { setRoute(c, 'direct'); toast('Правило добавлено: ' + c.dest + ' → напрямую. Сохраните настройки.', 'ok', 8000); draw(); } }, 'Напрямую');
  }

  function draw() {
    clear(body);
    clear(info);
    const list = (onlyErr ? items.filter((c) => !c.ok) : items).slice(0, onlyErr ? 60 : 30);
    if (core && core !== 'running') info.append(note('warn', 'Ядро не запущено, список обновляется только пока оно работает.'));
    if (!list.length) {
      body.append(h('tr', h('td', { colspan: 6, class: 'mute' }, onlyErr ? 'Ошибок соединений нет.' : 'Соединений пока не было. Список заполнится, когда через ядро пойдёт трафик.')));
      return;
    }
    for (const c of list) {
      const where = c.via === 'direct' ? badge('напрямую', '') : badge('VPN', 'acc');
      const res = c.ok ? badge('открыто', 'ok') : badge('ошибка', 'err');
      body.append(h('tr',
        h('td', { class: 'mono', style: 'white-space:nowrap' }, ago(c.time)),
        h('td', { style: 'overflow-wrap:anywhere' }, h('div', { class: 'nb' }, c.dest + (c.port ? ':' + c.port : '')),
          c.ip && c.ip !== c.dest ? h('div', { class: 'small mute mono' }, c.ip) : null),
        h('td', where, c.via === 'proxy' && c.out ? h('div', { class: 'small mute' }, c.out) : null, c.rule ? h('div', { class: 'small mute' }, 'правило: ' + c.rule) : null),
        h('td', res, c.count > 1 ? h('span', { class: 'small mute' }, ' ×' + c.count) : null,
          c.error ? h('div', { class: 'small' }, c.error) : null, c.raw ? h('div', { class: 'small mute mono', style: 'overflow-wrap:anywhere' }, c.raw) : null),
        h('td', actions(c))));
    }
  }

  async function load() {
    try {
      const r = await get('api/recent-conns');
      items = r.items || [];
      core = r.core || '';
      draw();
    } catch (e) { if (alive) toastErr(e); }
  }
  function tick() { clearTimeout(timer); load().finally(() => { if (alive) timer = setTimeout(tick, 4000); }); }

  apd(root, pageHead('Соединения', 'Куда недавно ходил трафик: напрямую или через VPN, и чем закончилось. Если адрес пошёл не туда, нажмите кнопку — панель добавит правило.'),
    why('Как это работает и зачем нужно',
      h('p', null, 'Здесь последние адреса, с которыми ядро открывало соединения (30 штук; ошибки хранятся дольше). Видно, пошёл ли адрес напрямую или через VPN и по какому правилу. Нужно это, чтобы быстро найти сайт, который открывается не так, как вы хотите.'),
      h('p', null, 'Ошибки открытия соединений («нет маршрута», «таймаут») ядро пишет сотнями, когда пропадает интернет. Чтобы не засорять колокольчик, они собираются здесь: одна строка на адрес и счётчик повторов.'),
      h('p', null, 'Кнопка «Через VPN» или «Напрямую» добавляет правило в начало списка маршрутизации (для домена — вместе с поддоменами, для IP — только этот адрес). Правило применится после сохранения настроек. Убрать его можно на странице «Маршрутизация».'),
      h('p', null, 'Список хранится только в памяти и очищается при перезапуске панели.')),
    h('div', { class: 'row', style: 'margin:10px 0' },
      h('label', { class: 'row' }, h('input', { type: 'checkbox', onchange: (e) => { onlyErr = e.target.checked; draw(); } }), ' Только ошибки')),
    info,
    h('div', { class: 'tw' }, h('table', h('thead', h('tr', ['Когда', 'Адрес', 'Куда пошёл', 'Результат', ''].map((t) => h('th', t)))), body)));
  tick();
  return () => { alive = false; clearTimeout(timer); };
}
