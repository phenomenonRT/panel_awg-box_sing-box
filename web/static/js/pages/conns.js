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

// Правило для адреса: домен с поддоменами (если он известен) или один IP. Ставится первым, чтобы его не перебили широкие правила.
function setRoute(target, out) {
  const s = S.settings;
  const type = isIP(target) ? 'ip_cidr' : 'domain_suffix';
  const value = type === 'ip_cidr' ? target + (target.includes(':') ? '/128' : '/32') : target;
  const old = s.rules.find((r) => r.type === type && r.values && r.values.length === 1 && r.values[0] === value);
  if (old) { old.outbound = out; s.rules.splice(s.rules.indexOf(old), 1); s.rules.unshift(old); } else s.rules.unshift({ type, values: [value], outbound: out, note: 'добавлено из «Ошибок соединений»' });
  st.touch();
}

export default async function (root) {
  let items = [], core = '', alive = true, timer = 0;
  const body = h('tbody');
  const info = h('div');

  // Если за короткое время упали соединения к разным адресам с «нет маршрута / сеть недоступна», дело не в адресах:
  // у роутера пропал интернет. Подсказываем это, чтобы не искать причину в правилах.
  function outage() {
    const net = items.filter((c) => c.kind === 'net');
    if (net.length < 3) return null;
    const last = Math.max(...net.map((c) => c.time));
    const near = net.filter((c) => last - c.time < 120000);
    if (near.length < 3) return null;
    return near.reduce((a, c) => a + c.count, 0) + ' неудачных соединений к ' + near.length + ' разным адресам с ошибкой «нет маршрута» или «сеть недоступна», последнее ' + ago(last) + '.';
  }

  function action(c) {
    const s = S.settings;
    const target = c.domain || c.dest;
    if (c.dest.includes(' ')) return h('span', { class: 'small mute' }, 'адреса нет — правило не добавить');
    if (c.kind === 'net') return h('span', { class: 'small mute' }, 'причина не в адресе');
    if (c.via === 'direct') {
      const out = vpnOut(s);
      if (!out) return h('span', { class: 'small mute' }, 'нет узла или группы для VPN');
      return h('button', { class: 'btn sm', onclick: () => { setRoute(target, out); toast('Правило добавлено: ' + target + ' → ' + out + '. Сохраните настройки.', 'ok', 8000); } }, 'Отправлять через VPN');
    }
    return h('button', { class: 'btn sm', onclick: () => { setRoute(target, 'direct'); toast('Правило добавлено: ' + target + ' → напрямую. Сохраните настройки.', 'ok', 8000); } }, 'Отправлять напрямую');
  }

  function draw() {
    clear(body);
    clear(info);
    if (core && core !== 'running') info.append(note('warn', 'Ядро не запущено, список обновляется только пока оно работает.'));
    const o = outage();
    if (o) info.append(note('warn', 'Похоже, у роутера пропадал интернет: ' + o + ' Эти ошибки вызваны обрывом связи, а не настройками маршрутов.'));
    if (!items.length) {
      body.append(h('tr', h('td', { colspan: 5, class: 'mute' }, 'Ошибок соединений нет.')));
      return;
    }
    for (const c of items) {
      body.append(h('tr',
        h('td', { class: 'mono', style: 'white-space:nowrap' }, ago(c.time)),
        h('td', { style: 'overflow-wrap:anywhere' },
          h('div', { class: 'nb' }, (c.domain || c.dest) + (c.port ? ':' + c.port : '')),
          c.domain && c.ip ? h('div', { class: 'small mute mono' }, c.ip) : null,
          c.client ? h('div', { class: 'small mute' }, 'запросило устройство ' + c.client) : null),
        h('td', c.via === 'direct' ? badge('напрямую', '') : badge('VPN', 'acc'), c.via === 'proxy' ? h('div', { class: 'small mute' }, c.out) : null),
        h('td', badge('ошибка', 'err'), c.count > 1 ? h('span', { class: 'small mute' }, ' ×' + c.count) : null,
          c.error ? h('div', { class: 'small' }, c.error) : null, h('div', { class: 'small mute mono', style: 'overflow-wrap:anywhere' }, c.raw)),
        h('td', action(c))));
    }
  }

  async function load() {
    try {
      const r = await get('api/conn-errors');
      items = r.items || [];
      core = r.core || '';
      draw();
    } catch (e) { if (alive) toastErr(e); }
  }
  function tick() { clearTimeout(timer); load().finally(() => { if (alive) timer = setTimeout(tick, 4000); }); }

  apd(root, pageHead('Ошибки соединений', 'Какие соединения ядру не удалось открыть: адрес, выход (напрямую или через VPN) и причина.'),
    why('Как это работает и зачем нужно',
      h('p', null, 'Когда ядро не может открыть соединение, оно пишет в журнал строку вроде «open connection to … using outbound/direct … no route to host». Здесь такие ошибки собраны по адресам: одна строка на адрес и выход, рядом счётчик повторов. Хранятся последние 30, только в памяти — после перезапуска панели список пуст.'),
      h('p', null, 'Рядом с IP показывается сайт и устройство, если они известны: их берут из DNS-журнала (включается в «Входящие, TUN и сеть», нужен уровень логов debug) или из списка соединений ядра, где этот адрес уже встречался. Если адрес ни разу не открывался успешно и DNS-журнал выключен, остаётся только IP.'),
      h('p', null, '«Нет маршрута» или «сеть недоступна» у разных адресов подряд означает, что у роутера пропал интернет, а не что с адресами что-то не так. «Нет ответа за отведённое время» — адрес не отвечает или блокируется: если он шёл напрямую, его можно отправить через VPN кнопкой справа (и наоборот). Правило добавляется первым в маршрутизацию и применится после сохранения настроек; убрать его можно на странице «Маршрутизация».'),
      h('p', null, 'В колокольчик такие ошибки не попадают: при обрыве интернета их сотни.')),
    info,
    h('div', { class: 'tw' }, h('table', h('thead', h('tr', ['Когда', 'Адрес', 'Выход', 'Причина', ''].map((t) => h('th', t)))), body)));
  tick();
  return () => { alive = false; clearTimeout(timer); };
}
