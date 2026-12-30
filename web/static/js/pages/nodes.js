import { apd, h, clear, pageHead, badge, note, field, fgrid, txt, num, pw, lines, csv, sel, chk, why, area, modal, confirmBox, toast, toastErr, help, dur, fmtBytes } from '../ui.js';
import { get, post } from '../api.js';
import * as st from '../state.js';
import { loadAwgStates, awgBadge, delayClass } from '../awgstatus.js';
import { pctRing } from '../rings.js';
import { pickNodes, applyFilter, coreSupports, securityLabel } from '../importfilter.js';
import { MODES, DEFAULT_PROBE, modeOpts, probePick, newGroup } from '../groupkit.js';

const S = st.S;
export const TYPES = [['vless', 'VLESS'], ['vmess', 'VMess'], ['trojan', 'Trojan'], ['shadowsocks', 'Shadowsocks'], ['hysteria2', 'Hysteria2'], ['tuic', 'TUIC'], ['wireguard', 'WireGuard'], ['awg', 'AmneziaWG'], ['mieru', 'Mieru'], ['hysteria', 'Hysteria'], ['snell', 'Snell'], ['anytls', 'AnyTLS'], ['ssh', 'SSH'], ['socks', 'SOCKS5'], ['http', 'HTTP'], ['iface', 'Системный VPN (интерфейс)']];
const TYPE_NAME = Object.fromEntries(TYPES);
// Заголовок запроса подписки: от него зависит, какой конфиг отдаст сервер.
const AGENTS = [['auto', 'Авто — где больше узлов'], ['clash.meta corepanel', 'clash.meta'], ['sing-box 1.15.0', 'sing-box'], ['v2rayN/7.0', 'v2rayN'], ['custom', 'Свой…']];
const SS_METHODS = ['2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305', 'aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305', 'none'];
let ifList = [];
// Выпадающий список интерфейсов: имя, состояние и адреса; текущее значение сохраняется, даже если интерфейса сейчас нет.
const ifaceSelect = (obj, key, empty) => sel(obj, key, [['', empty || '— не выбран —'], ...ifList.map((i) => [i.name, i.name + (i.up ? '' : ' (не активен)') + ((i.addrs || []).length ? ' — ' + i.addrs.slice(0, 2).join(', ') : '')])]);
// Список интерфейсов запрашивается при каждом открытии формы: интерфейс VPN (например, usque-*) может
// появиться уже после загрузки страницы, а кэш на всю сессию не давал бы его выбрать без перезагрузки.
const ifaces = () => get('api/interfaces').catch(() => []);

export default async function (root) {
  const s = S.settings;
  const tableBox = h('div');

  // Состояние AWG-туннелей из журнала ядра (нужен уровень debug); загружается один раз при открытии страницы.
  let awgState = null;
  function linkBadge(n) {
    if (!S.status || S.status.state !== 'running') return h('span', { class: 'small mute' }, 'ядро не запущено');
    if (awgState === null) return h('span', { class: 'small mute' }, '…');
    const b = awgBadge(awgState[n.name], (s.general || {}).log_level === 'debug');
    const el = badge(b.text, b.kind); el.title = b.tip;
    return el;
  }
  if (S.status && S.status.state === 'running' && s.nodes.some((n) => n.type === 'awg')) loadAwgStates(get).then((r) => { awgState = r; drawTable(); }).catch(() => { awgState = {}; drawTable(); });

  // ---- Пинг узлов ----
  // Показываем задержку из проверок ядра (как чипы на обзоре): история группы обновляется фоновой
  // проверкой раз в интервал группы, а клик по значению проверяет узел прямо здесь и сразу.
  const delays = {}, delayErr = {}, hist = {}, busyPing = {};
  const busyInterfaceRestart = new Set();
  const pingCells = new Map(); // имя узла → ячейка таблицы: при проверке меняется только она, а не вся таблица
  let known = null; // имена, о которых знает запущенное ядро; null — ядро не ответило
  const TEST_URL = 'https://www.gstatic.com/generate_204';
  let pingsAlive = true, pingT = 0;
  const inCore = (n) => known === null || known.has(n.name);
  async function loadPings() {
    try {
      const r = await get('api/clash/proxies');
      const list = (r && r.proxies) || {};
      known = new Set(Object.keys(list));
      for (const n of s.nodes) {
        const p = list[n.name];
        const hlast = p && p.history && p.history.length ? p.history[p.history.length - 1] : null;
        if (hlast && hlast.delay > 0) hist[n.name] = hlast.delay; else delete hist[n.name];
      }
    } catch (e) { known = null; /* ядро остановлено — покажем прочерки */ }
    if (pingsAlive) paintPings();
  }
  // Настройки проверки берём у первой не-selector группы, где есть узел (адрес и таймаут, как на обзоре).
  const pingCfg = (name) => (s.groups || []).find((g) => g.type && g.type !== 'selector' && (g.members || []).includes(name)) || null;
  const pingReason = (e) => { const m = (e && e.message) || 'ошибка'; return /not found|не найден/i.test(m) ? 'ядро не знает этого узла — нажмите «Сохранить и применить»' : m; };
  // Проверка задержки: предел панели 30 с (ядро не принимает больше), для узла-интерфейса до трёх
  // попыток — туннели вроде WARP теряют первый пакет после простоя, берём лучший результат.
  const inflight = new Map(); // проверка узла уже идёт (например, нажали «Проверить все» во время одиночной) — ждём её, а не шлём вторую
  function pingOne(n) {
    if (!inflight.has(n.name)) inflight.set(n.name, pingRun(n).finally(() => inflight.delete(n.name)));
    return inflight.get(n.name);
  }
  async function pingRun(n) {
    const cfg = pingCfg(n.name);
    const url = (cfg && cfg.url) || TEST_URL;
    const ms = Math.min(30000, Math.max(1000, Number(cfg && cfg.timeout) || 10000));
    busyPing[n.name] = true; repaintPing(n);
    const max = n.type === 'iface' ? 3 : 1;
    let best = 0, lastErr = '';
    for (let attempt = 0; attempt < max; attempt++) {
      try {
        const r = await get('api/clash/proxies/' + encodeURIComponent(n.name) + '/delay?url=' + encodeURIComponent(url) + '&timeout=' + ms);
        const d = (r && r.delay) || 0;
        if (d > 0 && (best === 0 || d < best)) best = d;
        if (n.type !== 'iface' || (best > 0 && best < 900)) break; // меньше секунды — туннель уже разогрет, хватит
      } catch (e) { lastErr = pingReason(e); }
    }
    busyPing[n.name] = false;
    if (best > 0) { delays[n.name] = best; delete delayErr[n.name]; }
    else { delays[n.name] = 0; delayErr[n.name] = lastErr || 'нет ответа'; }
    repaintPing(n);
    return best;
  }
  async function checkPing(n) {
    const best = await pingOne(n);
    if (!best && pingsAlive) toast('Узел «' + n.name + '» не ответил: ' + delayErr[n.name], 'err');
  }
  // Проверка нескольких узлов: шесть запросов одновременно, итог одним уведомлением.
  const bulkPing = { running: false, done: 0, total: 0, label: null };
  async function checkMany(list) {
    if (bulkPing.running) return;
    if (!S.status || S.status.state !== 'running') { toast('Ядро не запущено: запустите его, чтобы проверить задержку', 'warn'); return; }
    const live = list.filter((n) => !n.disabled);
    const todo = live.filter(inCore);
    const notApplied = live.length - todo.length;
    if (!todo.length) { toast(notApplied ? 'Ядро ещё не знает этих узлов: нажмите «Сохранить и применить»' : 'Нет включённых узлов для проверки', 'warn'); return; }
    Object.assign(bulkPing, { running: true, done: 0, total: todo.length });
    drawTable();
    const queue = [...todo];
    const worker = async () => {
      while (queue.length && pingsAlive) {
        await pingOne(queue.shift());
        bulkPing.done++;
        if (bulkPing.label) bulkPing.label.textContent = 'Проверено ' + bulkPing.done + ' из ' + bulkPing.total + '…';
      }
    };
    await Promise.all(Array.from({ length: Math.min(6, todo.length) }, worker));
    bulkPing.running = false;
    if (!pingsAlive) return;
    drawTable();
    const ok = todo.filter((n) => delays[n.name] > 0).sort((a, b) => delays[a.name] - delays[b.name]);
    toast(ok.length
      ? 'Отвечает ' + ok.length + ' из ' + todo.length + '. Быстрейший: «' + ok[0].name + '», ' + delays[ok[0].name] + ' мс' + (notApplied ? '. Ещё не применены: ' + notApplied : '')
      : 'Ни один узел не ответил', ok.length ? 'ok' : 'err');
  }
  const pingValue = (n) => { const v = delays[n.name] !== undefined ? delays[n.name] : hist[n.name]; return v > 0 ? v : Infinity; };
  function pingCell(n) {
    const running = S.status && S.status.state === 'running' && !n.disabled;
    if (!running) return h('span', { class: 'small mute', title: n.disabled ? 'Узел выключен' : 'Ядро не запущено' }, '—');
    if (!inCore(n)) return h('span', { class: 'small mute', title: 'Запущенное ядро ещё не знает об этом узле. Нажмите «Сохранить и применить» — после этого его можно будет проверить.' }, 'не применён');
    const d = delays[n.name] !== undefined ? delays[n.name] : hist[n.name];
    const lab = busyPing[n.name] ? '…' : d === undefined ? '—' : d > 0 ? d + ' мс' : 'сбой';
    const cfg = pingCfg(n.name);
    const title = (delayErr[n.name] ? 'Ошибка проверки: ' + delayErr[n.name] + '. ' : '') +
      'Задержка из последних проверок. Нажмите, чтобы проверить сейчас (адрес проверки: ' + ((cfg && cfg.url) || TEST_URL) + ').';
    return h('button', { type: 'button', class: 'chip ' + delayClass(d), disabled: !!busyPing[n.name], title,
      'aria-label': 'Проверить задержку узла ' + n.name, onclick: () => checkPing(n) }, h('small', lab));
  }
  // Меняем одну ячейку: так не сбивается фокус и не перерисовывается вся таблица на сотни узлов.
  function repaintPing(n) {
    const td = pingCells.get(n.name);
    if (td && td.isConnected) clear(td).append(pingCell(n));
  }
  function paintPings() { if (sortFast) drawTable(); else for (const n of s.nodes) repaintPing(n); }
  async function restartInterface(n) {
    if (!(await confirmBox('Перезапустить интерфейс OpenWrt «' + n.bind_interface + '»? Подключение временно прервётся. Ядро amnezia-box останется запущенным. Совместимо с интерфейсами, которыми управляет OpenWrt. Это действие затронет все узлы, привязанные к этому интерфейсу.', 'Перезапустить', true))) return;
    busyInterfaceRestart.add(n.bind_interface); drawTable();
    try {
      await post('api/interface/restart', { interface: n.bind_interface });
      toast('Команда перезапуска интерфейса «' + n.bind_interface + '» отправлена в OpenWrt. Подключение может восстанавливаться несколько секунд; ядро не перезапускалось.', 'ok', 8000);
    } catch (e) { toastErr(e); }
    finally { busyInterfaceRestart.delete(n.bind_interface); drawTable(); }
  }

  // Подпись под именем: тип, адрес и состояние туннеля одной строкой — так список умещается
  // и на телефоне (там он превращается в карточки, см. style.css).
  function nodeMeta(n) {
    if (n.offline) return ['Подписка в ОЗУ ещё не скачана: данные узла появятся после загрузки'];
    const bits = [(TYPE_NAME[n.type] || n.type).replace(' (интерфейс)', ''), ' · ',
      h('span', { class: 'mono' }, n.type === 'iface' ? '⇄ ' + (n.bind_interface || '—') : n.server + ':' + n.port)];
    if (n.detour) bits.push(' · → через ', n.detour);
    if (n.type === 'awg' && !n.disabled) bits.push(' ', linkBadge(n));
    return bits;
  }

  let query = '';
  const searchBox = h('input', { type: 'search', class: 'search', hidden: true, placeholder: 'Поиск по имени, серверу, типу', 'aria-label': 'Поиск узлов', oninput: (e) => { query = e.target.value.trim().toLowerCase(); drawTable(); } });
  // Выбранные для массовых действий узлы (по имени).
  const picked = new Set();
  const matches = (n) => !query || (n.name + ' ' + n.server + ' ' + n.type).toLowerCase().includes(query);
  let sortFast = false; // порядок только на экране: порядок узлов в настройках не меняется
  const sortBtn = h('button', { type: 'button', class: 'btn sm', hidden: true, 'aria-pressed': 'false',
    title: 'Показать сначала узлы с наименьшей задержкой. Порядок узлов в настройках не меняется.', onclick: () => { sortFast = !sortFast; drawTable(); } }, 'Сначала быстрые');
  function drawTable() {
    clear(tableBox);
    pingCells.clear();
    for (const name of [...picked]) if (!s.nodes.some((n) => n.name === name)) picked.delete(name);
    if (!s.nodes.length) { tableBox.append(h('div', { class: 'empty' }, 'Узлов пока нет. Добавьте подписку или ссылки в поле выше.')); return; }
    const locked = ramNames();
    const lockTip = 'Узел подписки в ОЗУ: им управляет подписка. Лишнее отсекайте кнопкой «Фильтр…» у подписки; копия «⧉» станет обычным узлом.';
    let rows = s.nodes.map((n, i) => [n, i]).filter(([n]) => matches(n));
    const visible = rows.map(([n]) => n);
    if (sortFast) rows = rows.sort((a, b) => pingValue(a[0]) - pingValue(b[0]) || a[1] - b[1]);
    const allPicked = visible.length > 0 && visible.every((n) => picked.has(n.name));
    const responding = s.nodes.filter((n) => !n.disabled && pingValue(n) < Infinity);
    bulkPing.label = bulkPing.running ? h('span', { class: 'small mute' }, 'Проверено ' + bulkPing.done + ' из ' + bulkPing.total + '…') : null;
    sortBtn.classList.toggle('on', sortFast); sortBtn.setAttribute('aria-pressed', String(sortFast));
    const bulk = h('div', { class: 'bulk' + (picked.size ? ' on' : '') },
      h('label', { class: 'chk' },
        h('input', { type: 'checkbox', checked: allPicked, 'aria-label': 'Выбрать все показанные узлы', onchange: (e) => {
          for (const n of visible) e.target.checked ? picked.add(n.name) : picked.delete(n.name);
          drawTable();
        } }), query ? 'Выбрать все найденные (' + visible.length + ')' : 'Выбрать все'),
      picked.size ? [
        h('span', { class: 'bulk-n' }, 'Выбрано: ' + picked.size),
        h('button', { class: 'btn sm', title: 'Собрать выбранные узлы в новую группу или добавить в существующую', onclick: groupPicked }, 'В группу…'),
        h('button', { class: 'btn sm', disabled: bulkPing.running, title: 'Проверить задержку выбранных узлов', onclick: () => checkMany(s.nodes.filter((n) => picked.has(n.name))) }, bulkPing.running ? 'Проверяю…' : 'Проверить'),
        h('button', { class: 'btn sm', onclick: () => setPickedOff(true) }, 'Отключить'),
        h('button', { class: 'btn sm', onclick: () => setPickedOff(false) }, 'Включить'),
        h('button', { class: 'btn sm danger', onclick: delPicked }, 'Удалить'),
        h('button', { class: 'btn sm', onclick: () => { picked.clear(); drawTable(); } }, 'Снять выбор'),
      ] : [
        h('span', { class: 'bulk-r' }, bulkPing.label),
        responding.length ? h('button', { type: 'button', class: 'btn sm', title: 'Отметить узлы, которые ответили на проверку', onclick: () => { for (const n of responding) picked.add(n.name); drawTable(); } }, 'Выбрать отвечающие (' + responding.length + ')') : null,
        h('button', { type: 'button', class: 'btn sm', disabled: bulkPing.running, title: 'Проверить задержку всех включённых узлов', onclick: () => checkMany(s.nodes) }, bulkPing.running ? 'Проверяю…' : 'Проверить все'),
      ]);
    tableBox.append(bulk, h('div', { class: 'tw' }, h('table', { class: 'nodes' },
      h('thead', h('tr', h('th', { class: 'sel' }, ''), h('th', 'Узел'), h('th', 'Пинг'), h('th', ''))),
      h('tbody', rows.map(([n, i]) => {
        const ping = h('td', { class: 'nowrap' }, pingCell(n));
        pingCells.set(n.name, ping);
        return h('tr', { class: n.disabled ? 'off' : '' },
          h('td', { class: 'sel' }, h('input', { type: 'checkbox', checked: picked.has(n.name), 'aria-label': 'Выбрать ' + n.name, onchange: (e) => { e.target.checked ? picked.add(n.name) : picked.delete(n.name); drawTable(); } })),
          h('td', h('div', { class: 'nb' }, n.name, n.offline ? h('span', { class: 'badge warn', style: 'margin-left:8px' }, 'ждёт загрузки') : n.disabled ? h('span', { class: 'badge', style: 'margin-left:8px' }, 'отключён') : null, locked.has(n.name) && !n.offline ? h('span', { class: 'badge', style: 'margin-left:8px', title: lockTip }, 'ОЗУ') : null), h('div', { class: 'small mute' }, nodeMeta(n))),
          ping,
          h('td', { class: 'act' },
            n.type === 'iface' && S.system && S.system.platform && S.system.platform.os === 'openwrt' ? h('button', { class: 'btn sm', disabled: busyInterfaceRestart.has(n.bind_interface), title: 'Перезапустить интерфейс через OpenWrt netifd, не перезапуская ядро', 'aria-label': 'Перезапустить интерфейс ' + n.bind_interface, onclick: () => restartInterface(n) }, busyInterfaceRestart.has(n.bind_interface) ? 'Перезапуск…' : '↻ Интерфейс') : null, ' ',
            h('button', { class: 'btn sm', disabled: locked.has(n.name), title: locked.has(n.name) ? lockTip : '', onclick: () => editNode(i) }, 'Изменить'), ' ',
            h('button', { class: 'btn sm', disabled: locked.has(n.name), title: locked.has(n.name) ? lockTip : n.disabled ? 'Включить узел' : 'Отключить узел', 'aria-label': (n.disabled ? 'Включить ' : 'Отключить ') + n.name, onclick: () => { n.disabled = !n.disabled; st.touch(); drawTable(); } }, n.disabled ? 'Вкл' : 'Выкл'), ' ',
            h('button', { class: 'btn sm', disabled: !!n.offline, title: 'Дублировать', onclick: () => dup(i) }, '⧉'), ' ',
            h('button', { class: 'btn sm danger', disabled: locked.has(n.name), title: locked.has(n.name) ? lockTip : '', 'aria-label': 'Удалить ' + n.name, onclick: () => del(i) }, '✕')));
      })))));
  }
  function setPickedOff(off) {
    const locked = ramNames();
    let skipped = 0;
    for (const n of s.nodes) if (picked.has(n.name)) { if (locked.has(n.name)) skipped++; else n.disabled = off; }
    if (skipped) toast('Узлы подписки в ОЗУ пропущены (' + skipped + '): ими управляет подписка.', 'warn');
    st.touch(); drawTable();
  }
  async function delPicked() {
    const locked = ramNames();
    const names = new Set([...picked].filter((nm) => !locked.has(nm)));
    if (names.size < picked.size) toast('Узлы подписки в ОЗУ не удаляются: отсекайте их фильтром подписки.', 'warn');
    if (!names.size) return;
    const used = s.groups.filter((g) => g.members.some((m) => names.has(m))).map((g) => g.name);
    const fromSub = (s.subscriptions || []).some((x) => (x.nodes || []).some((r) => names.has(r.node_name)));
    const msg = 'Удалить выбранные узлы (' + names.size + ')?' + (used.length ? ' Они будут убраны из групп: ' + used.join(', ') + '.' : '') +
      (fromSub ? ' Часть узлов из подписки: при её обновлении они вернутся, если не отсечь их кнопкой «Фильтр…».' : '');
    if (!(await confirmBox(msg))) return;
    s.nodes = s.nodes.filter((n) => !names.has(n.name));
    for (const g of s.groups) g.members = g.members.filter((m) => !names.has(m));
    for (const x of s.nodes) if (names.has(x.detour)) x.detour = '';
    for (const x of s.subscriptions || []) x.nodes = (x.nodes || []).filter((r) => !names.has(r.node_name));
    for (const nm of names) picked.delete(nm);
    st.pruneRefs(); st.touch(); redraw();
    toast('Удалено узлов: ' + names.size + '. Сохраните настройки.', 'ok');
  }
  function takenNames() { return new Set([...s.nodes.map((n) => n.name), ...s.groups.map((g) => g.name), 'direct', 'block']); }
  function dup(i) {
    const c = JSON.parse(JSON.stringify(s.nodes[i]));
    c.name = st.uniqueName(c.name + ' копия', takenNames());
    s.nodes.splice(i + 1, 0, c); st.touch(); redraw();
  }
  async function del(i) {
    const n = s.nodes[i];
    const used = s.groups.filter((g) => g.members.includes(n.name)).map((g) => g.name);
    const msg = 'Удалить узел «' + n.name + '»?' + (used.length ? ' Он будет убран из групп: ' + used.join(', ') + '.' : '');
    if (!(await confirmBox(msg))) return;
    for (const g of s.groups) g.members = g.members.filter((m) => m !== n.name);
    for (const x of s.nodes) if (x.detour === n.name) x.detour = '';
    s.nodes.splice(i, 1); st.pruneRefs(); st.touch(); redraw();
  }
  const count = h('span', { class: 'mute small' });
  function redraw() { searchBox.hidden = s.nodes.length <= 8; sortBtn.hidden = s.nodes.length < 2; count.textContent = 'Узлов: ' + s.nodes.length; drawTable(); }

  // ---- импорт ----
  const imp = { text: '', url: '', agent: 'auto', custom: '' };
  // Неподдерживаемое считается отдельно от ошибок разбора; одинаковые причины — одной строкой:
  // подписка может дать сотни записей.
  const byReason = (list) => {
    const m = new Map();
    for (const e of list) {
      const i = e.indexOf(': ');
      const reason = i < 0 ? e : e.slice(i + 2);
      m.set(reason, (m.get(reason) || 0) + 1);
    }
    return h('ul', [...m].slice(0, 20).map(([r, c]) => h('li', { class: 'mono' }, r, c > 1 ? ' ×' + c : '')));
  };
  function errorNote(errors) {
    const unsupported = errors.filter((e) => /не поддержива|не переносится/.test(e));
    const broken = errors.filter((e) => !unsupported.includes(e));
    return h('div',
      unsupported.length ? note('warn', h('b', 'Не поддерживается и пропущено: ' + unsupported.length), byReason(unsupported)) : null,
      broken.length ? note('err', h('b', 'Не удалось разобрать (' + broken.length + '):'), byReason(broken)) : null);
  }
  // ---- куда добавить ----
  // Для добавляемых узлов: только в список, в новую группу или в существующую. Для подписки «новая
  // группа» — её отдельная группа, а «в группу» — эта группа одной строкой внутри существующей.
  const newDest = () => ({ mode: '', name: '', type: 'urltest', url: DEFAULT_PROBE, into: '', main: null });
  const plainGroups = () => s.groups.filter((g) => !st.subscriptionOf(g.name));
  // Первая созданная группа по умолчанию становится основной: иначе трафик остаётся «напрямую».
  const wantMain = (d) => (d.main === null ? !s.groups.length : !!d.main);
  let destSeq = 0;
  function destForm(d, o = {}) {
    const id = ++destSeq;
    const el = h('div', { class: 'dest' });
    const isSub = () => !!(o.sub && o.sub());
    const fallback = () => (o.none === false || isSub() ? 'new' : 'none');
    const mode = () => { const m = d.mode || fallback(); return m === 'into' && !plainGroups().length ? fallback() : m; };
    const base = () => (o.base ? o.base() : s.groups.length ? 'Группа' : 'Proxy');
    let nameIn = null;
    const info = (m, sub) => ({
      none: sub ? 'Подписка сохранится, её узлы появятся в списке. Собрать их в группу можно позже кнопкой «Сделать группой…».' : 'Узлы появятся в списке ниже. В группу их можно добавить позже.',
      new: sub ? 'Все узлы подписки соберутся в отдельную группу: её можно проверять, выбирать в маршрутах и добавлять в другие группы. Состав обновляется вместе с подпиской.' : 'Все узлы соберутся в новую группу.',
      into: sub ? 'Подписка станет участником выбранной группы одной строкой — со всеми своими узлами внутри. Состав обновляется вместе с подпиской.' : 'Узлы станут участниками выбранной группы.',
    })[m];
    const mainBox = () => h('div',
      h('label', { class: 'check' },
        h('input', { type: 'checkbox', checked: wantMain(d), onchange: (e) => { d.main = e.target.checked; } }),
        h('span', 'Сделать основной: через неё пойдёт весь трафик без правил')),
      h('p', { class: 'small mute', style: 'margin:-4px 0 8px 24px' }, 'Сейчас такой трафик идёт напрямую, мимо VPN.'));
    function newFields() {
      nameIn = h('input', { type: 'text', value: d.name, placeholder: base(), autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Название группы', oninput: (e) => { d.name = e.target.value; } });
      const typeSel = h('select', { 'aria-label': 'Как выбирать узел', onchange: (e) => { d.type = e.target.value; draw(); } },
        modeOpts().map(([v, t]) => h('option', { value: v, selected: v === d.type }, t)));
      return h('div',
        fgrid(field('Название группы', nameIn, 'Можно оставить пустым: имя подставится само.'), field('Как выбирать узел', typeSel)),
        h('p', { class: 'small mute', style: 'margin:-2px 0 10px' }, (MODES[d.type] || {}).hint || ''),
        d.type === 'selector' ? null : field('Чем проверять доступность узла', probePick(d, null, () => {}),
          'Ядро делает запрос по этому адресу через каждый узел и измеряет время ответа. ICMP-пинг ядро не умеет, поэтому используется HTTP(S). Адреса «по IP» работают, даже если DNS не отвечает. Интервал проверки и остальное можно поменять на странице «Группы».'),
        s.final === 'direct' ? mainBox() : null);
    }
    function intoFields(sub) {
      const list = plainGroups();
      if (!list.some((g) => g.name === d.into)) d.into = list[0].name;
      return h('div',
        field('Группа', h('select', { 'aria-label': 'В какую группу добавить', onchange: (e) => { d.into = e.target.value; } },
          list.map((g) => h('option', { value: g.name, selected: g.name === d.into }, g.name + ' — ' + ((MODES[g.type] || {}).name || g.type) + ', участников: ' + g.members.length)))),
        sub ? h('p', { class: 'small mute' }, 'Адрес и интервал проверки узлов самой подписки можно поменять на странице «Группы».') : null);
    }
    function draw() {
      clear(el);
      nameIn = null;
      const m = mode(), sub = isSub(), none = !plainGroups().length;
      const choices = [...(o.none === false ? [] : [['none', 'Только добавить']]), ['new', sub ? 'Создать группу подписки' : 'Создать группу'], ['into', 'Добавить в группу']];
      apd(el,
        h('div', { class: 'row', role: 'radiogroup', 'aria-label': 'Куда добавить', style: 'gap:6px' }, choices.map(([v, t]) => {
          const off = v === 'into' && none;
          return h('label', { class: 'chip', title: off ? 'Групп пока нет: сначала создайте группу' : null },
            h('input', { type: 'radio', name: 'dest' + id, value: v, checked: m === v, disabled: off, onchange: () => {
              d.mode = v; draw();
              const again = el.querySelector('input[type=radio][value="' + v + '"]'); if (again) again.focus();
            } }), h('span', t));
        })),
        h('p', { class: 'small mute', style: 'margin:6px 0 8px' }, info(m, sub)),
        m === 'new' ? newFields() : null,
        m === 'into' ? intoFields(sub) : null);
    }
    draw();
    return { el, mode, base, redraw: draw, refresh: () => { if (nameIn) nameIn.placeholder = base(); } };
  }
  // Подпись в окне отбора узлов: куда они попадут.
  const destLine = (d, mode, sub, base) => 'Куда: ' + (mode === 'new'
    ? (sub ? 'новая группа подписки «' : 'новая группа «') + ((d.name || '').trim() || base) + '» — ' + ((MODES[d.type] || {}).name || d.type)
    : mode === 'into' ? (sub ? 'подписка в группу «' : 'в группу «') + d.into + '»'
      : sub ? 'подписка и узлы без группы' : 'только в список узлов');
  // Новая группа из узлов по выбору в форме.
  function createGroup(d, base, members) {
    const main = s.final === 'direct' && wantMain(d); // считаем до добавления: «первая» — пока групп нет
    const g = newGroup(st.uniqueName((d.name || '').trim() || base, takenNames()), d.type, members);
    if (g.url !== undefined) g.url = (d.url || '').trim() || DEFAULT_PROBE;
    s.groups.push(g);
    if (main) s.final = g.name;
    return g;
  }
  function joinGroup(d, names) {
    const g = s.groups.find((x) => x.name === d.into);
    if (!g) return null;
    for (const m of names) if (!g.members.includes(m)) { g.members.push(m); if (g.type === 'selector' && !g.default) g.default = m; }
    return g;
  }
  // Что сделать с только что добавленными узлами; возвращает фразу для уведомления.
  function placeNodes(names, d, mode, base) {
    if (!names.length) return '';
    if (mode === 'new') return ' Создана группа «' + createGroup(d, base, names).name + '».';
    if (mode === 'into') { const g = joinGroup(d, names); return g ? ' Добавлены в группу «' + g.name + '».' : ''; }
    return '';
  }

  // Один подходящий узел добавляется сразу, для нескольких открывается окно отбора.
  async function choose(nodes, lead) {
    if (nodes.length === 1 && coreSupports(nodes[0], s.core)) return { nodes, filter: null };
    return nodes.length ? pickNodes(nodes, s.core, TYPE_NAME, undefined, undefined, h('p', { class: 'small mute', style: 'margin:0 0 10px' }, lead)) : { nodes: [], filter: null };
  }
  const impRes = h('div');
  async function applyImport(r, d, mode) {
    const errors = (r && r.errors) || [];
    const base = dest.base();
    const picked = await choose((r && r.nodes) || [], destLine(d, mode, false, base));
    if (!picked) return false;
    const nodes = picked.nodes;
    const taken = takenNames();
    for (const n of nodes) { n.name = st.uniqueName(n.name || (n.server + ':' + n.port), taken); taken.add(n.name); s.nodes.push(n); }
    const placed = placeNodes(nodes.map((n) => n.name), d, mode, base);
    if (nodes.length) { st.touch(); redraw(); dest.redraw(); }
    clear(impRes).append(
      nodes.length ? note('ok', 'Добавлено узлов: ' + nodes.length + '.' + placed + ' Не забудьте сохранить настройки.') : note('warn', 'Ни одного узла не распознано.'),
      errorNote(errors));
    return nodes.length > 0;
  }
  const subscriptionsBox = h('div');
  const subscriptionsResult = h('div');
  // Сведения провайдера о подписках (название, трафик, срок) живут только в памяти страницы: ни в настройки,
  // ни на флеш-память они не попадают. Заполняются при каждом скачивании подписки и по кнопке «Остаток».
  const subInfo = new Map();
  const infoBusy = new Set();
  const remember = (url, result) => { subInfo.set(url, { info: (result && result.info) || null, at: Date.now() }); };
  // Подписки в ОЗУ: узлы таких подписок ведёт сервер (скачал ли, когда, что с ошибкой). Страница их не правит:
  // отсекать лишнее нужно фильтром подписки.
  const ram = { map: new Map(), inRam: true, dir: '' };
  const ramNames = () => new Set((s.subscriptions || []).filter((x) => x.ram).flatMap((x) => (x.nodes || []).map((r) => r.node_name)));
  async function loadRam() {
    if (!(s.subscriptions || []).some((x) => x.ram)) { ram.map.clear(); return; }
    try {
      const r = await get('api/subs/state');
      ram.map = new Map(((r && r.subs) || []).map((x) => [x.url, x]));
      ram.inRam = !r || r.in_ram !== false; ram.dir = (r && r.dir) || '';
    } catch (e) { /* состояние подписок не критично для страницы */ }
  }
  const infoOf = (url) => (subInfo.get(url) || {}).info || (ram.map.get(url) || {}).info || null;
  let subscriptionsBusy = false;
  const subscriptionNodeName = (n) => {
    const name = String(n.name || '').trim();
    return name || String(n.server ? n.server + ':' + n.port : n.type || 'Узел').trim();
  };
  function showSubscriptionResult(r) {
    const nodes = (r && r.nodes) || [], errors = (r && r.errors) || [];
    clear(impRes).append(
      nodes.length ? note('ok', 'Распознано узлов: ' + nodes.length + '.') : note('warn', 'Ни одного узла не распознано.'),
      errorNote(errors));
  }
  // Группа подписки: все узлы одним списком (по пингу выбирается лучший); при обновлении подписки состав синхронизируется.
  const subTitle = (sub) => { const t = infoOf(sub.url); if (t && t.title) return t.title; try { return new URL(sub.url).hostname; } catch { return 'Подписка'; } };
  const subGroup = (sub) => (sub.group ? s.groups.find((g) => g.name === sub.group) : null);
  const parentsOf = (sub) => (subGroup(sub) ? s.groups.filter((g) => g.members.includes(sub.group)).map((g) => g.name) : []);
  const liveNames = (sub) => (sub.nodes || []).map((r) => r.node_name).filter((nm) => s.nodes.some((n) => n.name === nm && !n.disabled));
  function makeGroup(sub, d) {
    const g = createGroup(d, subTitle(sub), liveNames(sub));
    sub.group = g.name;
    return g;
  }
  // Группа подписки по выбору в форме: отдельная и, если нужно, вложенная в существующую группу.
  function groupSubscription(sub, d, mode) {
    if (mode === 'none') return '';
    const own = makeGroup(sub, mode === 'new' ? d : { ...newDest(), main: false });
    if (mode === 'new') return ' Создана группа «' + own.name + '».';
    const g = joinGroup(d, [own.name]);
    return ' Создана группа «' + own.name + '»' + (g ? ' и добавлена в «' + g.name + '».' : '.');
  }
  // Группа для уже сохранённой подписки.
  function groupDialog(sub) {
    const d = newDest();
    const form = destForm(d, { none: false, sub: () => true, base: () => subTitle(sub) });
    modal({
      title: 'Группа для подписки «' + subTitle(sub) + '»', body: form.el,
      buttons: [{ text: 'Отмена' }, { text: 'Создать', primary: true, onclick: () => {
        if (!liveNames(sub).length) { toast('В подписке нет включённых узлов', 'warn'); return false; }
        const text = groupSubscription(sub, d, form.mode());
        st.touch(); drawSubscriptions();
        toast(text.trim() + ' Сохраните настройки.', 'ok');
      } }],
    });
  }
  // Выбранные в таблице узлы — в новую или существующую группу.
  function groupPicked() {
    const chosen = s.nodes.filter((n) => picked.has(n.name));
    const live = chosen.filter((n) => !n.disabled);
    if (!live.length) { toast('Выбранные узлы выключены: включите их, чтобы добавить в группу', 'warn'); return; }
    const d = newDest();
    const form = destForm(d, { none: false });
    modal({
      title: 'В группу: узлов ' + live.length,
      body: h('div', chosen.length !== live.length ? note('warn', 'Выключенные узлы пропущены: ' + (chosen.length - live.length) + '.') : null, form.el),
      buttons: [{ text: 'Отмена' }, { text: 'Готово', primary: true, onclick: () => {
        const names = live.map((n) => n.name);
        const text = placeNodes(names, d, form.mode(), form.base());
        if (!text) { toast('Выберите группу', 'err'); return false; }
        picked.clear(); st.touch(); redraw(); dest.redraw();
        toast('Узлов: ' + names.length + '.' + text + ' Сохраните настройки.', 'ok');
      } }],
    });
  }
  function syncGroup(sub, previousNames) {
    const g = subGroup(sub);
    if (!g) return;
    const old = new Set(previousNames);
    g.members = [...g.members.filter((m) => !old.has(m)), ...liveNames(sub)];
    if (g.default && !g.members.includes(g.default)) g.default = g.members[0] || '';
  }
  function mergeSubscription(sub, result) {
    const all = (result && result.nodes) || [], errors = (result && result.errors) || [];
    if (!all.length) throw new Error('подписка не содержит распознанных узлов');
    const incoming = applyFilter(all, sub.filter, s.core);
    if (!incoming.length) throw new Error('под фильтр подписки не подходит ни один узел');

    const refs = Array.isArray(sub.nodes) ? sub.nodes : [];
    const tracked = new Set(refs.map((ref) => ref.node_name));
    const oldNodes = s.nodes.filter((n) => tracked.has(n.name));
    const oldByName = new Map(oldNodes.map((n) => [n.name, n]));
    const otherNodes = s.nodes.filter((n) => !tracked.has(n.name));
    const taken = new Set([...otherNodes.map((n) => n.name), ...s.groups.map((g) => g.name)]);
    const bySource = new Map();
    for (const ref of refs) {
      if (!bySource.has(ref.source_name)) bySource.set(ref.source_name, []);
      bySource.get(ref.source_name).push(ref);
    }

    const updatedNodes = [], updatedRefs = [], matched = new Set();
    for (const node of incoming) {
      const sourceName = subscriptionNodeName(node);
      const candidates = bySource.get(sourceName) || [];
      const previous = candidates.shift();
      let nodeName = previous && !taken.has(previous.node_name)
        ? previous.node_name
        : st.uniqueName(sourceName, taken);
      const old = oldByName.get(nodeName);
      if (old) {
        matched.add(nodeName);
        if (old.disabled !== undefined) node.disabled = old.disabled;
        if (old.detour) node.detour = old.detour;
        if (old.bind_interface) node.bind_interface = old.bind_interface;
        if (old.system && (node.type === 'wireguard' || node.type === 'awg')) node.system = true;
      }
      node.name = nodeName;
      taken.add(nodeName);
      updatedNodes.push(node);
      updatedRefs.push({ source_name: sourceName, node_name: nodeName });
    }

    // При частично разобранной подписке сохраняем узлы, которые могли не попасть в ответ из-за ошибки.
    const sourceOf = new Map(refs.map((ref) => [ref.node_name, ref.source_name]));
    const inErrors = (n) => errors.some((e) => String(e).includes(sourceOf.get(n.name) || n.name));
    const retained = errors.length ? oldNodes.filter((n) => !matched.has(n.name) && inErrors(n) && applyFilter([n], sub.filter, s.core).length) : [];
    const retainedNames = new Set(retained.map((n) => n.name));
    sub.nodes = [
      ...(errors.length ? refs.filter((ref) => retainedNames.has(ref.node_name)) : []),
      ...updatedRefs,
    ];
    s.nodes = [...otherNodes, ...retained, ...updatedNodes];
    syncGroup(sub, refs.map((ref) => ref.node_name));
    return { count: updatedNodes.length, errors };
  }
  const expireText = (sec) => {
    const date = new Date(sec * 1000).toLocaleDateString();
    const days = Math.ceil((sec * 1000 - Date.now()) / 86400000);
    return days < 0 ? 'истёк ' + date : 'до ' + date + ' (осталось ' + days + ' дн.)';
  };
  async function queryInfo(sub) {
    if (infoBusy.has(sub.url)) return;
    infoBusy.add(sub.url); drawSubscriptions();
    try {
      const r = await post('api/import/info', { url: sub.url, user_agent: sub.user_agent || '' });
      subInfo.set(sub.url, { info: r.info && Object.keys(r.info).length ? r.info : null, at: Date.now() });
    } catch (e) { subInfo.set(sub.url, { err: (e && e.message) || 'ошибка', at: Date.now() }); }
    finally { infoBusy.delete(sub.url); drawSubscriptions(); }
  }
  // Остаток у всех подписок; по две за раз, чтобы не заваливать провайдеров запросами.
  async function queryAllInfo() {
    const list = [...(s.subscriptions || [])];
    let next = 0;
    await Promise.all([0, 1].map(async () => { while (next < list.length) await queryInfo(list[next++]); }));
  }
  function infoBlock(sub) {
    // у подписки в ОЗУ сведения провайдера уже пришли вместе с подпиской при загрузке на роутере
    const rs = sub.ram ? ram.map.get(sub.url) : null;
    const e = subInfo.get(sub.url) || (rs && rs.info ? { info: rs.info, at: rs.at * 1000, loaded: true } : null);
    if (infoBusy.has(sub.url)) return h('div', { class: 'subtraffic small mute' }, h('span', { class: 'spin' }), 'Спрашиваю у провайдера…');
    if (!e) return null;
    const when = new Date(e.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const stamp = h('div', { class: 'small mute' }, e.loaded ? 'Получено при загрузке подписки в ' + when + '; на флеш-память не записывается' : 'Запрошено в ' + when + '; в настройки не сохраняется');
    if (e.err) return h('div', { class: 'subtraffic' }, note('warn', 'Не удалось узнать: ' + e.err), stamp);
    const i = e.info;
    if (!i) return h('div', { class: 'subtraffic' }, h('div', { class: 'small mute' }, 'Провайдер не сообщил ни названия, ни трафика, ни срока.'), stamp);
    const label = (t) => h('span', { class: 'mute' }, t);
    const rows = [];
    if (i.title) rows.push(h('div', label('Название: '), h('b', i.title)));
    if (i.traffic) {
      const used = (i.upload || 0) + (i.download || 0);
      if (i.total > 0) {
        const pct = Math.min(100, used / i.total * 100), left = Math.max(0, i.total - used);
        rows.push(h('div', { class: 'row', style: 'gap:12px;align-items:center;flex-wrap:nowrap' }, pctRing(pct, { size: 46, label: 'Использовано трафика' }),
          h('div', label('Трафик: '), 'использовано ', h('b', fmtBytes(used)), ' из ', h('b', fmtBytes(i.total)), ' (' + (pct > 0 && pct < 1 ? '<1' : Math.round(pct)) + '%), осталось ', fmtBytes(left))));
      } else rows.push(h('div', label('Трафик: '), 'использовано ', h('b', fmtBytes(used)), ', лимит не задан'));
    }
    if (i.has_expire) rows.push(h('div', label('Срок: '), i.expire ? expireText(i.expire) : 'без ограничения'));
    if (i.updated) rows.push(h('div', label('Метка провайдера: '), i.updated));
    if (i.update_hours) rows.push(h('div', label('Обновлять советуют: '), 'раз в ' + i.update_hours + ' ч'));
    for (const n of i.notes || []) rows.push(h('div', { class: 'small' }, n));
    if (i.web_page && /^https?:\/\//i.test(i.web_page)) rows.push(h('div', h('a', { href: i.web_page, target: '_blank', rel: 'noopener noreferrer' }, 'Личный кабинет провайдера')));
    rows.push(stamp);
    return h('div', { class: 'subtraffic' }, rows);
  }
  const hhmm = (sec) => new Date(sec * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  // Узлы подписки в ОЗУ не попадают на флеш-память; после перезапуска панели их возвращает временная копия,
  // после перезагрузки роутера подписка скачивается заново.
  function dropOffline(sub) {
    const names = new Set((sub.nodes || []).map((r) => r.node_name));
    const gone = new Set(s.nodes.filter((n) => n.offline && names.has(n.name)).map((n) => n.name));
    if (!gone.size) return;
    s.nodes = s.nodes.filter((n) => !gone.has(n.name));
    sub.nodes = (sub.nodes || []).filter((r) => !gone.has(r.node_name));
    for (const g of s.groups) g.members = g.members.filter((m) => !gone.has(m));
    st.pruneRefs();
  }
  function setRam(sub, on) {
    sub.ram = on || undefined;
    if (!on) dropOffline(sub);
    st.touch(); redraw(); drawSubscriptions(); ramWatch();
    toast(on ? 'Подписка будет только в ОЗУ. Сохраните настройки.' : 'Подписка снова хранится как обычно. Сохраните настройки.', 'ok');
  }
  function ramBlock(sub) {
    const toggle = h('label', { class: 'check', title: 'Узлы подписки и конфиг ядра не пишутся на флеш-память. При запуске роутера панель сама скачивает подписку (сеть поднимается не сразу, поэтому с повторами). На флеш-памяти остаются адрес, фильтр и имена узлов.' },
      h('input', { type: 'checkbox', checked: !!sub.ram, disabled: subscriptionsBusy, onchange: (e) => setRam(sub, e.target.checked) }),
      h('span', 'Только в ОЗУ: скачивать при запуске'));
    if (!sub.ram) return h('div', { class: 'subram' }, toggle);
    const x = ram.map.get(sub.url);
    let line;
    if (!x) line = note('warn', 'Сохраните настройки: после этого подписка скачается, а её узлы останутся только в ОЗУ.');
    else if (x.busy) line = h('div', { class: 'small mute' }, h('span', { class: 'spin' }), 'Скачиваю подписку…');
    else if (!x.loaded) line = note('warn', (x.error ? 'Не скачано: ' + x.error : 'Ждёт загрузки.') + (x.retry_at ? ' Повтор в ' + hhmm(x.retry_at) + '.' : '') + ' Пока группа подписки ведёт напрямую (direct).');
    else line = h('div', { class: 'small' }, 'В ОЗУ с ' + hhmm(x.at) + (x.from_cache ? ' (из временной копии; свежая скачается позже)' : '') + ', узлов: ' + x.count,
      x.error ? h('div', { class: 'small', style: 'color:var(--warn)' }, 'Последнее обновление не удалось: ' + x.error + (x.retry_at ? '; повтор в ' + hhmm(x.retry_at) : '')) : null);
    return h('div', { class: 'subram' }, toggle, line,
      ram.inRam ? null : note('warn', 'Каталог «' + ram.dir + '» лежит не в оперативной памяти: на этом устройстве копия подписки может оказаться на диске.'));
  }
  const HOURS = [[0, 'только при запуске'], [6, 'каждые 6 ч'], [12, 'каждые 12 ч'], [24, 'раз в сутки'], [72, 'раз в 3 суток'], [168, 'раз в неделю']];
  function ramSchedule() {
    if (!(s.subscriptions || []).some((x) => x.ram)) return null;
    s.update = s.update || {};
    const cur = Number(s.update.subs_hours || 0);
    return h('div', { class: 'row small', style: 'margin-top:12px;gap:8px;align-items:center' },
      h('span', { class: 'mute' }, 'Подписки в ОЗУ обновлять:'),
      h('select', { 'aria-label': 'Как часто обновлять подписки в ОЗУ', onchange: (e) => { s.update.subs_hours = Number(e.target.value) || undefined; st.touch(); } },
        HOURS.map(([v, t]) => h('option', { value: String(v), selected: v === cur }, t))));
  }
  const AUTO_HOURS = [[0, '0 ч — не обновлять'], [1, 'каждый час'], [6, 'каждые 6 ч'], [12, 'каждые 12 ч'], [24, 'раз в сутки'], [72, 'раз в 3 суток'], [168, 'раз в неделю']];
  // Автообновление обычных подписок (узлы которых лежат в настройках). По умолчанию выключено.
  function autoSchedule() {
    if (!(s.subscriptions || []).some((x) => !x.ram)) return null;
    s.update = s.update || {};
    const cur = Number(s.update.subs_auto_hours || 0);
    return h('div', { class: 'subauto' },
      h('div', { class: 'row small', style: 'margin-top:12px;gap:8px;align-items:center;flex-wrap:wrap' },
        h('span', { class: 'mute' }, 'Обычные подписки проверять сами:'),
        h('select', { 'aria-label': 'Как часто проверять обычные подписки', onchange: (e) => { s.update.subs_auto_hours = Number(e.target.value) || undefined; st.touch(); drawSubscriptions(); } },
          AUTO_HOURS.map(([v, t]) => h('option', { value: String(v), selected: v === cur }, t)))),
      cur ? chk(s.update, 'subs_auto_write', 'Перезаписывать узлы, если подписка изменилась', 'Если у провайдера изменился хотя бы один ключ, панель сама подставит новые узлы в сохранённые настройки и перезапустит ядро. Ваши отметки (выключен, цепочка) у узлов сохраняются. Если галочки нет, панель только напишет в журнал, что подписка изменилась.', { onchange: () => st.touch() }) : null,
      cur ? h('p', { class: 'small mute', style: 'margin:4px 0 0' }, 'Первая проверка — через 5 минут после запуска панели. Если ничего не изменилось, ничего не пишется.') : null);
  }
  function drawSubscriptions() {
    clear(subscriptionsBox);
    const list = s.subscriptions || [];
    bRefreshSubscriptions.disabled = subscriptionsBusy || list.length === 0;
    bInfoAll.disabled = list.length === 0 || infoBusy.size > 0;
    bRefreshSubscriptions.textContent = subscriptionsBusy ? 'Обновляю…' : 'Обновить подписки';
    if (!list.length) {
      subscriptionsBox.append(h('p', { class: 'small mute' }, 'Сохранённых подписок пока нет. Вставьте адрес подписки в поле «Добавить».'));
      return;
    }
    subscriptionsBox.append(h('div', { class: 'stack' }, list.map((sub, i) => h('div', { class: 'subrow' },
      h('div', { class: 'subinfo' },
        h('div', { class: 'subtitle' }, h('b', subTitle(sub)),
          h('span', { class: 'badge' }, (sub.nodes || []).length + ' узлов'),
          subGroup(sub) ? h('span', { class: 'badge ok', title: 'Группа с узлами этой подписки; состав обновляется вместе с подпиской' }, 'группа: ' + sub.group) : null,
          parentsOf(sub).length ? h('span', { class: 'badge', title: 'Группа подписки входит в эти группы' }, 'входит в: ' + parentsOf(sub).join(', ')) : null,
          sub.ram ? h('span', { class: 'badge acc', title: 'Узлы этой подписки хранятся только в оперативной памяти и скачиваются при запуске' }, 'в ОЗУ') : null,
          sub.filter ? h('span', { class: 'badge acc', title: [(sub.filter.types || []).join(', '), (sub.filter.networks || []).join(', '), (sub.filter.security || []).filter((k) => k !== '-').map(securityLabel).join(', '), sub.filter.ports, sub.filter.name, sub.filter.exclude ? 'без: ' + sub.filter.exclude : ''].filter(Boolean).join(' · ') }, 'фильтр') : null),
        h('div', { class: 'suburl mono small mute' }, sub.url),
        ramBlock(sub),
        infoBlock(sub)),
      h('div', { class: 'subact' },
        h('button', { class: 'btn sm', disabled: infoBusy.has(sub.url), title: 'Спросить у провайдера название подписки, расход трафика и срок. Подписка не обновляется, ничего не сохраняется.', onclick: () => queryInfo(sub) }, infoBusy.has(sub.url) ? 'Спрашиваю…' : 'Остаток'),
        subGroup(sub) ? null : h('button', { class: 'btn sm', disabled: subscriptionsBusy, title: 'Собрать все узлы подписки в одну группу', onclick: () => groupDialog(sub) }, 'Сделать группой…'),
        h('button', { class: 'btn sm', disabled: subscriptionsBusy, title: 'Изменить, какие узлы подписки оставлять', onclick: () => editFilter(sub) }, 'Фильтр…'),
        h('button', { class: 'btn sm danger', disabled: subscriptionsBusy, title: 'Удалить подписку вместе с её узлами', onclick: () => removeSubscription(i) }, 'Удалить')))),
      ramSchedule(), autoSchedule()));
  }
  // Удаление подписки: по умолчанию вместе со всеми её узлами; можно оставить узлы обычными.
  function dropGroup(sub) { if (sub.group) s.groups = s.groups.filter((g) => g.name !== sub.group); }
  function removeSubscription(i) {
    const sub = s.subscriptions[i];
    const names = new Set((sub.nodes || []).map((r) => r.node_name));
    const mine = s.nodes.filter((n) => names.has(n.name));
    const inGroups = s.groups.filter((g) => g.name !== sub.group && g.members.some((m) => names.has(m) || m === sub.group)).map((g) => g.name);
    modal({
      title: 'Удалить подписку',
      body: h('div', h('p', 'Узлов этой подписки в списке: ' + mine.length + '.'),
        inGroups.length ? h('p', { class: 'small mute' }, 'Они будут убраны из групп: ' + inGroups.join(', ') + '.') : null,
        subGroup(sub) ? h('p', { class: 'small mute' }, 'Группа подписки «' + sub.group + '» тоже будет удалена; правила, которые на неё ссылаются, перейдут на direct.') : null,
        h('p', { class: 'small mute' }, 'Сохранить настройки нужно после удаления.')),
      buttons: [{ text: 'Отмена' },
        { text: 'Удалить, узлы оставить', onclick: () => { dropGroup(sub); s.subscriptions.splice(i, 1); st.pruneRefs(); st.touch(); drawSubscriptions(); } },
        { text: 'Удалить вместе с узлами', danger: true, onclick: () => {
          dropGroup(sub);
          s.subscriptions.splice(i, 1);
          s.nodes = s.nodes.filter((n) => !names.has(n.name));
          for (const x of s.nodes) if (names.has(x.detour)) x.detour = '';
          st.pruneRefs(); st.touch(); redraw(); drawSubscriptions();
          toast('Подписка и её узлы удалены: ' + mine.length + '. Сохраните настройки.', 'ok');
        } }],
    });
  }
  // Смена фильтра сохранённой подписки: список скачивается заново, узлы пересобираются по новому отбору.
  async function editFilter(sub) {
    subscriptionsBusy = true; drawSubscriptions();
    try {
      const result = await post('api/import/url', { url: sub.url, user_agent: sub.user_agent || '' });
      remember(sub.url, result);
      const all = (result && result.nodes) || [];
      if (!all.length) throw new Error('подписка не содержит распознанных узлов');
      const picked = await pickNodes(all, s.core, TYPE_NAME, sub.filter || null, 'Какие узлы подписки оставлять');
      if (!picked) return;
      sub.filter = picked.filter || undefined;
      if (sub.ram) { // узлы такой подписки пересоберёт сервер после сохранения
        st.touch();
        toast('Фильтр изменён. Сохраните настройки: узлы подписки в ОЗУ пересоберутся из уже скачанного.', 'ok');
        return;
      }
      const m = mergeSubscription(sub, result);
      st.pruneRefs(); st.touch(); redraw();
      toast('Фильтр применён, узлов подписки: ' + m.count + '. Сохраните настройки.', 'ok');
    } catch (e) { toastErr(e); }
    finally { subscriptionsBusy = false; drawSubscriptions(); }
  }
  async function addSubscription(d, mode) {
    const url = imp.url.trim();
    if (!url) { toast('Укажите URL подписки', 'err'); return; }
    if ((s.subscriptions || []).some((sub) => sub.url === url)) { toast('Эта подписка уже сохранена', 'warn'); return; }
    let added = false;
    subscriptionsBusy = true; drawSubscriptions();
    try {
      const agent = imp.agent === 'custom' ? imp.custom.trim() : imp.agent;
      const result = await post('api/import/url', { url, user_agent: agent });
      remember(url, result); // название подписки (если провайдер его сообщил) станет именем группы
      const found = (result && result.nodes) || [];
      showSubscriptionResult(result);
      if (!found.length) { toast('В подписке нет распознанных узлов', 'warn'); return; }
      const picked = await choose(found, destLine(d, mode, true, subTitle({ url })));
      if (!picked) return;
      const nodes = picked.nodes;

      const trackedElsewhere = new Set((s.subscriptions || []).flatMap((sub) => (sub.nodes || []).map((n) => n.node_name)));
      const taken = takenNames();
      const refs = [];
      const claimed = new Set();
      for (const node of nodes) {
        const sourceName = subscriptionNodeName(node);
        // Повторно используем совпадающие узлы, ранее импортированные разово по этому же URL.
        const existing = s.nodes.find((n) => !trackedElsewhere.has(n.name) && !claimed.has(n.name) && n.name === sourceName &&
          n.type === node.type && n.server === node.server && Number(n.port || 0) === Number(node.port || 0));
        const nodeName = existing ? existing.name : st.uniqueName(sourceName, taken);
        if (!existing) { node.name = nodeName; s.nodes.push(node); }
        refs.push({ source_name: sourceName, node_name: nodeName });
        taken.add(nodeName); claimed.add(nodeName);
      }
      // запоминаем заголовок, которым получен ответ: при обновлении формат и имена узлов не поменяются
      const created = { url, nodes: refs, user_agent: result.user_agent, filter: picked.filter || undefined };
      s.subscriptions.push(created);
      const groupText = groupSubscription(created, d, mode);
      st.touch(); redraw(); drawSubscriptions(); dest.redraw();
      added = true;
      const skipped = ((result && result.errors) || []).length;
      toast('Подписка добавлена: ' + refs.length + ' узлов.' + groupText + ' Сохраните настройки.' + (skipped ? ' Пропущено записей: ' + skipped + '.' : ''), 'ok');
    } catch (e) { toastErr(e); }
    finally { subscriptionsBusy = false; drawSubscriptions(); }
    return added;
  }
  async function refreshSubscriptions() {
    const list = [...(s.subscriptions || [])];
    if (!list.length || subscriptionsBusy) return;
    subscriptionsBusy = true; drawSubscriptions();
    const failures = [];
    let updated = 0;
    for (const sub of list) {
      if (sub.ram) { // подписку в ОЗУ скачивает и подставляет сервер; страница берёт у него результат
        try {
          await post('api/subs/refresh', { url: sub.url });
          await st.syncRam(); await loadRam();
          updated += (ram.map.get(sub.url) || {}).count || 0;
        } catch (e) { failures.push(sub.url + ': ' + ((e && e.message) || 'ошибка')); }
        continue;
      }
      try {
        const result = await post('api/import/url', { url: sub.url, user_agent: sub.user_agent || '' });
        remember(sub.url, result);
        const merged = mergeSubscription(sub, result);
        updated += merged.count;
        if (merged.errors.length) failures.push(sub.url + ': пропущено записей: ' + merged.errors.length);
      } catch (e) { failures.push(sub.url + ': ' + ((e && e.message) || 'ошибка')); }
    }
    if (updated) { if (list.some((x) => !x.ram)) st.touch(); redraw(); }
    clear(subscriptionsResult).append(failures.length
      ? note('warn', 'Обновлено узлов: ' + updated + '. Ошибки: ' + failures.join('; '))
      : note('ok', 'Подписки обновлены, узлов обработано: ' + updated + (list.some((x) => !x.ram) ? '. Не забудьте сохранить настройки.' : '.')));
    subscriptionsBusy = false; drawSubscriptions();
  }
  // Одно поле на всё: адрес подписки, ссылки или конфигурация — что вставлено, видно по подсказке.
  // http(s) с логином, портом и без пути — это прокси-сервер, а не подписка.
  const isSubscription = (text) => {
    if (!/^https?:\/\/\S+$/i.test(text)) return false;
    try { const u = new URL(text); return !(u.username && u.port && u.pathname === '/' && !u.search); } catch (e) { return false; }
  };
  const describe = (text) => {
    if (!text) return 'Вставьте ссылку на подписку, ссылки на узлы или конфигурацию. Файл можно перетащить в поле.';
    if (isSubscription(text)) return 'Это адрес подписки: узлы можно будет обновлять кнопкой.';
    if (text.includes('[Interface]')) return 'Это конфигурация WireGuard / AmneziaWG.';
    if (text.startsWith('{') || text.startsWith('[')) return 'Это конфигурация в формате JSON.';
    const links = text.split('\n').filter((l) => l.includes('://')).length;
    return links ? 'Найдено ссылок: ' + links : 'Похоже на подписку в base64 или другой текст.';
  };
  const hint = h('p', { class: 'small mute', style: 'margin:6px 0' });
  const bAdd = h('button', { class: 'btn primary' }, 'Добавить');
  const agentBox = h('div', { hidden: true });
  // Куда добавить: выбор виден, пока в поле что-то есть; для подписки подписи и умолчание другие.
  const impDest = newDest();
  const dest = destForm(impDest, { sub: () => isSubscription(imp.text.trim()), base: () => (isSubscription(imp.text.trim()) ? subTitle({ url: imp.text.trim() }) : s.groups.length ? 'Группа' : 'Proxy') });
  const destBox = h('div', { hidden: true, style: 'margin-top:4px' }, h('h3', 'Куда добавить'), dest.el);
  let lastSub = false;
  const update = () => {
    const text = imp.text.trim();
    const sub = isSubscription(text);
    hint.textContent = describe(text);
    bAdd.textContent = sub ? 'Добавить подписку' : 'Добавить узлы';
    bAdd.disabled = !text || subscriptionsBusy;
    agentBox.hidden = !sub;
    destBox.hidden = !text;
    if (sub !== lastSub) { lastSub = sub; dest.redraw(); } else dest.refresh();
  };
  const ta = area(imp, 'text', { rows: 4, ph: 'https://example.com/sub?token=…\nили vless://… vmess://… trojan://… ss://…' });
  ta.setAttribute('aria-label', 'Подписка, ссылки или конфигурация');
  const setText = (text) => { ta.value = imp.text = text; update(); };
  const readFile = async (f) => { if (!f) return; if (f.size > 4 << 20) { toast('Файл слишком большой', 'err'); return; } setText(await f.text()); };
  ta.addEventListener('input', update);
  ta.addEventListener('dragover', (e) => e.preventDefault());
  ta.addEventListener('drop', (e) => { const f = e.dataTransfer && e.dataTransfer.files[0]; if (f) { e.preventDefault(); readFile(f); } });
  ta.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !bAdd.disabled) { e.preventDefault(); bAdd.click(); } });
  const fileIn = h('input', { type: 'file', hidden: true, accept: '.conf,.txt,.json,text/plain,application/json', onchange: async (e) => { await readFile(e.target.files[0]); e.target.value = ''; } });
  const customAgent = h('div', { hidden: true }, field('Свой заголовок', txt(imp, 'custom', { ph: 'Happ/1.0' })));
  const agentSel = sel(imp, 'agent', AGENTS, { onchange: () => { customAgent.hidden = imp.agent !== 'custom'; } });
  agentBox.append(fgrid(field('Заголовок запроса (User-Agent)', agentSel, 'Сервер подписки может отдавать разные конфиги в зависимости от этого заголовка. «Авто» пробует несколько и берёт ответ, где распознано больше узлов.'), customAgent));
  bAdd.onclick = async () => {
    const text = imp.text.trim();
    if (!text) return;
    clear(impRes);
    bAdd.disabled = true;
    const d = { ...impDest }, mode = dest.mode(); // выбор на момент нажатия: поле можно править, пока идёт загрузка
    try {
      let ok = false;
      if (isSubscription(text)) { imp.url = text; ok = await addSubscription(d, mode); }
      else ok = await applyImport(await post('api/import', { text }), d, mode);
      if (ok) { setText(''); impDest.name = ''; impDest.mode = ''; dest.redraw(); } // название и выбор «куда» не переходят на следующее добавление
    } catch (e) { toastErr(e); }
    update();
  };
  const bRefreshSubscriptions = h('button', { class: 'btn' }, 'Обновить подписки');
  bRefreshSubscriptions.onclick = refreshSubscriptions;
  const bInfoAll = h('button', { class: 'btn', title: 'Спросить у провайдеров остаток трафика и срок. Подписки не обновляются, ничего не сохраняется.' }, 'Остаток трафика');
  bInfoAll.onclick = queryAllInfo;
  drawSubscriptions();
  update();
  // Подписки в ОЗУ скачивает сервер (при запуске роутера, по расписанию): берём то, что он уже успел, и пока что-то
  // ещё грузится или ждёт повтора — спрашиваем состояние раз в несколько секунд.
  let ramT = 0;
  async function pollRam() {
    const before = JSON.stringify([...ram.map]);
    await loadRam();
    if (JSON.stringify([...ram.map]) === before) return;
    await st.syncRam().catch(() => {});
    redraw(); drawSubscriptions();
  }
  const ramWatch = () => { clearInterval(ramT); ramT = (s.subscriptions || []).some((x) => x.ram) ? setInterval(pollRam, 5000) : 0; };
  (async () => { await st.syncRam().catch(() => {}); await loadRam(); redraw(); drawSubscriptions(); ramWatch(); })();

  apd(root, pageHead('Узлы и VPN', 'Прокси-серверы и WireGuard, через которые пойдёт трафик'),
    h('div', { class: 'card' }, h('h2', 'Добавить'), ta, hint, agentBox, destBox,
      h('div', { class: 'row' }, bAdd, h('button', { type: 'button', class: 'btn', onclick: () => fileIn.click() }, 'Из файла…'),
        h('button', { type: 'button', class: 'btn', onclick: () => editNode(-1) }, 'Вручную…'), fileIn),
      impRes),
    h('div', { class: 'card', style: 'margin-top:14px' },
      h('div', { class: 'row', style: 'margin-bottom:10px' }, h('h2', { class: 'grow', style: 'margin:0' }, 'Подписки'), bInfoAll, ' ', bRefreshSubscriptions),
      subscriptionsBox, subscriptionsResult,
      why('Как обновляются подписки',
        h('p', null, 'Вручную: кнопка «Обновить подписки» скачивает все подписки заново. У обычных подписок узлы заменяются в настройках, их нужно сохранить; подписки «Только в ОЗУ» подставляются сразу и на диск не пишутся.'),
        h('p', null, 'По расписанию — два отдельных переключателя. «Подписки в ОЗУ обновлять» работает для подписок с галочкой «Только в ОЗУ»: 0 («только при запуске») — скачать при запуске панели и больше не обновлять. «Обычные подписки проверять сами» работает для остальных: 0 ч — не обновлять (так по умолчанию).'),
        h('p', null, 'Если у обычной подписки включена проверка, панель раз в выбранное время скачивает её и сравнивает с сохранёнными узлами. Если ничего не изменилось, ничего не происходит. Если изменился хотя бы один ключ: с галочкой «Перезаписывать узлы, если подписка изменилась» панель сама заменяет узлы в настройках, сохраняет их и перезапускает ядро; без галочки только пишет в журнал, что подписка изменилась.'),
        h('p', null, 'Ваши отметки у узлов (выключен, цепочка, интерфейс) при обновлении сохраняются. Узел, которого больше нет в подписке, убирается из настроек и из групп. Строка «Обновлять советуют» — подсказка провайдера, панель по ней сама ничего не делает.'))),
    h('div', { class: 'row', style: 'margin:18px 0 8px' }, h('h2', { class: 'grow', style: 'margin:0' }, 'Узлы'), count, sortBtn),
    searchBox,
    tableBox);

  redraw();
  loadPings();
  pingT = setInterval(loadPings, 15000);
  // Ядро запустили или остановили — обновляем пинги сразу, а не через 15 секунд.
  let lastCore = S.status && S.status.state;
  const unsub = st.subscribe(() => {
    const now = S.status && S.status.state;
    if (now === lastCore) return;
    lastCore = now;
    if (now === 'running') loadPings(); else { known = null; paintPings(); }
  });

  // ---- редактор узла ----
  async function editNode(idx, type) {
    const isNew = idx < 0;
    const orig = isNew ? null : s.nodes[idx];
    const d = isNew ? { name: '', type: type || 'vless', server: '', port: 443, udp: true } : JSON.parse(JSON.stringify(orig));
    if (isNew) defaults(d);
    const list = await ifaces();
    ifList = list || [];
    const body = h('div');
    const dl = h('datalist', { id: 'ifl' }, (list || []).map((i) => h('option', { value: i.name })));
    function build() {
      clear(body).append(dl, nodeForm(d, build));
    }
    build();
    modal({
      title: isNew ? 'Новый узел' : 'Узел «' + orig.name + '»', body, wide: true,
      buttons: [{ text: 'Отмена' }, {
        text: 'Готово', primary: true, onclick: () => {
          d.name = (d.name || '').trim();
          if (!d.name) { toast('Укажите имя узла', 'err'); return false; }
          if (d.type === 'iface') { d.server = ''; d.port = 0; d.detour = ''; if (!d.bind_interface) { toast('Выберите интерфейс VPN', 'err'); return false; } }
          else if (!d.server || !((d.port > 0 && d.port <= 65535) || (d.type === 'mieru' && (d.server_ports || []).length))) { toast('Укажите сервер и порт (1–65535)', 'err'); return false; }
          const taken = takenNames(); if (orig) taken.delete(orig.name);
          if (taken.has(d.name)) { toast('Имя «' + d.name + '» уже занято', 'err'); return false; }
          if (!isNew) { st.renameRef(orig.name, d.name); s.nodes[idx] = d; } else s.nodes.push(d);
          st.touch(); redraw();
        },
      }],
    });
  }

  // При уходе со страницы останавливаем опрос задержек.
  return () => { pingsAlive = false; clearInterval(pingT); clearInterval(ramT); unsub(); };
}

function defaults(d) {
  if (['trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls'].includes(d.type)) d.tls = true;
  if (d.type === 'anytls') d.port = 443;
  if (d.type === 'hysteria') { d.port = 443; d.up_mbps = d.up_mbps || 10; d.down_mbps = d.down_mbps || 50; }
  if (d.type === 'ssh') d.port = 22;
  if (d.type === 'snell') d.snell_version = d.snell_version || 4;
  if (d.type === 'awg') { d.port = 51820; d.mtu = 1280; d.allowed_ips = ['0.0.0.0/0', '::/0']; d.addresses = []; d.awg = d.awg || { jc: 4, jmin: 40, jmax: 70 }; }
  if (d.type === 'wireguard') { d.port = 51820; d.mtu = 1420; d.allowed_ips = ['0.0.0.0/0', '::/0']; d.addresses = []; }
  if (d.type === 'iface') { d.server = ''; d.port = 0; d.udp = true; }
  if (d.type === 'socks') d.port = 1080;
  if (d.type === 'http') d.port = 8080;
  if (d.type === 'shadowsocks') d.method = d.method || '2022-blake3-aes-128-gcm';
  if (d.type === 'hysteria2') d.port = 443;
  if (d.type === 'mieru') d.mieru_transport = d.mieru_transport || 'TCP';
}

async function keygen(kind) { return post('api/keygen', { kind }); }

function nodeForm(d, rebuild) {
  const t = d.type;
  const out = h('div');
  const sec = (title, ...c) => h('div', { style: 'margin-top:8px' }, h('h3', title), ...c);
  const typeSel = h('select', { value: t, onchange: (e) => { d.type = e.target.value; defaults(d); rebuild(); } },
    TYPES.map(([v, n]) => h('option', { value: v, selected: v === t }, n)));
  out.append(fgrid(
    field('Имя', txt(d, 'name', { ph: 'Мой узел' }), 'Уникальное имя: без запятых и кавычек, не «direct» и не «block».'),
    field('Тип', typeSel),
    ...(t === 'iface' ? [] : [field('Сервер', txt(d, 'server', { ph: 'example.com или IP' })),
      field('Порт', num(d, 'port', { min: 1, max: 65535 }))])));
  if (t === 'iface') {
    out.append(fgrid(field('Интерфейс', ifaceSelect(d, 'bind_interface', '— выберите интерфейс —'),
      'Туннель должен быть уже поднят в системе (OpenWrt: Сеть → Интерфейсы; Keenetic: подключение SSTP/L2TP/PPTP/OpenVPN). Панель направит через него трафик по вашим правилам; сам туннель не настраивается и не запускается.')));
    out.append(note('warn', 'Если MTU системного интерфейса больше 1280, sing-box может работать некорректно: часть сайтов и соединений будет зависать или обрываться. Поставьте у интерфейса MTU 1280 или меньше (OpenWrt: Сеть → Интерфейсы → Изменить → Дополнительно → MTU) и перезапустите ядро.'));
    out.append(help('Такой узел можно добавить в группу: группа fallback или urltest сама переключится на другой узел, если системный VPN откажет.'));
    return out;
  }

  const uuidBtn = (key) => h('button', { type: 'button', class: 'btn sm', onclick: async () => { try { const r = await keygen('uuid'); d[key] = r.uuid; rebuild(); } catch (e) { toastErr(e); } } }, 'новый');
  const uuidField = () => field('UUID', h('div', { class: 'pw' }, txt(d, 'uuid', { ph: 'xxxxxxxx-xxxx-…' }), uuidBtn('uuid')));

  if (t === 'vless') {
    out.append(fgrid(uuidField(), field('Flow', sel(d, 'flow', [['', 'нет'], ['xtls-rprx-vision', 'xtls-rprx-vision']]), 'xtls-rprx-vision включают вместе с TLS/Reality на tcp-транспорте.')));
  } else if (t === 'vmess') {
    out.append(fgrid(uuidField(), field('Шифрование', sel(d, 'method', [['', 'auto'], 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero'])), field('Alter ID', num(d, 'alter_id', { min: 0 }), 'Для современных серверов — 0.')));
  } else if (t === 'trojan' || t === 'anytls') {
    out.append(fgrid(field('Пароль', pw(d, 'password'))));
  } else if (t === 'shadowsocks') {
    out.append(fgrid(field('Метод шифрования', sel(d, 'method', SS_METHODS)), field('Пароль', pw(d, 'password')),
      field('Плагин', sel(d, 'plugin', [['', 'нет'], 'obfs-local', 'v2ray-plugin'], { onchange: rebuild })),
      d.plugin ? field('Параметры плагина', txt(d, 'plugin_opts', { ph: 'obfs=http;obfs-host=example.com' })) : null));
  } else if (t === 'hysteria2') {
    out.append(fgrid(field('Пароль', pw(d, 'password')),
      field('Скорость вверх, Мбит/с', num(d, 'up_mbps', { min: 0 }), 'Ограничение исходящей скорости. 0 — не задано (подбирается автоматически).'),
      field('Скорость вниз, Мбит/с', num(d, 'down_mbps', { min: 0 })),
      field('Обфускация', sel(d, 'obfs', [['', 'нет'], 'salamander'], { onchange: rebuild }), 'salamander маскирует QUIC-трафик; пароль должен совпадать с серверным.'),
      d.obfs ? field('Пароль обфускации', pw(d, 'obfs_password')) : null));
  } else if (t === 'tuic') {
    out.append(fgrid(uuidField(), field('Пароль', pw(d, 'password')),
      field('Контроль перегрузки', sel(d, 'congestion', [['', 'по умолчанию'], 'bbr', 'cubic', 'new_reno'])),
      field('Режим UDP relay', sel(d, 'udp_relay_mode', [['', 'по умолчанию'], 'native', 'quic']))));
  } else if (t === 'hysteria') {
    out.append(fgrid(field('Пароль', pw(d, 'password')),
      field('Скорость вверх, Мбит/с', num(d, 'up_mbps', { min: 1 })), field('Скорость вниз, Мбит/с', num(d, 'down_mbps', { min: 1 })),
      field('Пароль обфускации', pw(d, 'obfs_password'))));
  } else if (t === 'ssh') {
    out.append(fgrid(field('Логин', txt(d, 'username')), field('Пароль', pw(d, 'password')), field('Приватный ключ', area(d, 'private_key', { rows: 3 })),
      field('Ключи сервера (host key)', lines(d, 'host_key', { rows: 3 }), 'По одному в строке. Пусто — ключ сервера не проверяется.')));
  } else if (t === 'snell') {
    out.append(S.settings.core === 'amnezia' ? '' : note('warn', 'Snell работает только на ядре amnezia-box.'),
      fgrid(field('Пароль', pw(d, 'password')),
        field('Версия', h('select', { onchange: (e) => { d.snell_version = Number(e.target.value); st.touch(); rebuild(); } }, [4, 6].map((v) => h('option', { value: v, selected: v === d.snell_version }, String(v))))),
        field('Ключ пользователя', pw(d, 'snell_userkey'), 'Только если сервер этого требует.'),
        d.snell_version === 6 ? field('Режим', sel(d, 'snell_mode', [['', 'по умолчанию'], 'default', 'unshaped', 'unsafe-raw']))
          : field('Обфускация', sel(d, 'obfs', [['', 'нет'], 'http'])),
        d.snell_version === 6 ? null : field('Хост обфускации', txt(d, 'host'))));
  } else if (t === 'mieru') {
    out.append(S.settings.core === 'amnezia' ? '' : note('warn', 'Mieru работает только на ядре amnezia-box.'),
      fgrid(field('Логин', txt(d, 'username')), field('Пароль', pw(d, 'password')),
        field('Транспорт', sel(d, 'mieru_transport', ['TCP', 'UDP'])),
        field('Диапазоны портов', csv(d, 'server_ports', { ph: '2000-2010' }), 'Вместо порта или вдобавок к нему.'),
        field('Мультиплексирование', sel(d, 'multiplexing', [['', 'по умолчанию'], 'MULTIPLEXING_OFF', 'MULTIPLEXING_LOW', 'MULTIPLEXING_MIDDLE', 'MULTIPLEXING_HIGH']))));
  } else if (t === 'socks' || t === 'http') {
    out.append(fgrid(field('Логин', txt(d, 'username')), field('Пароль', pw(d, 'password'))));
  } else if (t === 'awg') {
    d.awg = d.awg || {};
    const a = d.awg;
    const gen = h('button', { type: 'button', class: 'btn sm', onclick: async () => {
      try { const r = await keygen('wireguard'); d.private_key = r.private; rebuild(); toast('Публичный ключ для сервера: ' + r.public, 'ok', 15000); } catch (e) { toastErr(e); }
    } }, 'создать пару');
    const hint = S.settings.core === 'amnezia' ? null : note('warn', 'AmneziaWG работает только на ядре amnezia-box. Установите его в разделе «Компоненты» и выберите активным ядром.');
    out.append(sec('AmneziaWG', hint,
      note('warn', 'MTU больше 1280 может нарушить работу sing-box: соединения будут зависать или обрываться. Оставьте 1280 или меньше.'),
      fgrid(field('Приватный ключ', h('div', { class: 'pw' }, pw(d, 'private_key'), gen)),
        field('Публичный ключ пира', txt(d, 'peer_public_key')), field('Pre-shared key', pw(d, 'pre_shared_key')),
        field('Адреса интерфейса', csv(d, 'addresses', { ph: '10.8.0.2/32' })),
        field('Allowed IPs', csv(d, 'allowed_ips', { ph: '0.0.0.0/0, ::/0' })),
        field('MTU', num(d, 'mtu', { min: 0 }), 'Если MTU больше 1280, sing-box может работать некорректно (соединения зависают или обрываются). Рекомендуется 1280 или меньше.')),
      h('h3', { style: 'margin-top:12px' }, 'Обфускация'),
      h('p', { class: 'small mute' }, 'Значения должны совпадать с серверными. Пустое поле или 0 — параметр не передаётся.'),
      fgrid(field('Jc', num(a, 'jc', { min: 0 })), field('Jmin', num(a, 'jmin', { min: 0 })), field('Jmax', num(a, 'jmax', { min: 0 })),
        field('S1', num(a, 's1', { min: 0 })), field('S2', num(a, 's2', { min: 0 })), field('S3', num(a, 's3', { min: 0 })), field('S4', num(a, 's4', { min: 0 })),
        field('H1', txt(a, 'h1', { ph: '123456 или 100-200' })), field('H2', txt(a, 'h2')), field('H3', txt(a, 'h3')), field('H4', txt(a, 'h4')),
        field('I1', txt(a, 'i1', { ph: '<b 0x…>' })), field('I2', txt(a, 'i2')), field('I3', txt(a, 'i3')), field('I4', txt(a, 'i4')), field('I5', txt(a, 'i5'))),
      h('details', { style: 'margin-top:10px' }, h('summary', { class: 'small' }, 'AmneziaWG 3.0 и тонкая настройка (если этого требует сервер)'),
        h('p', { class: 'small mute' }, 'Заполняйте только то, что есть в конфиге сервера. Пустое поле не передаётся ядру. Диапазоны пишутся как «25-27».'),
        fgrid(field('Header protection key', pw(a, 'header_protection_key'), 'Ключ защиты заголовков AWG 3.0. Если на сервере он задан, а здесь пуст, рукопожатие не пройдёт.'),
          field('Content padding addition', txt(a, 'content_padding_addition', { ph: '11-94' })),
          field('Persistent keepalive, сек', txt(d, 'keepalive', { ph: '25 или 25-27' }), 'Пусто — 25.'),
          field('Keepalive timeout', txt(a, 'keepalive_timeout', { ph: '10-24' })),
          field('Max handshake attempts', txt(a, 'max_handshake_attempts', { ph: '16' })),
          field('Rekey timeout', txt(a, 'rekey_timeout', { ph: '5' })),
          field('Rekey after time', txt(a, 'rekey_after_time', { ph: '121-154' })),
          field('Reject after time', txt(a, 'reject_after_time', { ph: '187-200' }))),
        h('div', { class: 'row', style: 'gap:16px;margin-top:6px' }, chk(a, 'random_trailers', 'Random trailers'), chk(a, 'disable_cookies', 'Disable cookies')))));
  } else if (t === 'wireguard') {
    const pub = h('div', { class: 'small mono', style: 'word-break:break-all;margin:-4px 0 8px' });
    const gen = h('button', { type: 'button', class: 'btn sm', onclick: async () => {
      try { const r = await keygen('wireguard'); d.private_key = r.private; rebuild(); toast('Публичный ключ для сервера: ' + r.public, 'ok', 15000); } catch (e) { toastErr(e); }
    } }, 'создать пару');
    out.append(sec('WireGuard',
      fgrid(field('Приватный ключ', h('div', { class: 'pw' }, pw(d, 'private_key'), gen), 'Ключ этого устройства. Публичная часть (её показывает кнопка «создать пару») указывается на стороне сервера.'),
        field('Публичный ключ пира', txt(d, 'peer_public_key')), field('Pre-shared key', pw(d, 'pre_shared_key'), 'Необязательный общий секрет пира.'),
        field('Адреса интерфейса', csv(d, 'addresses', { ph: '10.0.0.2/32, fd00::2/128' }), 'Адрес этого клиента внутри VPN, через запятую.'),
        field('Allowed IPs', csv(d, 'allowed_ips', { ph: '0.0.0.0/0, ::/0' }), 'Какие адреса отправлять в туннель. Для полного туннеля: 0.0.0.0/0, ::/0.'),
        field('Reserved (3 числа)', h('input', {
          type: 'text', placeholder: '0, 0, 0', value: (d.reserved || []).join(', '),
          oninput: (e) => { d.reserved = e.target.value.split(/[ ,]+/).filter(Boolean).map((x) => parseInt(x, 10)).filter((x) => x >= 0 && x <= 255); st.touch(); },
        }), 'Нужен для Cloudflare WARP. В остальных случаях оставьте пустым.'),
        field('MTU', num(d, 'mtu', { min: 0 }))),
      pub, chk(d, 'system', 'Создать системный интерфейс (только sing-box)', 'Вместо внутреннего исходящего sing-box создаст настоящий интерфейс wg в ОС. Нужен root.')));
  }

  if (['vless', 'vmess', 'trojan'].includes(t)) {
    const net = d.network || 'tcp';
    out.append(sec('Транспорт', fgrid(
      field('Сеть', sel(d, 'network', [['', 'tcp'], 'ws', 'grpc', 'h2', 'httpupgrade', 'quic', 'xhttp'], { onchange: rebuild }), net === 'xhttp' ? 'xhttp работает только на ядре amnezia-box.' : null),
      net === 'xhttp' ? field('Режим xhttp', sel(d, 'xhttp_mode', [['', 'auto'], 'packet-up', 'stream-up', 'stream-one'])) : null,
      ['ws', 'h2', 'httpupgrade', 'xhttp'].includes(net) ? field('Path', txt(d, 'path', { ph: '/' })) : null,
      ['ws', 'h2', 'httpupgrade', 'xhttp'].includes(net) ? field('Host', txt(d, 'host')) : null,
      net === 'grpc' ? field('Имя сервиса gRPC', txt(d, 'service_name')) : null)));
  }
  const forced = ['trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls'].includes(t);
  if (['vless', 'vmess', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls', 'http'].includes(t)) {
    const tlsOn = forced || d.tls || d.reality;
    out.append(sec('TLS',
      forced ? null : chk(d, 'tls', 'Включить TLS', null, { onchange: rebuild }),
      tlsOn ? fgrid(
        field('SNI', txt(d, 'sni', { ph: 'server name' })),
        field('ALPN', csv(d, 'alpn', { ph: 'h2, http/1.1' }), 'Через запятую. Для HTTP/3 и QUIC-протоколов обычно h3.'),
        (t === 'hysteria' || t === 'hysteria2' || t === 'tuic') ? null : field('Отпечаток (uTLS)', sel(d, 'fingerprint', [['', 'нет'], 'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', 'random']), 'Имитация TLS-отпечатка браузера. Для Reality обычно chrome.')) : null,
      tlsOn ? chk(d, 'insecure', 'Не проверять сертификат', 'Небезопасно: допускает подмену сервера. Включайте только для самоподписанных сертификатов.') : null,
      t === 'vless' ? chk(d, 'reality', 'Reality', 'Маскировка под чужой TLS-сайт без собственного сертификата. Требует публичный ключ и short id сервера.', { onchange: () => { if (d.reality) d.tls = true; rebuild(); } }) : null,
      (t === 'vless' && d.reality) ? fgrid(field('Public key', h('div', { class: 'pw' }, txt(d, 'public_key'), h('button', { type: 'button', class: 'btn sm', onclick: async () => {
        try { const r = await keygen('reality'); d.public_key = r.public; rebuild(); toast('Приватный ключ для сервера: ' + r.private, 'ok', 20000); } catch (e) { toastErr(e); }
      } }, 'создать пару')), 'Публичный ключ сервера Reality. Кнопка создаёт новую пару: публичный ключ подставится сюда, приватный будет показан для настройки сервера.'),
      field('Short ID', txt(d, 'short_id', { ph: 'hex до 16 символов' }))) : null));
  }
  if (['vless', 'vmess', 'trojan', 'shadowsocks', 'socks'].includes(t)) out.append(chk(d, 'udp', 'Разрешить UDP'));

  out.append(sec('Дополнительно', fgrid(
    field('Цепочка (detour)', sel(d, 'detour', [['', 'нет'], ...st.nodeNames().filter((n) => n !== d.name).map((n) => [n, n])]), 'Подключаться к этому узлу не напрямую, а через другой узел (двойной прокси).'),
    field('Привязка к интерфейсу', ifaceSelect(d, 'bind_interface', '— не привязывать —'), 'Выпустить трафик узла через конкретный WAN-интерфейс (мультиWAN).'))),
  chk(d, 'disabled', 'Узел выключен'));
  return out;
}
