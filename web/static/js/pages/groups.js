import { apd, h, clear, pageHead, badge, note, field, fgrid, txt, num, dur, sel, chk, why, toast, confirmBox } from '../ui.js';
import { get } from '../api.js';
import { delayClass } from '../awgstatus.js';
import * as st from '../state.js';
import { MODES, byPanel, modeOpts, DEFAULT_PROBE, probePick, newGroup, defaultInterval } from '../groupkit.js';

const S = st.S;

// Свёрнутые группы запоминаются в браузере (по имени группы).
const FOLD_KEY = 'cp-grp-fold';
const loadFold = () => { try { return new Set(JSON.parse(localStorage.getItem(FOLD_KEY) || '[]')); } catch (e) { return new Set(); } };
const saveFold = (set) => { try { localStorage.setItem(FOLD_KEY, JSON.stringify([...set])); } catch (e) { /* хранилище недоступно */ } };

export default async function (root) {
  const s = S.settings;
  const top = h('div');
  const list = h('div');
  const folded = loadFold();
  const setFold = (name, on) => { if (on) folded.add(name); else folded.delete(name); saveFold(folded); draw(); };
  const more = h('div', { class: 'row', style: 'margin:12px 0' });
  const limit = h('div');
  const enabledNodes = () => s.nodes.filter((n) => !n.disabled).map((n) => n.name);
  const taken = (except) => new Set([...s.nodes.map((n) => n.name), ...s.groups.map((g) => g.name), 'direct', 'block'].filter((x) => x !== except));

  // Одна группа из всех узлов — и она становится основной (Final).
  function create(type) {
    const names = enabledNodes();
    if (!names.length) { toast('Сначала добавьте узлы', 'err'); return; }
    const g = newGroup(st.uniqueName('Proxy', taken()), type, names);
    s.groups.push(g);
    if (s.final === 'direct') s.final = g.name;
    st.touch(); draw();
    toast('Создана группа «' + g.name + '»' + (s.final === g.name ? ' — теперь через неё идёт весь трафик без правил' : ''), 'ok');
  }

  function drawTop() {
    if (!s.groups.length) {
      const opt = (type, title, text, rec) => h('button', { class: 'gopt', type: 'button', onclick: () => create(type) },
        h('b', title, rec ? badge('рекомендуется', 'acc') : null), h('span', { class: 'small mute' }, text));
      clear(top).append(h('div', { class: 'card' }, h('h2', 'Как выбирать узел?'),
        h('p', { class: 'small mute' }, 'Группа объединяет узлы в один выход, через который идёт трафик. Выберите способ — панель создаст одну группу из всех ваших узлов и назначит её основной.'),
        s.nodes.length ? h('div', { class: 'gopts' },
          opt('fallback', 'Первый рабочий', 'Сохраняет порядок приоритета и переключается на резерв, когда текущий узел перестаёт отвечать.', true),
          opt('failover', 'Быстрый до сбоя', 'Берёт узел с наименьшей задержкой и держит его, пока он работает; при сбое переходит на самый быстрый из рабочих.'),
          opt('failover_reserve', 'Быстрый без возврата', 'Берёт самый быстрый узел; упавшие использует снова, только когда других рабочих не осталось.'),
          opt('urltest', 'Самый быстрый', 'Периодически проверяет узлы и выбирает узел с наименьшей задержкой.'),
          opt('urltest_stable', 'Стабильный выбор', 'Выбирает быстрый узел, но игнорирует небольшую разницу задержки.'),
          opt('selector', 'Ручной выбор', 'Вы задаёте узел при запуске и переключаете его на странице «Обзор».'))
          : note('warn', h('span', 'Узлов пока нет. ', h('a', { href: '#/nodes' }, 'Добавьте узел'), ' — потом вернитесь сюда.'))));
      return;
    }
    const direct = s.final === 'direct';
    const mainOpts = [...s.groups.map((g) => [g.name, st.groupLabel(g.name)]), ...s.nodes.map((n) => [n.name, 'узел: ' + n.name]), ['direct', 'direct — напрямую, без прокси']];
    clear(top).append(h('div', { class: 'card gmain' },
      h('label', { class: 'field', style: 'margin:0' }, h('span', { class: 'lbl' }, 'Трафик без правил идёт через'), sel(s, 'final', mainOpts, { onchange: draw })),
      direct ? note('warn', 'Сейчас всё, что не попало под правила, идёт напрямую, мимо VPN. Выберите здесь группу или нажмите «Сделать основной» у нужной группы.') : null));
  }

  function draw() {
    drawTop();
    clear(list);
    if (s.groups.length > 1) {
      const all = s.groups.every((g) => folded.has(g.name));
      list.append(h('div', { class: 'row', style: 'justify-content:flex-end;margin:0 0 8px' },
        h('button', { class: 'btn sm', type: 'button', onclick: () => { if (all) folded.clear(); else s.groups.forEach((g) => folded.add(g.name)); saveFold(folded); draw(); } }, all ? 'Развернуть все' : 'Свернуть все')));
    }
    const subs = s.groups.map((g, i) => [g, i]).filter(([g]) => st.subscriptionOf(g.name));
    const plain = s.groups.map((g, i) => [g, i]).filter(([g]) => !st.subscriptionOf(g.name));
    if (subs.length) {
      list.append(h('h2', { class: 'gsec' }, 'Подписки'), h('p', { class: 'small mute', style: 'margin:-6px 0 10px' }, 'Узлы подписки собраны в отдельную группу, её состав обновляется вместе с подпиской. Её можно выбрать в маршрутах, сделать основной или добавить участником в обычную группу.'));
      subs.forEach(([g, i]) => list.append(card(g, i)));
    }
    if (subs.length && plain.length) list.append(h('h2', { class: 'gsec' }, 'Группы'));
    plain.forEach(([g, i]) => list.append(card(g, i)));
    clear(more).append(s.groups.length ? h('button', { class: 'btn', onclick: () => {
      s.groups.push(newGroup(st.uniqueName('Группа', taken()), 'fallback', enabledNodes())); st.touch(); draw();
    } }, '+ Ещё одна группа') : null);
    drawLimit();
  }

  // ---- ограничение соединений с сервером ----
  // Как узел поддаётся ограничению (то же деление, что в генераторе конфига).
  function limitKind(n) {
    if (['hysteria', 'hysteria2', 'tuic', 'wireguard', 'awg'].includes(n.type) || ['grpc', 'h2', 'quic'].includes(n.network)) return 'one';
    const proxy = ['vless', 'vmess', 'trojan'].includes(n.type);
    if (proxy && n.network === 'xhttp') return 'xhttp';
    if ((proxy || n.type === 'shadowsocks') && !n.flow && ['', undefined, 'tcp', 'raw', 'ws', 'httpupgrade'].includes(n.network)) return 'mux';
    return 'no';
  }
  function intSel(obj, key, opts) {
    return h('select', { onchange: (e) => { obj[key] = Number(e.target.value); st.touch(); drawLimit(); } },
      opts.map(([v, t]) => h('option', { value: String(v), selected: v === (key === 'max' && obj[key] === 3 ? 0 : obj[key] || 0) }, t)));
  }
  function drawLimit() {
    const c = s.conn_limit || (s.conn_limit = {});
    const nodes = s.nodes.filter((n) => !n.disabled);
    const of = (k) => nodes.filter((n) => limitKind(n) === k);
    const toggle = (name, on) => { c.mux_nodes = (c.mux_nodes || []).filter((x) => x !== name).concat(on ? [name] : []); st.touch(); };
    const names = (list) => list.map((n) => n.name).join(', ');
    const mux = of('mux');
    clear(limit).append(s.nodes.length ? h('div', { class: 'card' },
      h('h3', 'Соединения с серверами'),
      why('Зачем это нужно',
        h('p', null, 'Обычно каждое соединение приложения открывает своё соединение с сервером, и их бывают десятки. Есть наблюдения, что пачки соединений с одним адресом помогают фильтрам провайдера находить VPN. Ограничение пускает весь трафик через заданное число соединений. По умолчанию их 3; сразу это действует только на узлы XHTTP.'),
        h('p', null, 'Цена: при потерях в сети и больших загрузках скорость может стать ниже. После изменения примените настройки.')),
      fgrid(
        field('Соединений с одним сервером, не больше', intSel(c, 'max', [[-1, 'Не ограничивать'], [1, '1'], [2, '2'], [0, '3 (по умолчанию)'], [4, '4']])),
        field('Узлов проверять одновременно', intSel(c, 'checks', [[0, '4 (как обычно)'], [1, '1'], [2, '2'], [3, '3']]), 'Когда узлов много, панель проверяет их пачками. Меньшее число даёт меньше одновременных соединений, но проверка идёт дольше.')),
      c.max !== -1 ? h('div', null,
        of('xhttp').length ? h('p', { class: 'small' }, h('b', 'Ограничится сразу (XHTTP): '), names(of('xhttp'))) : null,
        of('one').length ? h('p', { class: 'small' }, h('b', 'Уже переиспользуют соединение, менять нечего: '), names(of('one'))) : null,
        of('no').length ? h('p', { class: 'small' }, h('b', 'Ограничить нельзя (XTLS Vision или протокол без поддержки): '), names(of('no'))) : null,
        mux.length ? h('div', null,
          h('p', { class: 'small' }, h('b', 'Нужна поддержка на сервере. '), 'Отметьте узел, только если на его сервере включено мультиплексирование sing-box. Без этого узел перестанет работать. Серверы на Xray его не поддерживают.'),
          h('details', { class: 'gset', open: mux.length <= 8 || (c.mux_nodes || []).length > 0 }, h('summary', 'Узлы (' + mux.length + ')'), mux.map((n) => h('label', { class: 'check' },
            h('input', { type: 'checkbox', checked: (c.mux_nodes || []).includes(n.name), onchange: (e) => toggle(n.name, e.target.checked) }),
            h('span', n.name, ' ', h('span', { class: 'small mute' }, n.type)))))) : null) : null) : null);
  }

  // Проверка задержки узлов группы: по одному запросу к ядру на узел, шесть одновременно.
  const delays = {}, running = {};
  // Узлы, которые не отвечают по данным статистики (в том числе по обходу узлов по расписанию).
  let dead = new Set();
  const isDead = (name) => dead.has(name);
  async function loadDead() {
    try {
      const r = await get('api/stats');
      const nodes = (r && r.report && r.report.nodes) || [];
      dead = new Set(nodes.filter((n) => n.status === 'down' || (n.suspect && n.suspect_why === 'down')).map((n) => n.name));
      draw();
    } catch (e) { /* статистика недоступна — отметок просто не будет */ }
  }
  // Узел из подписки: имя узла -> подписка, из которой он пришёл.
  const subOfNode = (name) => ((s.subscriptions || []).find((x) => (x.nodes || []).some((r) => r.node_name === name))) || null;
  const subLabel = (x) => '«' + (x.title || subHost(x)) + '»';
  const subHost = (x) => { try { return new URL(x.url).hostname; } catch { return 'подписка'; } };
  const delayBadge = (m) => (delays[m] === undefined ? null : h('span', { class: 'chip ' + delayClass(delays[m]), style: 'margin-left:6px;cursor:default' }, h('small', delays[m] > 0 ? delays[m] + ' мс' : 'сбой')));
  async function testGroup(g) {
    if (!S.status || S.status.state !== 'running') { toast('Ядро не запущено: запустите его, чтобы проверить задержку', 'warn'); return; }
    const names = g.members.filter((m) => s.nodes.some((n) => n.name === m && !n.disabled));
    if (!names.length) { toast('В группе нет включённых узлов', 'warn'); return; }
    const url = g.url || DEFAULT_PROBE;
    const ms = Math.min(30000, Math.max(1000, Number(g.timeout) || 10000));
    const state = { done: 0, total: names.length, el: null };
    running[g.name] = state; draw();
    const queue = [...names];
    const worker = async () => {
      while (queue.length) {
        const m = queue.shift();
        try { const r = await get('api/clash/proxies/' + encodeURIComponent(m) + '/delay?url=' + encodeURIComponent(url) + '&timeout=' + ms); delays[m] = (r && r.delay) || 0; } catch (e) { delays[m] = 0; }
        state.done++;
        if (state.el) state.el.textContent = 'Проверено ' + state.done + ' из ' + state.total + '…';
      }
    };
    await Promise.all(Array.from({ length: Math.min(6, names.length) }, worker));
    delete running[g.name];
    const ok = names.filter((m) => delays[m] > 0).sort((a, b) => delays[a] - delays[b]);
    ok.forEach((m) => dead.delete(m)); // ответил сейчас — отметка «не отвечает» устарела
    draw();
    loadDead(); // панель записала итоги проверки в статистику
    toast(ok.length ? 'Отвечает ' + ok.length + ' из ' + names.length + '. Быстрейший: «' + ok[0] + '», ' + delays[ok[0]] + ' мс' : 'Ни один узел не ответил', ok.length ? 'ok' : 'err');
  }
  function testRow(g) {
    const r = running[g.name];
    const lab = h('span', { class: 'small mute' }, r ? 'Проверено ' + r.done + ' из ' + r.total + '…' : '');
    if (r) r.el = lab;
    return h('div', { class: 'row', style: 'margin:0 0 8px;gap:10px' },
      h('button', { class: 'btn sm', disabled: !!r, title: 'Проверить задержку каждого узла группы сейчас', onclick: () => testGroup(g) }, r ? 'Проверяю…' : 'Проверить задержку'), lab);
  }

  // длинный список узлов подписки сворачивается
  const wrapList = (fold, n, list) => (fold ? h('details', { class: 'gset' }, h('summary', 'Узлы подписки (' + n + ')'), list) : list);

  // Подряд идущие узлы одной подписки (4 и больше) сворачиваются в одну строку «серверы подписки».
  function membersView(members, rowOf) {
    const out = [];
    for (let k = 0; k < members.length;) {
      const sb = s.nodes.some((n) => n.name === members[k]) ? subOfNode(members[k]) : null;
      let e = k;
      while (sb && e < members.length && subOfNode(members[e]) === sb && s.nodes.some((n) => n.name === members[e])) e++;
      if (sb && e - k >= 4) {
        const idx = [];
        for (let j = k; j < e; j++) idx.push(j);
        idx.sort((a, b) => Number(isDead(members[a])) - Number(isDead(members[b])) || a - b); // не отвечающие — в конце
        const rows = idx.map((j) => rowOf(members[j], j));
        const nDead = idx.filter((j) => isDead(members[j])).length;
        out.push(h('li', { class: 'subfold' }, h('details', { class: 'gset' },
          h('summary', 'Серверы подписки ' + subLabel(sb) + ' (' + (e - k) + ')', nDead ? h('span', { class: 'small', style: 'color:var(--err);margin-left:8px' }, 'не отвечают: ' + nDead) : null), h('ol', { class: 'members', start: String(k + 1) }, rows))));
        k = e;
      } else { out.push(rowOf(members[k], k)); k++; }
    }
    return out;
  }

  // «Добавить»: свои узлы и группы сразу, узлы каждой подписки — под спойлером с названием подписки.
  function addRow(rest, add, kind) {
    const chip = (m) => h('button', { class: 'chip', type: 'button', onclick: () => add(m) }, '+ ' + m, ' ', h('small', kind(m)));
    const bySub = new Map(), own = [];
    for (const m of rest) {
      const sb = s.nodes.some((n) => n.name === m) ? subOfNode(m) : null;
      if (sb) { if (!bySub.has(sb)) bySub.set(sb, []); bySub.get(sb).push(m); } else own.push(m);
    }
    return h('div', { class: 'addrow', style: 'display:block' },
      own.length ? h('div', { class: 'addrow', style: 'margin:0' }, h('span', { class: 'small mute' }, 'Добавить:'), own.map(chip)) : h('div', { class: 'small mute' }, 'Добавить:'),
      [...bySub].map(([sb, list]) => h('details', { class: 'gset' },
        h('summary', 'Серверы подписки ' + subLabel(sb) + ' (' + list.length + ')'),
        h('div', { class: 'addrow', style: 'margin-top:6px' }, list.map(chip)))));
  }

  function card(g, i) {
    // кандидаты в участники: узлы, другие группы (кроме тех, что уже содержат эту), direct
    const sub = st.subscriptionOf(g.name);
    const cands = [...s.nodes.map((n) => n.name), ...s.groups.filter((x) => x !== g && !x.members.includes(g.name)).map((x) => x.name), 'direct'];
    const rest = cands.filter((m) => !g.members.includes(m));
    const kind = (m) => (s.nodes.find((n) => n.name === m) ? s.nodes.find((n) => n.name === m).type : s.groups.some((x) => x.name === m) ? (st.subscriptionOf(m) ? 'подписка' : 'группа') : m === 'direct' ? 'напрямую' : '');
    const off = (m) => { const n = s.nodes.find((x) => x.name === m); return n && n.disabled; };
    const nameIn = h('input', {
      type: 'text', value: g.name, 'aria-label': 'Имя группы', spellcheck: 'false',
      onchange: (e) => {
        const n = e.target.value.trim();
        if (!n || taken(g.name).has(n)) { toast('Имя пустое или уже занято', 'err'); e.target.value = g.name; return; }
        st.renameRef(g.name, n); g.name = n; st.touch(); draw();
      },
    });
    let previousType = g.type;
    const typeSel = sel(g, 'type', modeOpts(g.type), { onchange: () => {
      if (g.type !== previousType) {
        if (g.type === 'urltest') g.tolerance = 50;
        if (g.type === 'urltest_stable') g.tolerance = 500;
        // интервал «по умолчанию» прежнего режима не переносим: быстрому до сбоя нужны 30 с, а не 3 мин
        if (g.interval === defaultInterval(previousType)) g.interval = 0;
        previousType = g.type;
      }
      if (g.type !== 'selector') { g.url = g.url || DEFAULT_PROBE; if (!g.interval) g.interval = defaultInterval(g.type); if (!g.idle_timeout) g.idle_timeout = 1800; }
      if (g.type === 'urltest' && !g.tolerance) g.tolerance = 50;
      if (g.type === 'urltest_stable' && !g.tolerance) g.tolerance = 500;
      st.touch(); draw();
    } });
    const add = (m) => { g.members.push(m); if (g.type === 'selector' && !g.default) g.default = m; st.touch(); draw(); };
    const drop = (m) => { g.members = g.members.filter((x) => x !== m); if (g.default === m) g.default = g.members[0] || ''; st.touch(); draw(); };
    const move = (k, d) => { const j = k + d; if (j < 0 || j >= g.members.length) return; [g.members[k], g.members[j]] = [g.members[j], g.members[k]]; st.touch(); draw(); };
    const unknown = g.members.filter((m) => m !== 'block' && !cands.includes(m) && !s.nodes.some((n) => n.name === m) && !s.groups.some((x) => x.name === m));
    const isMain = s.final === g.name;
    const ordered = g.type === 'fallback';
    const automatic = g.type !== 'selector';
    if (g.type === 'selector' && g.default && !g.members.includes(g.default)) g.default = '';

    const memberRow = (m, k) => h('li',
        h('span', { class: 'mono small mute', style: 'min-width:20px' }, String(k + 1)),
        h('span', { class: 'grow' }, m, ' ', h('span', { class: 'small mute' }, kind(m)),
          off(m) ? badge('выключен', 'warn') : null, isDead(m) ? badge('не отвечает', 'err') : null, delayBadge(m),
          ordered && k === 0 ? badge('основной', 'ok') : null, ordered && k > 0 ? h('span', { class: 'small mute' }, ' запасной') : null),
        sub && s.nodes.some((n) => n.name === m) ? null : [
        h('button', { class: 'btn sm', 'aria-label': 'Выше', disabled: k === 0, onclick: () => move(k, -1) }, '↑'),
        h('button', { class: 'btn sm', 'aria-label': 'Ниже', disabled: k === g.members.length - 1, onclick: () => move(k, 1) }, '↓'),
        h('button', { class: 'btn sm', 'aria-label': 'Убрать из группы', onclick: () => drop(m) }, '✕')]);
    const isFolded = folded.has(g.name);
    return h('div', { class: 'card' + (isMain ? ' ismain' : '') + (sub ? ' issub' : '') + (isFolded ? ' gfold' : '') },
      h('div', { class: 'row', style: 'margin-bottom:' + (isFolded ? '0' : '8px') + ';flex-wrap:wrap' },
        h('button', { class: 'btn sm gtog', type: 'button', 'aria-expanded': String(!isFolded), 'aria-label': isFolded ? 'Развернуть группу' : 'Свернуть группу', title: isFolded ? 'Развернуть группу' : 'Свернуть группу', onclick: () => setFold(g.name, !isFolded) }, isFolded ? '▸' : '▾'),
        sub ? badge('подписка', 'ok') : null,
        h('div', { style: 'flex:1;min-width:150px' }, nameIn), h('div', { style: 'flex:1;min-width:170px' }, typeSel),
        isMain ? badge('основная', 'acc') : h('button', { class: 'btn sm', onclick: () => { s.final = g.name; st.touch(); draw(); toast('Через «' + g.name + '» теперь идёт весь трафик без правил', 'ok'); } }, 'Сделать основной'),
        h('button', { class: 'btn sm', 'aria-label': 'Выше', disabled: i === 0, onclick: () => { [s.groups[i - 1], s.groups[i]] = [s.groups[i], s.groups[i - 1]]; st.touch(); draw(); } }, '↑'),
        h('button', { class: 'btn sm', 'aria-label': 'Ниже', disabled: i === s.groups.length - 1, onclick: () => { [s.groups[i + 1], s.groups[i]] = [s.groups[i], s.groups[i + 1]]; st.touch(); draw(); } }, '↓'),
        h('button', { class: 'btn sm danger', onclick: async () => {
          if (!(await confirmBox(sub ? 'Удалить группу подписки «' + g.name + '»? Сама подписка и её узлы останутся, группу можно создать снова на странице «Узлы».' : 'Удалить группу «' + g.name + '»?'))) return;
          s.groups.splice(i, 1); for (const x of s.groups) x.members = x.members.filter((m) => m !== g.name); st.pruneRefs();
          st.touch(); draw();
        } }, 'Удалить'),
        isFolded ? h('span', { class: 'small mute', style: 'flex-basis:100%;padding-left:36px' }, g.members.length + ' участн.') : null),
      isFolded ? null : h('div', { class: 'gbody' },
      h('p', { class: 'small mute', style: 'margin:0 0 8px' }, (MODES[g.type] || {}).hint || ''),
      sub ? h('p', { class: 'small mute', style: 'margin:0 0 8px;overflow-wrap:anywhere' }, 'Источник: ', h('span', { class: 'mono' }, subHost(sub)), '. Чтобы убрать узел из подписки, отключите его на странице «Узлы» или настройте «Фильтр…» подписки.') : null,
      automatic ? testRow(g) : null,
      byPanel(g.type) ? fgrid(
        field('За кем следить', sel(g, 'watch', [['', 'За всеми узлами группы'], ['reserve', 'Текущий и запасные'], ['current', 'Только текущий']], { onchange: () => { st.touch(); draw(); } }),
          'Трафик всегда идёт через один узел. «За всеми» — панель ещё и обходит остальные по расписанию. «Текущий и запасные» — кроме текущего проверяются только запасные, при сбое переход сразу на них. «Только текущий» — остальные проверяются, лишь когда текущий сломался.'),
        g.watch === 'reserve' ? field('Сколько запасных', num(g, 'spares', { min: 0, max: 3 }), 'От 1 до 3; 0 — один.') : null,
        g.watch === 'reserve' ? field('Проверять запасные раз в, мин', num(g, 'spare_minutes', { min: 0, max: 1440 }), '0 — раз в 10 минут.') : null,
        field('Неудач подряд до переключения', num(g, 'fails', { min: 0, max: 5 }), 'От 1 до 5; 0 — две. Меньше — быстрее переключение, но чаще ложное.')) : null,
      g.members.length ? wrapList(sub && g.members.length > 8, g.members.length, h('ol', { class: 'members' }, membersView(g.members, memberRow)))
        : h('p', { class: 'small', style: 'color:var(--err)' }, 'Группа пуста — добавьте узлы ниже.'),
      unknown.length ? note('err', 'Нет такого узла или группы: ' + unknown.join(', ')) : null,
      rest.length && !sub ? addRow(rest, add, kind) : null,
      g.type === 'selector' ? fgrid(
        field('Узел по умолчанию', sel(g, 'default', [['', g.members.length ? 'Первый участник: ' + g.members[0] : 'Добавьте участника'], ...g.members.map((m) => [m, m + ' (' + kind(m) + ')'])], { onchange: () => { st.touch(); draw(); } }),
          'Этот выход будет выбран после запуска ядра. Во время работы можно переключать узел на странице «Обзор».')) : null,
      chk(g, 'interrupt_existing_connections', 'Разрывать активные подключения при переключении',
        'При смене участника ядро закроет существующие подключения от клиентов и они установятся заново через новый выход. Внутренние подключения ядра прерываются всегда.'),
      automatic ? h('details', { class: 'gset' }, h('summary', 'Параметры проверки'),
        fgrid(
          field('Чем проверять узел', probePick(g, draw), 'Ядро делает запрос по этому адресу через каждый узел и меряет время ответа. Обычный ping (ICMP) ядро не умеет, поэтому используется HTTP(S). Адреса «по IP» работают, даже если DNS не отвечает. Нужен ответ без редиректов, лучше всего подходят адреса generate_204.'),
          field('Интервал проверки', dur(g, 'interval', [['сек', 1], ['мин', 60], ['ч', 3600]], { min: 10 }), byPanel(g.type) ? 'Как часто проверять текущий узел. Переключение происходит после нескольких неудачных проверок подряд.' : 'Как часто проверять узлы. При обрыве реального соединения ядро переключается сразу, не дожидаясь проверки.'),
          field('Таймаут проверки', dur(g, 'timeout', [['сек', 1000]], { min: 1000, max: 30000 }), 'Сколько ждать ответа при проверке задержки кнопкой «Проверить задержку» на обзоре. 0 — 10 с, максимум 30 с (больше ядро не принимает). Это настройка панели: фоновая проверка ядра (интервал выше) ждёт 15 с, и поменять это в ядре нельзя.'),
          byPanel(g.type) ? null : field('Пауза проверок без трафика', dur(g, 'idle_timeout', [['мин', 60], ['ч', 3600], ['дн', 86400]], { min: 60, max: 604800 }), 'Когда группу не используют дольше этого времени, ядро приостанавливает периодические проверки и возобновляет их при следующей активности.'),
          g.type === 'urltest' || g.type === 'urltest_stable' || g.type === 'loadbalance' ? field('Допуск', dur(g, 'tolerance', [['мс', 1], ['сек', 1000]], { min: 0, max: 65535 }), 'Не переключаться на более быстрый узел, если выигрыш меньше этого значения. Помогает удерживать соединения на стабильном выходе.') : null)) : null));
  }

  apd(root, pageHead('Группы', 'Группа выбирает, через какой из узлов пойдёт трафик. Обычно хватает одной.'),
    top, list, more, limit);
  draw();
  loadDead();
}
