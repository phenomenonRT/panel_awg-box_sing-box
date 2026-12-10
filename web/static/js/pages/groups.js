import { apd, h, clear, pageHead, badge, note, field, fgrid, txt, num, dur, sel, chk, toast, confirmBox } from '../ui.js';
import { get } from '../api.js';
import { delayClass } from '../awgstatus.js';
import * as st from '../state.js';

const S = st.S;
const MODES = {
  fallback: { name: 'Первый рабочий', hint: 'Порядок участников — приоритет: группа старается использовать первый узел, проверяет его доступность и при сбое выбирает следующий рабочий. Перемещайте резервные узлы кнопками ↑ и ↓.' },
  failover: { name: 'Быстрый до сбоя', hint: 'После запуска выбирается узел с наименьшей задержкой и используется, пока отвечает на проверку. Если он перестал работать, панель переключает на самый быстрый из рабочих. Сразу обратно на прежний узел не возвращается, но при следующем сбое может выбрать его снова, если тот поднялся и стал самым быстрым. «direct» берётся, только когда не отвечает ни один узел.' },
  failover_reserve: { name: 'Быстрый без возврата', hint: 'Как «Быстрый до сбоя», но упавший узел уходит в резерв: даже поднявшись, он выбирается, только когда не отвечает ни один из остальных. Резерв очищается при перезапуске ядра. «direct» берётся, только когда не отвечает ни один узел.' },
  urltest: { name: 'Самый быстрый', hint: 'Ядро периодически проверяет все узлы по выбранному URL и направляет новые подключения через узел с наименьшей задержкой. Допуск помогает не переключаться из-за небольшой разницы, а пауза в простое сокращает проверки.' },
  urltest_stable: { name: 'Стабильный выбор', hint: 'Автоматически выбирает быстрый узел, но переключается только при заметной разнице задержки (допуск по умолчанию 500 мс). Это уменьшает частые переключения при близких результатах.' },
  selector: { name: 'Ручной выбор', hint: 'Вы сами переключаете выход на странице «Обзор» или через Clash API. Можно задать участника, который будет выбран после запуска ядра.' },
  loadbalance: { name: 'Распределение (старый тип)', hint: 'Сохранённый тип из старых настроек. Ядро sing-box не умеет распределять соединения между участниками: такая группа запускается как urltest. Для настоящего выбора используйте «Самый быстрый» или «Первый рабочий».' },
};
// Чем проверять узел. Ядро делает HTTP(S)-запрос через узел (ICMP-пинг ядро не умеет).
// Адреса-IP работают, даже если DNS не отвечает.
// Важно: адрес должен отвечать по HTTPS (порт 443). DNS-серверы (8.8.8.8, 8.8.4.4) не подходят —
// они работают на порту 53 и не отвечают на HTTP-запросы, что вызывает таймаут.
const PROBES = [
  ['https://1.1.1.1', 'по IP: Cloudflare 1.1.1.1 — по умолчанию, не зависит от DNS'],
  ['https://www.gstatic.com/generate_204', 'Google (gstatic)'],
  ['https://cp.cloudflare.com/generate_204', 'Cloudflare'],
  ['https://www.google.com/generate_204', 'Google'],
  ['http://connectivitycheck.gstatic.com/generate_204', 'Google, без HTTPS'],
  ['http://www.msftconnecttest.com/connecttest.txt', 'Microsoft, без HTTPS'],
  ['https://9.9.9.9', 'по IP: Quad9 9.9.9.9 (без DNS)'],
];
const CUSTOM = '__custom';
function probePick(g, redraw) {
  const known = PROBES.some((p) => p[0] === (g.url || 'https://1.1.1.1'));
  let custom = !known;
  const input = h('input', { type: 'text', value: g.url || '', placeholder: 'https://example.com/generate_204', spellcheck: 'false', autocomplete: 'off',
    oninput: (e) => { g.url = e.target.value.trim(); st.touch(); } });
  const select = h('select', { 'aria-label': 'Адрес проверки', onchange: (e) => {
    if (e.target.value === CUSTOM) { custom = true; input.parentElement.hidden = false; input.focus(); return; }
    custom = false; g.url = e.target.value; st.touch(); redraw();
  } }, PROBES.map(([v, t]) => h('option', { value: v, selected: !custom && v === (g.url || 'https://1.1.1.1') }, t)),
    h('option', { value: CUSTOM, selected: custom }, 'Свой адрес…'));
  const box = h('div', { hidden: !custom, style: 'margin-top:6px' }, input);
  return h('div', select, box);
}
const byPanel = (type) => type === 'failover' || type === 'failover_reserve'; // выбирает панель, а не ядро
const modeOpts = (cur) => Object.keys(MODES).filter((k) => k !== 'loadbalance' || k === cur).map((k) => [k, MODES[k].name]);

export default async function (root) {
  const s = S.settings;
  const top = h('div');
  const list = h('div');
  const more = h('div', { class: 'row', style: 'margin:12px 0' });
  const enabledNodes = () => s.nodes.filter((n) => !n.disabled).map((n) => n.name);
  const taken = (except) => new Set([...s.nodes.map((n) => n.name), ...s.groups.map((g) => g.name), 'direct', 'block'].filter((x) => x !== except));
  const newGroup = (name, type, members) => ({ name, type, members,
    ...(type === 'selector' ? { default: members[0] || '' } : { url: 'https://1.1.1.1', interval: byPanel(type) ? 30 : type === 'fallback' ? 60 : 180, idle_timeout: 1800 }),
    ...(type === 'urltest' ? { tolerance: 50 } : type === 'urltest_stable' ? { tolerance: 500 } : {}) });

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
  }

  // Проверка задержки узлов группы: по одному запросу к ядру на узел, шесть одновременно.
  const delays = {}, running = {};
  const subHost = (x) => { try { return new URL(x.url).hostname; } catch { return 'подписка'; } };
  const delayBadge = (m) => (delays[m] === undefined ? null : h('span', { class: 'chip ' + delayClass(delays[m]), style: 'margin-left:6px;cursor:default' }, h('small', delays[m] > 0 ? delays[m] + ' мс' : 'сбой')));
  async function testGroup(g) {
    if (!S.status || S.status.state !== 'running') { toast('Ядро не запущено: запустите его, чтобы проверить задержку', 'warn'); return; }
    const names = g.members.filter((m) => s.nodes.some((n) => n.name === m && !n.disabled));
    if (!names.length) { toast('В группе нет включённых узлов', 'warn'); return; }
    const url = g.url || 'https://1.1.1.1';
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
    draw();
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
        previousType = g.type;
      }
      if (g.type !== 'selector') { g.url = g.url || 'https://1.1.1.1'; if (!g.interval) g.interval = byPanel(g.type) ? 30 : g.type === 'fallback' ? 60 : 180; if (!g.idle_timeout) g.idle_timeout = 1800; }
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

    return h('div', { class: 'card' + (isMain ? ' ismain' : '') + (sub ? ' issub' : '') },
      h('div', { class: 'row', style: 'margin-bottom:8px;flex-wrap:wrap' },
        sub ? badge('подписка', 'ok') : null,
        h('div', { style: 'flex:1;min-width:150px' }, nameIn), h('div', { style: 'flex:1;min-width:170px' }, typeSel),
        isMain ? badge('основная', 'acc') : h('button', { class: 'btn sm', onclick: () => { s.final = g.name; st.touch(); draw(); toast('Через «' + g.name + '» теперь идёт весь трафик без правил', 'ok'); } }, 'Сделать основной'),
        h('button', { class: 'btn sm', 'aria-label': 'Выше', disabled: i === 0, onclick: () => { [s.groups[i - 1], s.groups[i]] = [s.groups[i], s.groups[i - 1]]; st.touch(); draw(); } }, '↑'),
        h('button', { class: 'btn sm', 'aria-label': 'Ниже', disabled: i === s.groups.length - 1, onclick: () => { [s.groups[i + 1], s.groups[i]] = [s.groups[i], s.groups[i + 1]]; st.touch(); draw(); } }, '↓'),
        h('button', { class: 'btn sm danger', onclick: async () => {
          if (!(await confirmBox(sub ? 'Удалить группу подписки «' + g.name + '»? Сама подписка и её узлы останутся, группу можно создать снова на странице «Узлы».' : 'Удалить группу «' + g.name + '»?'))) return;
          s.groups.splice(i, 1); for (const x of s.groups) x.members = x.members.filter((m) => m !== g.name); st.pruneRefs();
          st.touch(); draw();
        } }, 'Удалить')),
      h('p', { class: 'small mute', style: 'margin:0 0 8px' }, (MODES[g.type] || {}).hint || ''),
      sub ? h('p', { class: 'small mute', style: 'margin:0 0 8px;overflow-wrap:anywhere' }, 'Источник: ', h('span', { class: 'mono' }, subHost(sub)), '. Чтобы убрать узел из подписки, отключите его на странице «Узлы» или настройте «Фильтр…» подписки.') : null,
      automatic ? testRow(g) : null,
      g.members.length ? wrapList(sub && g.members.length > 8, g.members.length, h('ol', { class: 'members' }, g.members.map((m, k) => h('li',
        h('span', { class: 'mono small mute', style: 'min-width:20px' }, String(k + 1)),
        h('span', { class: 'grow' }, m, ' ', h('span', { class: 'small mute' }, kind(m)),
          off(m) ? badge('выключен', 'warn') : null, delayBadge(m),
          ordered && k === 0 ? badge('основной', 'ok') : null, ordered && k > 0 ? h('span', { class: 'small mute' }, ' запасной') : null),
        sub && s.nodes.some((n) => n.name === m) ? null : [
        h('button', { class: 'btn sm', 'aria-label': 'Выше', disabled: k === 0, onclick: () => move(k, -1) }, '↑'),
        h('button', { class: 'btn sm', 'aria-label': 'Ниже', disabled: k === g.members.length - 1, onclick: () => move(k, 1) }, '↓'),
        h('button', { class: 'btn sm', 'aria-label': 'Убрать из группы', onclick: () => drop(m) }, '✕')]))))
        : h('p', { class: 'small', style: 'color:var(--err)' }, 'Группа пуста — добавьте узлы ниже.'),
      unknown.length ? note('err', 'Нет такого узла или группы: ' + unknown.join(', ')) : null,
      rest.length && !sub ? h('div', { class: 'addrow' }, h('span', { class: 'small mute' }, 'Добавить:'),
        rest.map((m) => h('button', { class: 'chip', type: 'button', onclick: () => add(m) }, '+ ' + m, ' ', h('small', kind(m))))) : null,
      g.type === 'selector' ? fgrid(
        field('Узел по умолчанию', sel(g, 'default', [['', g.members.length ? 'Первый участник: ' + g.members[0] : 'Добавьте участника'], ...g.members.map((m) => [m, m + ' (' + kind(m) + ')'])], { onchange: () => { st.touch(); draw(); } }),
          'Этот выход будет выбран после запуска ядра. Во время работы можно переключать узел на странице «Обзор».')) : null,
      chk(g, 'interrupt_existing_connections', 'Разрывать активные подключения при переключении',
        'При смене участника ядро закроет существующие подключения от клиентов и они установятся заново через новый выход. Внутренние подключения ядра прерываются всегда.'),
      automatic ? h('details', { class: 'gset' }, h('summary', 'Параметры проверки'),
        fgrid(
          field('Чем проверять узел', probePick(g, draw), 'Ядро делает запрос по этому адресу через каждый узел и меряет время ответа. Обычный ping (ICMP) ядро не умеет, поэтому используется HTTP(S). Адреса «по IP» работают, даже если DNS не отвечает. Нужен ответ без редиректов, лучше всего подходят адреса generate_204.'),
          field('Интервал проверки', dur(g, 'interval', [['сек', 1], ['мин', 60], ['ч', 3600]], { min: 10 }), byPanel(g.type) ? 'Как часто проверять текущий узел. Переключение происходит после двух неудачных проверок подряд.' : 'Как часто проверять узлы. При обрыве реального соединения ядро переключается сразу, не дожидаясь проверки.'),
          field('Таймаут проверки', dur(g, 'timeout', [['сек', 1000]], { min: 1000, max: 30000 }), 'Сколько ждать ответа при проверке задержки кнопкой «Проверить задержку» на обзоре. 0 — 10 с, максимум 30 с (больше ядро не принимает). Это настройка панели: фоновая проверка ядра (интервал выше) ждёт 15 с, и поменять это в ядре нельзя.'),
          byPanel(g.type) ? null : field('Пауза проверок без трафика', dur(g, 'idle_timeout', [['мин', 60], ['ч', 3600], ['дн', 86400]], { min: 60, max: 604800 }), 'Когда группу не используют дольше этого времени, ядро приостанавливает периодические проверки и возобновляет их при следующей активности.'),
          g.type === 'urltest' || g.type === 'urltest_stable' || g.type === 'loadbalance' ? field('Допуск', dur(g, 'tolerance', [['мс', 1], ['сек', 1000]], { min: 0, max: 65535 }), 'Не переключаться на более быстрый узел, если выигрыш меньше этого значения. Помогает удерживать соединения на стабильном выходе.') : null)) : null);
  }

  apd(root, pageHead('Группы', 'Группа выбирает, через какой из узлов пойдёт трафик. Обычно хватает одной.'),
    top, list, more);
  draw();
}
