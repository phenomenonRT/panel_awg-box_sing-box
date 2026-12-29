import { apd, h, clear, pageHead, badge, note, field, fgrid, num, txt, chk, why, toast, toastErr, copy, fmtDur, confirmBox } from '../ui.js';
import { get, post } from '../api.js';
import { ring } from '../rings.js';
import * as st from '../state.js';

const S = st.S;

const STATUS = {
  down: ['не отвечает', 'err'],
  no_data: ['пинг есть, данных нет', 'err'],
  unstable: ['нестабилен', 'warn'],
  reserve: ['в резерве', 'acc'],
  ok: ['работает', 'ok'],
  unknown: ['ещё не проверялся', ''],
  stale: ['давно не проверялся', ''],
};
const WHY = { start: 'первый выбор', down: 'узел не отвечал', no_data: 'пинг есть, данные не шли', recovered: 'вернулись с direct', reserve: 'других рабочих нет', core: 'выбрало ядро' };
const EV = { switch: 'переключение', down: 'узел упал', up: 'узел поднялся', no_data: 'пинг есть, данных нет', data_ok: 'данные снова идут' };
// качество узла по часам: 0 — нет данных, 1 — хорошо, 2 — были сбои, 3 — плохо
const QUAL = [['нет данных', 'var(--line)'], ['работал', 'var(--ok)'], ['были сбои', 'var(--warn)'], ['плохо', 'var(--err)']];
// диагноз неисправного узла: [что случилось, что делать]
const DIAG = {
  address: ['адрес заблокирован или сервер выключен', 'Смена протокола не поможет: нужен другой IP, лучше у другого хостера. Проверьте сервер из другой сети.'],
  proxy: ['порт открыт, но прокси не отвечает', 'Провайдер режет сам протокол или изменились настройки сервера. Проверьте ключ и SNI, попробуйте другой транспорт.'],
  frozen: ['соединение замораживают', 'Попробуйте меньше соединений с сервером, XHTTP вместо TCP или VLESS без Vision с мультиплексированием.'],
  slow: ['режут скорость', 'Смените протокол или сервер. Если медленно всё, проверьте свой тариф и сам сервер.'],
  udp: ['UDP-узел не отвечает', 'Провайдер режет UDP или сервер выключен. Держите запасной узел по TCP.'],
  dns: ['имя сервера не определяется', 'Проверьте настройки DNS или укажите в узле IP-адрес.'],
};
const GTYPE = { failover: 'быстрый до сбоя', failover_reserve: 'быстрый до сбоя, без возврата', urltest: 'авто по пингу', urltest_stable: 'авто, стабильный', fallback: 'по порядку', selector: 'ручной выбор', loadbalance: 'балансировка' };

function ago(iso) {
  if (!iso || iso.startsWith('0001')) return '—';
  const sec = (Date.now() - new Date(iso).getTime()) / 1000;
  return sec < 5 ? 'только что' : fmtDur(sec) + ' назад';
}
const mbit = (v) => (v > 0 ? v.toFixed(v < 10 ? 1 : 0) + ' Мбит/с' : '—');

export default async function (root) {
  const s = S.settings;
  s.monitor = s.monitor || {};
  let win = '24h', data = null, timer = 0, newKey = '', gone = false;

  const body = h('div');
  const tile = (n, label, kind) => h('div', { class: 'stile ' + (n && kind ? kind : '') }, h('b', String(n)), h('span', label));

  function tableOf(head, rows) {
    return h('div', { class: 'tw' }, h('table', h('thead', h('tr', head.map((t) => h('th', t)))), h('tbody', rows)));
  }

  function summary(rep) {
    const m = rep.summary, lvl = { ok: ['всё в порядке', 'ok'], warn: ['есть проблемные узлы', 'warn'], bad: ['есть проблема', 'err'] }[m.level] || ['', ''];
    const tr = rep.traffic || {};
    return h('div', null,
      h('div', { class: 'sthead' }, badge(lvl[0], lvl[1]),
        h('span', { class: 'mute small' }, 'Данные собираются с ' + ago(rep.since).replace(' назад', '') + ' назад · только в памяти роутера, на флеш-память не пишутся'),
        h('span', { class: 'grow' }),
        h('button', { class: 'btn sm' + (win === '24h' ? ' primary' : ''), onclick: () => { win = '24h'; load(); } }, 'За 24 часа'),
        h('button', { class: 'btn sm' + (win === 'all' ? ' primary' : ''), onclick: () => { win = 'all'; load(); } }, 'За всё время'),
        h('button', { class: 'btn sm danger', onclick: reset }, 'Сбросить')),
      h('div', { class: 'stiles' },
        tile(m.down, 'не отвечают', 'bad'), tile(m.no_data, 'пинг есть, данных нет', 'bad'), tile(m.unstable, 'нестабильны', 'warn'),
        tile(m.reserve, 'в резерве', ''), tile(m.switches, 'переключений групп', ''),
        h('div', { class: 'stile' }, h('b', ((tr.down || 0) * 8 / 1e6).toFixed(1)), h('span', 'Мбит/с сейчас (приём)'))),
      why('Как читать эту страницу',
        h('p', null, 'Панель следит за узлами и записывает, кто и когда подводил. Нужно это, чтобы понять, какие серверы и протоколы у вас реально нестабильны, и не гадать по ощущениям.'),
        h('p', null, '«Не отвечает» — узел не прошёл проверку задержки. «Нестабилен» — за сутки падал 3 раза и больше или не проходила каждая четвёртая проверка. «Пинг есть, данных нет» — узел отвечает на проверку, но данные через него не идут: его проверка задержки читает только заголовки ответа.'),
        h('p', null, '«В резерве» — группа «быстрый до сбоя, без возврата» уже уходила с этого узла и не вернётся на него, пока не останется других рабочих.')));
  }

  function groups(rep) {
    if (!rep.groups.length) return h('p', { class: 'mute' }, 'Групп с автоматическим выбором пока нет: переключения появятся, когда в них начнётся работа.');
    return tableOf(['Группа', 'Режим', 'Сейчас', 'Переключений', 'Последнее'], rep.groups.map((g) => h('tr',
      h('td', g.name), h('td', GTYPE[g.type] || g.type || '—'), h('td', g.current || '—'),
      h('td', String(g.switches) + (win === '24h' && g.switches_total !== g.switches ? ' (всего ' + g.switches_total + ')' : '')),
      h('td', g.last_at && !g.last_at.startsWith('0001') ? ago(g.last_at) + ': ' + (g.last_from || '—') + ' → ' + g.last_to + ' (' + (WHY[g.last_why] || g.last_why) + ')' : '—'))));
  }

  function nodes(rep) {
    if (!rep.nodes.length) return h('p', { class: 'mute' }, 'Проверок пока не было. Статистика появится после первой проверки узлов группой «быстрый до сбоя» или самим ядром.');
    const table = tableOf(['Узел', 'Протокол', 'Состояние', 'Проверок / сбоев', 'Падений', 'Ушли с узла', 'Задержка', 'Скорость'], rep.nodes.map((n) => {
      const [txtS, kind] = STATUS[n.status] || [n.status, ''];
      const detail = n.suspect_why ? n.suspect_why : n.status === 'down' ? 'лежит ' + fmtDur(n.down_total_s) : '';
      const speed = n.speed > 0 ? mbit(n.speed) + ' (проверка ' + ago(n.speed_at) + ')' : n.obs > 0 ? mbit(n.obs) + ' (по трафику, пик ' + mbit(n.peak) + ')' : n.probe_err ? 'проверка не прошла: ' + n.probe_err : '—';
      return h('tr', h('td', n.name), h('td', n.protocol), h('td', badge(txtS, kind), detail ? h('div', { class: 'small mute' }, detail) : null,
        DIAG[n.diag] ? h('div', { class: 'small' }, h('b', 'Диагноз: '), DIAG[n.diag][0], h('div', { class: 'mute' }, DIAG[n.diag][1])) : null),
        h('td', n.checks + ' / ' + n.fails + (n.checks ? ' (' + n.fail_pct + '%)' : '')), h('td', String(n.outages)), h('td', String(n.away)),
        h('td', n.delay ? n.delay + ' мс' + (n.delay_avg ? ' (в среднем ' + n.delay_avg + ')' : '') : '—'), h('td', speed));
    }));
    if (!rep.nodes.some((n) => DIAG[n.diag])) return table;
    return h('div', null, table, h('p', { class: 'small mute' }, 'Диагноз делается по признакам и может ошибаться. На настоящем ядре и роутере эта функция не проверялась.'));
  }

  function quality(rep) {
    const list = rep.nodes.filter((n) => n.quality && n.quality.some((q) => q));
    if (!list.length) return h('p', { class: 'mute' }, 'Диаграммы появятся после первых проверок узлов.');
    return h('div', null,
      h('p', { class: 'small mute' }, 'Круг — сутки по часам роутера: полночь сверху, дальше по часовой стрелке. Зелёный — узел работал, жёлтый — были сбои, красный — плохо, серый — нет данных.'),
      h('div', { class: 'row', style: 'flex-wrap:wrap;gap:16px;align-items:flex-start' }, list.map((n) => {
        const bad = n.quality.filter((q) => q === 3).length;
        const parts = n.quality.map((q, i) => ({ value: 1, color: QUAL[q][1], tip: String(i).padStart(2, '0') + ':00 — ' + QUAL[q][0] }));
        return h('div', { style: 'text-align:center;width:140px' },
          ring(parts, { size: 112, gap: 1.2, name: n.name, center: { main: String(bad), sub: 'плохо' } }),
          h('div', { class: 'small', style: 'overflow-wrap:anywhere' }, n.name));
      })));
  }

  function protocols(rep) {
    if (!rep.protocols.length) return h('p', { class: 'mute' }, 'Нет данных.');
    return tableOf(['Протокол', 'Узлов', 'Проблемных', 'Проверок / сбоев', 'Падений', 'Без данных', 'Средняя скорость'], rep.protocols.map((p) => h('tr',
      h('td', p.protocol), h('td', String(p.nodes)), h('td', p.problem ? badge(String(p.problem), 'warn') : '0'),
      h('td', p.checks + ' / ' + p.fails + (p.checks ? ' (' + p.fail_pct + '%)' : '')), h('td', String(p.outages)), h('td', String(p.no_data)), h('td', mbit(p.speed)))));
  }

  function events(rep) {
    if (!rep.events.length) return h('p', { class: 'mute' }, 'Событий пока нет.');
    return tableOf(['Когда', 'Что', 'Подробности'], rep.events.map((e) => h('tr', h('td', ago(e.at)), h('td', EV[e.kind] || e.kind),
      h('td', e.kind === 'switch' ? e.group + ': ' + (e.from || '—') + ' → ' + e.to + ' (' + (WHY[e.why] || e.why) + ')' : (e.node || '') + (e.detail ? ': ' + e.detail : '')))));
  }

  // ---- проверка передачи данных ----
  function monitorCard(d) {
    const m = s.monitor, sc = d.scan || {};
    const targets = h('p', { class: 'small mute' });
    targets.textContent = m.data_check ? 'Проверяется узлов: ' + d.targets + ' (не больше 40). За один обход через каждый скачивается ' + d.probe_kb + ' КБ.' : '';
    const results = sc.items && sc.items.length ? tableOf(['Узел', 'Итог', 'Скорость', 'Получено'], sc.items.map((it) => h('tr', h('td', it.node),
      h('td', it.skipped ? badge('не проверен', '') : it.ok ? badge('данные идут', 'ok') : badge('данные не идут', 'err'), it.error ? h('div', { class: 'small mute' }, it.error) : null),
      h('td', it.ok ? mbit(it.mbit) : '—'), h('td', it.kb ? it.kb + ' КБ' : '—')))) : null;
    return h('div', { class: 'card' },
      h('h3', 'Поиск узлов, у которых пинг хороший, а данные не идут'),
      why('Зачем это нужно',
        h('p', null, 'Обычная проверка узла (задержка, «пинг») отправляет маленький запрос и читает только начало ответа. Бывает, что узел его пропускает, а настоящий трафик — нет: сервер режет скорость, обрывает крупные пакеты или трафик на нём закончился. В списке такой узел выглядит самым быстрым и группа выбирает именно его, а сайты не открываются.'),
        h('p', null, 'Эта проверка скачивает небольшой файл через каждый узел и смотрит, дошёл ли он целиком и с какой скоростью. Панель судит прежде всего по настоящему трафику: пока через узел быстро идут данные, файл не скачивается. Проверка запускается, когда скорость под нагрузкой обвалилась (тогда файл вчетверо больше), соединения встали, у узла уже есть отметка или о нём ничего не известно 6 часов. Узел, у которого файл не дошёл или шёл слишком медленно, получает отметку «пинг есть, данных нет», и группы «быстрый до сбоя» перестают на него возвращаться.'),
        h('p', null, 'Для проверки ядру добавляются локальные входы (только 127.0.0.1), по одному на узел, поэтому после включения нужно применить настройки. Проверка скачивает данные: ' + (d.probe_kb || 256) + ' КБ на узел за раз, поэтому по умолчанию она выключена. Если файл не скачивается ни через один узел, панель считает виноватым адрес проверки и узлам отметок не ставит.')),
      chk(m, 'data_check', 'Проверять передачу данных через узлы групп', 'Сначала выберите подходящий узел при выборе в группе, затем раз в заданное время перепроверяйте текущий.'),
      m.data_check ? fgrid(
        field('Размер проверки, КБ', num(m, 'probe_kb', { min: 32, max: 4096, ph: '256' }), 'Сколько скачивать через узел за одну проверку. Меньше — быстрее и дешевле, но слабее ловит урезанную скорость.'),
        field('Минимальная скорость, Кбит/с', num(m, 'probe_min_kbit', { min: -1, max: 100000, ph: '500' }), 'Если файл дошёл медленнее, узел считается непригодным: так ловится урезанная скорость. 0 — 500 Кбит/с, -1 — скорость не проверять.'),
        field('Как часто перепроверять текущий узел, мин', num(m, 'probe_minutes', { min: 5, max: 1440, ph: '15' }), 'Узел, на котором сидит группа, перепроверяется загрузкой с такой периодичностью.'),
        field('Не возвращаться на узел с отметкой, мин', num(m, 'suspect_minutes', { min: 5, max: 1440, ph: '30' }), 'Отметка «данных нет» снимается раньше, если проверка загрузкой снова проходит.'),
        field('Первый порт проверочных входов', num(m, 'probe_port', { min: 1024, max: 65000, ph: '19100' }), 'Каждому узлу нужен свой порт подряд. Меняйте, только если порты заняты.'),
        field('Адрес файла', txt(m, 'probe_url', { ph: 'https://speed.cloudflare.com/__down?bytes={bytes}' }), '«{bytes}» заменится размером. Можно указать свой файл, он должен быть не меньше размера проверки.')) : null,
      targets,
      chk(m, 'sweep_off', 'Не проверять все узлы по расписанию', 'По умолчанию панель сама раз в заданное время проверяет все узлы групп. Не ответившие считаются «мёртвыми»: в группах «быстрый до сбоя» они выбираются в последнюю очередь, а на странице «Группы» показываются в конце списка. Порядок в настройках не меняется, на флеш-память ничего не пишется. Узел, который снова отвечает, возвращается сам. Отметьте, чтобы выключить обход.'),
      fgrid(
        field('Как часто обходить узлы, мин', num(m, 'sweep_minutes', { min: 5, max: 1440, ph: '30' }), 'Проверяется только задержка (небольшой запрос), не загрузка файла. Первый обход — через полторы минуты после запуска ядра. Если не отвечает ни один узел, отметки не ставятся: вероятнее всего, нет связи у самого роутера.')),
      chk(m, 'stall_off', 'Не следить за зависшими соединениями', 'По умолчанию панель замечает узел, через который несколько соединений подряд отправляют запросы и не получают ответа.'),
      why('Что такое «зависшие соединения»',
        h('p', null, 'Без дополнительных загрузок панель смотрит на живые соединения. Если через один узел не менее трёх соединений отправили запросы и не получают ответа (ни разу или перестали получать) и так два опроса подряд (около 30 секунд), узел помечается «пинг есть, данных нет». Если проверка передачи данных включена, панель сначала проверит узел загрузкой, чтобы не принять за сбой обычные тихие соединения. Без неё возможны ложные срабатывания, когда узел почти не используется.')),
      h('div', { class: 'row', style: 'margin:8px 0;flex-wrap:wrap' },
        h('button', { class: 'btn', disabled: !m.data_check || sc.running || st.isDirty(), onclick: scan }, sc.running ? 'Проверяю: ' + sc.done + ' из ' + sc.total + '…' : 'Проверить все узлы сейчас'),
        st.isDirty() ? h('span', { class: 'small mute' }, 'Сохраните и примените настройки, затем запускайте проверку.') : null),
      sc.note ? note('warn', sc.note) : null, results);
  }

  // ---- дополнительные функции: каждая включается отдельно ----
  function extraCard() {
    const m = s.monitor;
    return h('div', { class: 'card' },
      h('h3', 'Дополнительные функции'),
      h('p', { class: 'small mute' }, 'Все по умолчанию выключены. После изменения сохраните и примените настройки.'),
      why('Что делают эти функции',
        h('p', null, 'Другая подсеть: когда группа «быстрый до сбоя» уходит с узла, она сначала пробует серверы из других подсетей, потому что блокируют часто сразу подсеть. Если там рабочих нет, берётся любой.'),
        h('p', null, 'Диагноз: для неисправного узла панель раз в 30 минут выясняет причину и пишет её в таблице «Узлы» и в колокольчике. Нужна включённая проверка передачи данных. На настоящем ядре и роутере эта функция не проверялась, вывод по признакам может ошибаться.'),
        h('p', null, 'Разрыв соединений: когда группа «быстрый до сбоя» уходит с плохого узла, старые соединения через него закрываются, и приложения сразу подключаются через новый.'),
        h('p', null, 'Прямая проверка: перед тем как отметить узел, тот же файл скачивается без прокси. Если и напрямую плохо, виноват канал или адрес проверки, а не узел. Нужна включённая проверка передачи данных. Адрес по умолчанию сам может быть замедлен провайдером, тогда укажите свой.'),
        h('p', null, 'Память по часам: если узел подводил в один и тот же час хотя бы два дня за неделю, в этот час группа его избегает и проверяет вне очереди. Хранится в памяти и пропадает после перезагрузки роутера.'),
        h('p', null, 'Подсказка по протоколам: если плохи все узлы одного протокола, а другой работает, появится уведомление в колокольчике. Работает вместе с обходом узлов по расписанию.'),
        h('p', null, 'Telegram: сообщение, когда в группе «быстрый до сбоя» не осталось рабочих узлов, не чаще раза в час. Отправляется через рабочий узел, а если такого нет — напрямую. Отправка через узел работает только при включённой проверке передачи данных: без неё, если api.telegram.org у вас напрямую не открывается, сообщение не дойдёт. Токен бота хранится в настройках панели.')),
      chk(m, 'avoid_subnet', 'После сбоя сначала брать сервер с непохожим адресом'),
      chk(m, 'diagnose', 'Определять, что случилось с неисправным узлом', 'Нужна включённая проверка передачи данных. Диагноз делается по признакам и может ошибаться. На настоящем ядре и роутере эта функция не проверялась.'),
      chk(m, 'kill_conns', 'Разрывать соединения плохого узла после переключения'),
      chk(m, 'direct_check', 'Проверять напрямую, виноват узел или интернет'),
      fgrid(field('Адрес файла для прямой проверки', txt(m, 'direct_url', { ph: 'тот же, что для узлов' }), 'Пусто — тот же адрес, что и для проверки узлов.')),
      chk(m, 'hour_memory', 'Помнить, в какие часы узел плохой'),
      chk(m, 'quality_chart', 'Показывать диаграммы качества узлов за сутки'),
      chk(m, 'proto_hint', 'Подсказывать, когда не работает целый протокол'),
      chk(m, 'telegram', 'Сообщать в Telegram, когда в группе не осталось рабочих узлов'),
      fgrid(
        field('Токен бота', txt(m, 'tg_token', { type: 'password', ph: '123456:ABC…' }), 'Выдаёт @BotFather при создании бота.'),
        field('ID чата', txt(m, 'tg_chat', { ph: '123456789' }), 'Числовой ID или @имя канала. Боту нужно сначала написать первым.')));
  }

  async function scan() {
    try { await post('api/stats/scan'); toast('Проверка запущена', 'ok', 1800); load(); } catch (e) { toastErr(e); }
  }

  // ---- ключ для виджета и приложений ----
  function keyCard(d) {
    const url = location.origin + '/widget.html';
    return h('div', { class: 'card' },
      h('h3', 'Виджет и приложения'),
      why('Зачем это нужно',
        h('p', null, 'Чтобы смотреть состояние на телефоне, не заходя в панель, нужен адрес, который отдаёт короткую сводку. Входить в панель паролем из виджета небезопасно, поэтому для этого есть отдельный ключ: он открывает только статистику и виджет, ничего менять им нельзя. Ключ можно отозвать в любой момент.'),
        h('p', null, 'Ключ показывается один раз при создании, в панели хранится только его отпечаток.')),
      d.api_key ? note('ok', 'Ключ создан.') : note('info', 'Ключа пока нет.'),
      newKey ? h('div', null, h('p', { class: 'small' }, 'Запишите ключ, повторно он не показывается:'), h('div', { class: 'stkey' }, newKey),
        h('div', { class: 'row', style: 'margin:6px 0;flex-wrap:wrap' }, h('button', { class: 'btn sm', onclick: () => copy(newKey) }, 'Скопировать ключ'),
          h('button', { class: 'btn sm', onclick: () => copy(url + '#key=' + newKey) }, 'Скопировать ссылку на виджет'))) : null,
      h('div', { class: 'row', style: 'margin:8px 0;flex-wrap:wrap' },
        h('button', { class: 'btn', onclick: makeKey }, d.api_key ? 'Создать новый ключ (старый перестанет работать)' : 'Создать ключ'),
        d.api_key ? h('button', { class: 'btn danger', onclick: dropKey }, 'Отозвать ключ') : null),
      h('p', { class: 'small mute' }, 'Страница-виджет для телефона: ' + url + '#key=ВАШ_КЛЮЧ — откройте на телефоне и добавьте на главный экран. JSON для сторонних виджетов: ' + location.origin + '/api/widget (заголовок Authorization: Bearer ключ).'));
  }
  async function makeKey() {
    if (!(await confirmBox('Создать ключ? Прежний ключ, если он был, перестанет работать.', 'Создать', false))) return;
    try { newKey = (await post('api/apikey', { action: 'create' })).key; load(); } catch (e) { toastErr(e); }
  }
  async function dropKey() {
    if (!(await confirmBox('Отозвать ключ? Виджеты, которые его используют, перестанут получать данные.', 'Отозвать'))) return;
    try { await post('api/apikey', { action: 'revoke' }); newKey = ''; load(); } catch (e) { toastErr(e); }
  }
  async function reset() {
    if (!(await confirmBox('Стереть накопленную статистику?', 'Стереть'))) return;
    try { await post('api/stats/reset'); load(); } catch (e) { toastErr(e); }
  }

  function draw() {
    if (!data) return;
    const rep = data.report;
    clear(body).append(
      data.core !== 'running' ? note('warn', 'Ядро не запущено: новые данные не собираются.') : null,
      data.persist === false ? note('info', 'Каталог /tmp не в оперативной памяти, поэтому после перезапуска панели статистика начнётся заново.') : null,
      summary(rep),
      h('h3', { class: 'gsec' }, 'Группы'), groups(rep),
      h('h3', { class: 'gsec' }, 'Узлы'), nodes(rep),
      s.monitor.quality_chart ? h('h3', { class: 'gsec' }, 'Качество за сутки') : null, s.monitor.quality_chart ? quality(rep) : null,
      h('h3', { class: 'gsec' }, 'Протоколы'), protocols(rep),
      h('h3', { class: 'gsec' }, 'Последние события'), events(rep),
      h('h3', { class: 'gsec' }, 'Настройки наблюдения'), monitorCard(data), extraCard(),
      keyCard(data));
  }

  async function load() {
    try { data = await get('api/stats?window=' + win + '&events=40'); if (!gone) draw(); } catch (e) { if (!gone) toastErr(e); }
  }

  apd(root, pageHead('Статистика', 'Какие серверы и протоколы подводили, сколько раз переключались группы, какая скорость, и у каких узлов пинг есть, а данные не идут.'), body);
  clear(body).append(h('p', { class: 'mute' }, 'Загрузка…'));
  await load();
  // не перерисовываем страницу, пока пользователь правит поля настроек
  timer = setInterval(() => { if (!document.activeElement || !body.contains(document.activeElement)) load(); }, 10000);
  return () => { gone = true; clearInterval(timer); };
}
