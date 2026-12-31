// Общее для страницы «Группы» и окон добавления узлов: способы выбора узла, адреса проверки, заготовка новой группы.
import { h } from './ui.js';
import * as st from './state.js';

export const MODES = {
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
export const DEFAULT_PROBE = 'https://www.gstatic.com/generate_204';
export const PROBES = [
  [DEFAULT_PROBE, 'Google (gstatic) — по умолчанию'],
  ['https://cp.cloudflare.com/generate_204', 'Cloudflare'],
  ['https://www.google.com/generate_204', 'Google'],
  ['http://google.com/generate_204', 'Google, без HTTPS'],
  ['http://connectivitycheck.gstatic.com/generate_204', 'Google (gstatic), без HTTPS'],
  ['http://www.msftconnecttest.com/connecttest.txt', 'Microsoft, без HTTPS'],
  ['https://1.1.1.1', 'по IP: Cloudflare 1.1.1.1 (без DNS)'],
  ['https://9.9.9.9', 'по IP: Quad9 9.9.9.9 (без DNS)'],
];
const CUSTOM = '__custom';

// Выбор адреса проверки для g.url. touch вызывается при изменении: на странице «Группы» это
// «настройки изменены»; в окнах добавления узлов правится черновик, и отмечать нечего.
export function probePick(g, redraw, touch = st.touch) {
  const cur = () => g.url || DEFAULT_PROBE;
  const known = PROBES.some((p) => p[0] === cur());
  let custom = !known;
  const input = h('input', { type: 'text', value: g.url || '', placeholder: 'https://example.com/generate_204', spellcheck: 'false', autocomplete: 'off',
    oninput: (e) => { g.url = e.target.value.trim(); touch(); } });
  const box = h('div', { hidden: !custom, style: 'margin-top:6px' }, input);
  const select = h('select', { 'aria-label': 'Адрес проверки', onchange: (e) => {
    if (e.target.value === CUSTOM) { custom = true; box.hidden = false; input.focus(); return; }
    custom = false; g.url = e.target.value; touch(); if (redraw) redraw();
  } }, PROBES.map(([v, t]) => h('option', { value: v, selected: !custom && v === cur() }, t)),
    h('option', { value: CUSTOM, selected: custom }, 'Свой адрес…'));
  return h('div', select, box);
}

export const byPanel = (type) => type === 'failover' || type === 'failover_reserve'; // выбирает панель, а не ядро
export const defaultInterval = (type) => (byPanel(type) ? 30 : type === 'fallback' ? 60 : 180);
export const modeOpts = (cur) => Object.keys(MODES).filter((k) => k !== 'loadbalance' || k === cur).map((k) => [k, MODES[k].name]);

// Новая группа с настройками по умолчанию для выбранного способа.
export const newGroup = (name, type, members) => ({ name, type, members,
  ...(type === 'selector' ? { default: members[0] || '' } : { url: DEFAULT_PROBE, interval: defaultInterval(type), idle_timeout: 1800 }),
  ...(type === 'urltest' ? { tolerance: 50 } : type === 'urltest_stable' ? { tolerance: 500 } : {}) });
