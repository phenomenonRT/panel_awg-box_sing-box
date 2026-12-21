// Строки журнала ядра приходят по-английски. В русском интерфейсе самые частые из них показываются по-русски,
// чтобы уведомление было понятно с первого взгляда; в английском остаются как есть. Незнакомый текст не трогаем.
import { lang } from './i18n.js';

const ERR = [
  [/no route to internet/g, 'нет маршрута в интернет'],
  [/no route to host/g, 'нет маршрута до хоста'],
  [/network is unreachable/g, 'сеть недоступна'],
  [/connection refused/g, 'соединение отклонено'],
  [/connection reset by peer/g, 'соединение сброшено удалённой стороной'],
  [/i\/o timeout|context deadline exceeded/g, 'вышло время ожидания'],
  [/broken pipe/g, 'канал оборван'],
  [/use of closed network connection/g, 'соединение уже закрыто'],
  [/operation was canceled|context canceled/g, 'операция отменена'],
  [/connection timed out/g, 'вышло время ожидания'],
];
const WHERE = [
  [/connection upload closed: (?:splice|raw|copy) (?:read|write): /g, 'передача на сервер прервана: '],
  [/connection download closed: (?:splice|raw|copy) (?:read|write): /g, 'получение с сервера прервано: '],
  [/connection upload closed: /g, 'передача на сервер прервана: '],
  [/connection download closed: /g, 'получение с сервера прервано: '],
];

const dur = (s) => s.replace(/(?:(\d+)h)?(?:(\d+)m)?(?:(\d+(?:\.\d+)?)s)?/, (m, h, mi, se) => {
  if (!m) return m;
  return [h && h + ' ч', mi && mi + ' мин', se && Math.round(se) + ' с'].filter(Boolean).join(' ');
});

export function coreText(text) {
  if (lang() !== 'ru' || typeof text !== 'string') return text;
  let t = text;
  // «[881375770 25m37s] …» — номер соединения и сколько оно жило
  t = t.replace(/^\[(\d+) ([0-9hms.]+)\] /, (m, id, d) => 'Соединение ' + id + ' (жило ' + dur(d) + '): ');
  t = t.replace(/(^|: )connection: /, '$1'); // служебный префикс ядра
  for (const [re, to] of WHERE) t = t.replace(re, to);
  for (const [re, to] of ERR) t = t.replace(re, to);
  return t;
}
