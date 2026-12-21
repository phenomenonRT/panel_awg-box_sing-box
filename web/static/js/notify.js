// Колокольчик в шапке: последние ошибки панели и ядра.
import { coreText } from './coretext.js';
import { h, clear, toast, toastErr } from './ui.js';
import { get, post } from './api.js';

const KEY = 'cp-alerts-seen';
const SVG = '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 8-3 8h18s-3-1-3-8M10 20a2.2 2.2 0 0 0 4 0"/></svg>';

let seen = 0;
try { seen = Number(localStorage.getItem(KEY)) || 0; } catch (e) { /* хранилище недоступно */ }

export function bell() {
  let items = [];
  let popped = null; // номер последней показанной всплывашкой; null — список ещё не загружался
  const icon = h('span', { class: 'bell-i' });
  icon.innerHTML = SVG;
  const count = h('span', { class: 'bell-n', hidden: true });
  const btn = h('button', { type: 'button', class: 'btn sm ghost bell', title: 'Уведомления', 'aria-label': 'Уведомления', 'aria-expanded': 'false' }, icon, count);
  const panel = h('div', { class: 'notif', hidden: true, role: 'dialog', 'aria-label': 'Уведомления' });
  const el = h('div', btn, panel);

  const paintCount = () => {
    const n = items.filter((a) => a.id > seen).length;
    count.hidden = !n;
    count.textContent = String(n);
  };
  const markSeen = () => {
    for (const a of items) seen = Math.max(seen, a.id);
    try { localStorage.setItem(KEY, String(seen)); } catch (e) { /* ignore */ }
    paintCount();
  };
  const draw = () => {
    clear(panel).append(
      h('div', { class: 'row notif-head' }, h('b', { class: 'grow' }, 'Уведомления'),
        items.length ? h('button', { type: 'button', class: 'btn sm', onclick: async () => {
          try { await post('api/notifications/clear'); items = []; draw(); paintCount(); } catch (e) { toastErr(e); }
        } }, 'Очистить') : null),
      ...(items.length ? items.map((a) => h('div', { class: 'notif-item' },
        h('div', { class: 'small mute' }, new Date(a.time).toLocaleString(), ' · ', a.source === 'core' ? 'ядро' : 'панель',
          a.count > 1 ? h('span', { class: 'badge err' }, '×' + a.count) : null),
        h('div', { class: 'notif-text' }, coreText(a.text)))) : [h('p', { class: 'small mute' }, 'Ошибок нет.')]),
      h('a', { class: 'small', href: '#/logs', onclick: () => open(false) }, 'Открыть весь журнал'));
  };
  const open = (v) => {
    panel.hidden = !v;
    btn.setAttribute('aria-expanded', String(v));
    if (v) { draw(); markSeen(); }
  };
  btn.onclick = () => open(panel.hidden);

  const outside = (e) => { if (!panel.hidden && !e.composedPath().includes(el)) open(false); };
  const esc = (e) => { if (e.key === 'Escape') open(false); };
  document.addEventListener('click', outside);
  document.addEventListener('keydown', esc);

  const refresh = async () => {
    let r;
    try { r = await get('api/notifications'); } catch (e) { return; } // панель недоступна — оставляем прежнее
    const next = r.items || [];
    const changed = JSON.stringify(next) !== JSON.stringify(items);
    items = next;
    // новые ошибки всплывают на 10 с; то, что накопилось до открытия страницы, только считается на колокольчике
    const fresh = popped === null ? [] : next.filter((a) => a.first > popped);
    popped = next.reduce((m, a) => Math.max(m, a.first), popped || 0);
    if (fresh.length && panel.hidden) toast(fresh.length > 1 ? fresh[0].text + ' (+' + (fresh.length - 1) + ')' : fresh[0].text, 'err');
    if (!panel.hidden && changed) { draw(); markSeen(); } else paintCount();
  };
  const destroy = () => { document.removeEventListener('click', outside); document.removeEventListener('keydown', esc); };
  return { el, refresh, destroy };
}
