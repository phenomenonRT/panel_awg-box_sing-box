// Глобальное состояние: редактируемые настройки, статус, список замечаний.
import { get, put, post } from './api.js';

export const S = { settings: null, saved: '', system: null, status: null, session: null, issues: [], needApply: false, busy: false };
const subs = new Set();
export const subscribe = (f) => { subs.add(f); return () => subs.delete(f); };
export const emit = () => subs.forEach((f) => f());
export const touch = emit;
export const isDirty = () => !!S.settings && JSON.stringify(S.settings) !== S.saved;

export function normalize(s) {
  const arr = (o, k) => { if (!Array.isArray(o[k])) o[k] = []; };
  for (const k of ['general', 'inbounds', 'tun', 'dns', 'firewall', 'download', 'update', 'recovery']) if (!s[k] || typeof s[k] !== 'object') s[k] = {};
  for (const k of ['nodes', 'subscriptions', 'groups', 'rule_sets', 'rules', 'ifaces', 'proxies']) arr(s, k);
  s.subscriptions = s.subscriptions.filter((sub) => sub && typeof sub === 'object' && !Array.isArray(sub));
  for (const sub of s.subscriptions) arr(sub, 'nodes');
  arr(s.dns, 'rules'); arr(s.dns, 'hosts'); arr(s.dns, 'listen_ifaces'); arr(s.tun, 'exclude_cidr'); arr(s.download, 'mirrors');
  if (s.download.mirror) { // старое поле «одно зеркало» переезжает в список
    const m = String(s.download.mirror).trim();
    if (m && !s.download.mirrors.some((x) => x.toLowerCase() === m.toLowerCase())) s.download.mirrors.unshift(m);
  }
  delete s.download.mirror;
  for (const k of ['lan_ifaces', 'include', 'exclude', 'bypass_dst']) arr(s.firewall, k);
  if (s.core !== 'amnezia') s.core = 'amnezia';
  if (!s.final) s.final = 'direct';
  for (const g of s.groups) arr(g, 'members');
  for (const f of s.ifaces) arr(f, 'sources');
  return s;
}
// Заполняет пропущенные поля значениями по умолчанию (для импорта файла).
export function fill(t, d) {
  for (const k of Object.keys(d)) {
    if (t[k] === undefined || t[k] === null) t[k] = d[k];
    else if (d[k] && typeof d[k] === 'object' && !Array.isArray(d[k]) && typeof t[k] === 'object') fill(t[k], d[k]);
  }
  return t;
}

export async function loadSettings() {
  const r = await get('api/settings');
  S.settings = normalize((r && r.settings) || r);
  S.saved = JSON.stringify(S.settings);
  emit();
}
export async function loadSystem() { S.system = await get('api/system'); emit(); return S.system; }
export async function loadStatus() { S.status = await get('api/status'); emit(); return S.status; }
export const CORE_NAME = { amnezia: 'amnezia-box' };
export const coreName = (c) => CORE_NAME[c] || c || '';
// sing-box и его форк amnezia-box читают один и тот же формат конфига.
export const isSb = (c) => c === 'singbox' || c === 'amnezia';
export const isRunning = () => !!S.status && (S.status.state === 'running' || S.status.state === 'starting');

export async function validate() {
  const r = await post('api/validate', S.settings);
  S.issues = (r && r.issues) || [];
  emit();
  return S.issues;
}
export const hasErrors = () => S.issues.some((i) => i.level === 'error');

// Подписки в ОЗУ ведёт сервер: он сам скачивает их при запуске и по расписанию, а правки страницы к их узлам не
// применяются. Поэтому после сохранения и после обновления берём у него актуальные узлы, группу и связи. Это не правка:
// если до этого настройки были сохранены, они такими и остаются.
export async function syncRam() {
  const mine = (S.settings && S.settings.subscriptions || []).filter((x) => x.ram);
  if (!mine.length) return;
  const clean = JSON.stringify(S.settings) === S.saved;
  const r = await get('api/settings');
  const srv = normalize((r && r.settings) || r);
  const s = S.settings;
  for (const sub of mine) {
    const from = (srv.subscriptions || []).find((x) => x.url === sub.url && x.ram);
    if (!from) continue;
    const old = new Set([...(sub.nodes || []), ...(from.nodes || [])].map((x) => x.node_name));
    const fresh = new Map((srv.nodes || []).filter((n) => (from.nodes || []).some((x) => x.node_name === n.name)).map((n) => [n.name, n]));
    s.nodes = [...s.nodes.filter((n) => !old.has(n.name)), ...(from.nodes || []).map((x) => fresh.get(x.node_name)).filter(Boolean)];
    sub.nodes = from.nodes || [];
    const g = s.groups.find((x) => x.name === sub.group);
    if (g) {
      const gs = (srv.groups || []).find((x) => x.name === sub.group);
      const names = new Set(sub.nodes.map((x) => x.node_name));
      g.members = [...g.members.filter((m) => !old.has(m) || names.has(m)), ...(gs ? gs.members : []).filter((m) => names.has(m) && !g.members.includes(m))];
      if (g.default && !g.members.includes(g.default)) g.default = g.members[0] || '';
    }
  }
  if (clean) S.saved = JSON.stringify(S.settings);
  emit();
}

// Возвращает {saved, applied}. Бросает исключение при ошибке сети/сервера.
export async function save(apply) {
  S.busy = true; emit();
  try {
    pruneRefs();
    await fixDnsListen();
    await validate();
    const r = await put('api/settings', S.settings);
    if (r && r.issues && r.issues.length) S.issues = r.issues;
    S.saved = JSON.stringify(S.settings);
    await syncRam().catch(() => {});
    S.needApply = true;
    let applied = false;
    if (apply && !hasErrors()) {
      await loadStatus().catch(() => {});
      await post(isRunning() ? 'api/service/restart' : 'api/service/start');
      S.needApply = false; applied = true;
      await loadStatus().catch(() => {});
    }
    return { saved: true, applied };
  } finally { S.busy = false; emit(); }
}
export function revert() {
  S.settings = normalize(JSON.parse(S.saved));
  S.issues = [];
  emit();
}

// Подписка — группа, которую панель ведёт сама: в ней все узлы подписки.
export const subscriptionOf = (groupName) => ((S.settings && S.settings.subscriptions) || []).find((x) => x.group === groupName) || null;
export const groupLabel = (name) => (subscriptionOf(name) ? 'подписка: ' : 'группа: ') + name;

// Все возможные исходящие: [значение, подпись]
export function outbounds(opts = {}) {
  const s = S.settings;
  const out = [];
  for (const g of s.groups) out.push([g.name, groupLabel(g.name)]);
  for (const n of s.nodes) out.push([n.name, 'узел: ' + n.name]);
  out.push(['direct', 'direct — напрямую'], ['block', 'block — блокировать']);
  return opts.noGroups ? out.filter((x) => !x[1].startsWith('группа') && !x[1].startsWith('подписка')) : out;
}
export const nodeNames = () => S.settings.nodes.map((n) => n.name);

// Переименование узла/группы с обновлением всех ссылок.
export function renameRef(oldN, newN) {
  if (!oldN || oldN === newN) return;
  const s = S.settings;
  for (const x of s.subscriptions || []) if (x.group === oldN) x.group = newN;
  for (const g of s.groups) {
    g.members = g.members.map((m) => (m === oldN ? newN : m));
    if (g.default === oldN) g.default = newN;
  }
  for (const n of s.nodes) if (n.detour === oldN) n.detour = newN;
  for (const r of s.rules) if (r.outbound === oldN) r.outbound = newN;
  if (s.final === oldN) s.final = newN;
  if (s.general.update_via === oldN) s.general.update_via = newN;
  if (s.dns.remote_detour === oldN) s.dns.remote_detour = newN;
  if (s.dns.local_detour === oldN) s.dns.local_detour = newN;
  for (const f of s.ifaces || []) if (f.outbound === oldN) f.outbound = newN;
  for (const p of s.proxies || []) if (p.outbound === oldN) p.outbound = newN;
  for (const sub of s.subscriptions || []) for (const n of sub.nodes || []) if (n.node_name === oldN) n.node_name = newN;
}
// Перехват DNS брандмауэром не работает при слушателе на 127.0.0.1: переносим его на адрес роутера в LAN.
export async function fixDnsListen() {
  const s = S.settings;
  if (!s || !s.firewall.dns_redirect || !s.dns.enabled || (s.dns.listen_ifaces || []).length) return false;
  const cur = String(s.dns.listen || '');
  if (cur && !/^(127\.|localhost|\[?::1)/.test(cur)) return false;
  const lan = s.firewall.lan_ifaces[0] || (S.system && S.system.platform && S.system.platform.lan_iface) || 'br-lan';
  let ip = '';
  try {
    const ifs = await get('api/interfaces');
    const i = (ifs || []).find((x) => x.name === lan);
    ip = ((i && i.addrs) || []).map((x) => String(x).split('/')[0]).find((x) => /^\d+\.\d+\.\d+\.\d+$/.test(x)) || '';
  } catch (e) { /* возьмём 0.0.0.0 */ }
  const port = cur.split(':').pop() || '1053';
  s.dns.listen = (ip || '0.0.0.0') + ':' + (/^\d+$/.test(port) ? port : '1053');
  window.dispatchEvent(new CustomEvent('cp-fixed', { detail: ['DNS-слушатель перенесён на ' + s.dns.listen + ' (нужно для перехвата DNS)'] }));
  return true;
}

// Убирает ссылки на несуществующие узлы и группы (после удаления или замены узлов).
// Битые ссылки заменяются на direct, группы теряют лишних участников. Возвращает список правок.
export function pruneRefs() {
  const s = S.settings, out = [];
  const have = new Set(['direct', 'block']);
  const haveNodes = new Set();
  for (const n of s.nodes) { have.add(n.name); haveNodes.add(n.name); }
  for (const g of s.groups) have.add(g.name);
  for (const g of s.groups) {
    const keep = g.members.filter((m) => have.has(m));
    if (keep.length !== g.members.length) { out.push('группа «' + g.name + '»: убраны несуществующие участники'); g.members = keep; }
    if (g.default && !g.members.includes(g.default)) { out.push('группа «' + g.name + '»: выбран участник по умолчанию отсутствует'); g.default = g.members[0] || ''; }
  }
  for (const p of s.proxies || []) if (p.outbound && !have.has(p.outbound)) { out.push('прокси «' + p.name + '»: сброшен выход'); p.outbound = ''; }
  for (const n of s.nodes) if (n.detour && !have.has(n.detour)) { out.push('узел «' + n.name + '»: сброшена цепочка'); n.detour = ''; }
  if (!have.has(s.final)) { out.push('исходящий по умолчанию «' + s.final + '» → direct'); s.final = 'direct'; }
  s.rules.forEach((r, i) => { if (r.outbound && !have.has(r.outbound)) { out.push('правило №' + (i + 1) + ': «' + r.outbound + '» → direct'); r.outbound = 'direct'; } });
  if (s.general.update_via && !have.has(s.general.update_via)) { out.push('загрузка наборов правил: сброшен прокси'); s.general.update_via = ''; }
  if (s.dns.remote_detour && !have.has(s.dns.remote_detour)) { out.push('DNS remote: сброшен «Remote через»'); s.dns.remote_detour = ''; }
  for (const sub of s.subscriptions || []) {
    const previous = Array.isArray(sub.nodes) ? sub.nodes : [];
    const refs = previous.filter((n) => n && haveNodes.has(n.node_name));
    if (refs.length !== previous.length || !Array.isArray(sub.nodes)) {
      out.push('подписка: убраны ссылки на удалённые узлы');
      sub.nodes = refs;
    }
  }
  if (out.length) window.dispatchEvent(new CustomEvent('cp-fixed', { detail: out }));
  return out;
}
export function uniqueName(name, taken) {
  if (!taken.has(name)) return name;
  let i = 2;
  while (taken.has(name + ' ' + i)) i++;
  return name + ' ' + i;
}
