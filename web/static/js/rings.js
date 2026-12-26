// Круглая визуализация: единственный вид графиков в интерфейсе.
// Кольцевая и круговая диаграммы с подсказками и фильтром по сегменту, компактный индикатор процентов.
// Подписи вставляются как текст (textContent), поэтому имена хостов и узлов безопасны.
const NS = 'http://www.w3.org/2000/svg';
export const COLORS = ['var(--lv1)', 'var(--lv2)', 'var(--lv3)', 'var(--lv4)', 'var(--lv5)'];
const REST = 'var(--mute)';

function svgEl(name, attrs) {
  const e = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
  return e;
}

// Раскладывает группы [{key,n,...}] на первые max-1 и «Остальные».
export function topParts(list, max = 5, rest = 'Остальные') {
  const top = list.slice(0, max);
  const tail = list.slice(max);
  const parts = top.map((g, i) => ({ ...g, color: COLORS[i] }));
  if (tail.length) parts.push({ key: null, label: rest, n: tail.reduce((a, g) => a + g.n, 0), up: tail.reduce((a, g) => a + (g.up || 0), 0), down: tail.reduce((a, g) => a + (g.down || 0), 0), color: REST, rest: true });
  return parts;
}

// parts: [{key,label,value,color,tip,rest}]; opts: {size, pie, center:{main,sub}, onPick, active, name, gap}
export function ring(parts, opts = {}) {
  const size = opts.size || 96;
  const total = parts.reduce((a, p) => a + p.value, 0);
  const pie = !!opts.pie;
  const R = pie ? 25 : 36, W = pie ? 50 : 14, C = 2 * Math.PI * R;
  const wrap = document.createElement('div');
  wrap.className = 'rg' + (pie ? ' pie' : '');
  wrap.style.width = wrap.style.height = size + 'px';
  const svg = svgEl('svg', { viewBox: '0 0 100 100', width: size, height: size, role: 'group', 'aria-label': opts.name || 'Диаграмма' });
  if (!pie) svg.append(svgEl('circle', { cx: 50, cy: 50, r: R, fill: 'none', stroke: 'var(--line)', 'stroke-width': W }));
  let off = 0;
  for (const p of parts) {
    if (!(p.value > 0) || !total) continue;
    const len = (p.value / total) * C, seen = Math.max(0, len - (opts.gap || 0));
    const c = svgEl('circle', { cx: 50, cy: 50, r: R, fill: 'none', stroke: p.color, 'stroke-width': W, 'stroke-dasharray': seen.toFixed(2) + ' ' + (C - seen).toFixed(2), 'stroke-dashoffset': (-off).toFixed(2), transform: 'rotate(-90 50 50)', class: 'rg-seg' + (opts.active != null && opts.active !== p.key ? ' dim' : '') });
    const tip = svgEl('title');
    tip.textContent = p.tip || (p.label + ': ' + p.value);
    c.append(tip);
    if (opts.onPick && !p.rest) {
      c.classList.add('pick');
      c.setAttribute('tabindex', '0'); c.setAttribute('role', 'button'); c.setAttribute('aria-label', p.tip || p.label);
      c.addEventListener('click', () => opts.onPick(p.key));
      c.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); opts.onPick(p.key); } });
    }
    svg.append(c);
    off += len;
  }
  wrap.append(svg);
  if (!pie && opts.center) {
    const m = document.createElement('div'); m.className = 'rg-c';
    const b = document.createElement('b'); b.textContent = opts.center.main;
    m.append(b);
    if (opts.center.sub) { const s = document.createElement('span'); s.textContent = opts.center.sub; m.append(s); }
    wrap.append(m);
  }
  return wrap;
}

// Компактный круговой индикатор процентов (вместо полосы прогресса).
export function pctRing(pct, opts = {}) {
  const size = opts.size || 44;
  const v = Math.max(0, Math.min(100, Number(pct) || 0));
  const tone = opts.tone || (v >= 90 ? 'var(--err)' : v >= 75 ? 'var(--warn)' : 'var(--accent)');
  const R = 40, C = 2 * Math.PI * R;
  const wrap = document.createElement('div');
  wrap.className = 'rg rg-pct';
  wrap.style.width = wrap.style.height = size + 'px';
  const svg = svgEl('svg', { viewBox: '0 0 100 100', width: size, height: size, role: 'img', 'aria-label': (opts.label || 'Заполнено') + ': ' + Math.round(v) + '%' });
  svg.append(svgEl('circle', { cx: 50, cy: 50, r: R, fill: 'none', stroke: 'var(--line)', 'stroke-width': 11 }));
  const arc = svgEl('circle', { cx: 50, cy: 50, r: R, fill: 'none', stroke: tone, 'stroke-width': 11, 'stroke-linecap': 'round', 'stroke-dasharray': ((v / 100) * C).toFixed(2) + ' ' + C.toFixed(2), transform: 'rotate(-90 50 50)' });
  const tip = svgEl('title'); tip.textContent = (opts.label || 'Заполнено') + ': ' + (v > 0 && v < 1 ? '<1' : Math.round(v)) + '%';
  arc.append(tip);
  svg.append(arc);
  const c = document.createElement('div'); c.className = 'rg-c';
  const b = document.createElement('b'); b.textContent = (v > 0 && v < 1 ? '<1' : Math.round(v)) + '%';
  c.append(b);
  wrap.append(svg, c);
  return wrap;
}
