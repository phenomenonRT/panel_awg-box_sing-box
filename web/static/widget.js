(function () {
  var app = document.getElementById('app');
  var key = '';
  function readKey() {
    try {
      var m = /(?:^|[#&])key=([^&]+)/.exec(location.hash);
      if (m) { key = decodeURIComponent(m[1]); localStorage.setItem('cp_key', key); history.replaceState(null, '', location.pathname); }
      else if (!key) key = localStorage.getItem('cp_key') || '';
    } catch (e) { /* хранилище недоступно */ }
  }
  readKey();
  window.addEventListener('hashchange', function () { readKey(); load(); });
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function askKey(msg) {
    app.replaceChildren();
    var c = el('div', 'card');
    c.append(el('div', 'big', 'Нужен ключ'), el('p', 'mute', msg || 'Создайте ключ на странице «Статистика» в панели и вставьте его сюда.'));
    var i = el('input'); i.placeholder = 'Ключ'; i.autocomplete = 'off';
    var b = el('button', '', 'Сохранить');
    b.onclick = function () { key = i.value.trim(); try { localStorage.setItem('cp_key', key); } catch (e) {} load(); };
    c.append(i, b); app.append(c);
  }
  var STATUS = { down: 'не отвечает', no_data: 'пинг есть, данных нет', unstable: 'нестабилен' };
  function draw(d) {
    app.replaceChildren();
    var c = el('div', 'card ' + d.level);
    c.append(el('div', 'big', d.headline));
    var k = el('div', 'k');
    [[d.summary.down, 'не отвечают'], [d.summary.no_data, 'без данных'], [d.summary.switches, 'переключений за 24 ч']].forEach(function (p) {
      var x = el('div'); x.append(el('b', '', String(p[0])), el('span', '', p[1])); k.append(x);
    });
    c.append(k);
    c.append(el('div', 'mute', 'Скорость сейчас: ↓ ' + d.down_mbit + ' · ↑ ' + d.up_mbit + ' Мбит/с'));
    app.append(c);
    if (d.problems.length) {
      var p = el('div', 'card'); p.append(el('div', 'mute', 'Проблемные узлы'));
      d.problems.forEach(function (n) { var r = el('div', 'row'); r.append(el('b', '', n.name + ' (' + n.protocol + ')'), el('span', 'mute', n.detail)); p.append(r); });
      app.append(p);
    }
    if (d.groups.length) {
      var g = el('div', 'card'); g.append(el('div', 'mute', 'Группы'));
      d.groups.forEach(function (x) { var r = el('div', 'row'); r.append(el('b', '', x.name), el('span', '', (x.current || '—') + ' · ' + x.switches_24h + ' пер.')); g.append(r); });
      app.append(g);
    }
    app.append(el('div', 'mute', 'Обновлено ' + new Date(d.updated_at).toLocaleTimeString()));
  }
  function load() {
    if (!key) return askKey();
    fetch('api/widget', { headers: { Authorization: 'Bearer ' + key }, cache: 'no-store' }).then(function (r) {
      if (r.status === 401) { askKey('Ключ не подошёл или отозван. Создайте новый на странице «Статистика».'); return null; }
      return r.json();
    }).then(function (d) { if (d) draw(d); }).catch(function () {
      if (!app.firstChild || !app.firstChild.className.includes('card')) app.replaceChildren(el('div', 'card mute', 'Нет связи с роутером'));
    });
  }
  load(); setInterval(load, 30000);
})();
