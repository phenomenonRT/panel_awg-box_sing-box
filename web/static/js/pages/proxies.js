import { apd, h, clear, pageHead, badge, note, field, fgrid, txt, num, sel, chk, confirmBox } from '../ui.js';
import * as st from '../state.js';

const S = st.S;

export default async function (root) {
  const s = S.settings;
  const list = h('div');
  const nextPort = () => {
    const used = new Set([s.inbounds.mixed_port, s.inbounds.redir_port, s.inbounds.tproxy_port, ...s.proxies.map((p) => p.port)]);
    let port = 1080;
    while (used.has(port)) port++;
    return port;
  };
  const nextName = () => {
    let i = 1;
    while (s.proxies.some((p) => p.name === 'Прокси ' + i)) i++;
    return 'Прокси ' + i;
  };
  const add = () => { s.proxies.push({ name: nextName(), type: 'mixed', port: nextPort(), lan: true, username: '', password: '', outbound: '' }); st.touch(); draw(); };

  function password(p) {
    const input = txt(p, 'password', { type: 'password' });
    const eye = h('button', { class: 'btn sm', type: 'button', onclick: () => { input.type = input.type === 'password' ? 'text' : 'password'; } }, 'Показать');
    return h('div', { class: 'row' }, h('div', { style: 'flex:1' }, input), eye);
  }

  function card(p, i) {
    const outs = [['', 'по общим правилам'], ...s.groups.map((g) => [g.name, st.groupLabel(g.name)]), ...s.nodes.map((n) => [n.name, 'узел: ' + n.name]), ['direct', 'direct — напрямую'], ['block', 'block — запретить']];
    const open = h('div');
    const warn = () => clear(open).append(!p.disabled && p.lan && !p.username && !p.password
      ? note('warn', 'Без пароля этим прокси сможет пользоваться любой, кто достучится до порта. Задайте логин и пароль.') : '');
    const el = h('div', { class: 'card', oninput: warn, onchange: warn },
      h('div', { class: 'row', style: 'margin-bottom:8px;flex-wrap:wrap' },
        h('div', { style: 'flex:1;min-width:160px' }, txt(p, 'name', { ph: 'Название' })),
        p.disabled ? badge('выключен', 'warn') : null,
        h('button', { class: 'btn sm', onclick: () => { p.disabled = !p.disabled; st.touch(); draw(); } }, p.disabled ? 'Включить' : 'Выключить'),
        h('button', { class: 'btn sm danger', onclick: async () => {
          if (!(await confirmBox('Удалить прокси «' + p.name + '»?'))) return;
          s.proxies.splice(i, 1); st.touch(); draw();
        } }, 'Удалить')),
      fgrid(
        field('Тип', sel(p, 'type', [['mixed', 'SOCKS5 + HTTP на одном порту'], ['socks', 'только SOCKS'], ['http', 'только HTTP']])),
        field('Порт', num(p, 'port', { min: 1, max: 65535 })),
        field('Выход', sel(p, 'outbound', outs), 'Куда направлять трафик этого прокси. «По общим правилам» — как у остальных подключений.'),
        field('Логин', txt(p, 'username'), 'Логин и пароль заполняются вместе. Пустые — вход без пароля.'),
        field('Пароль', password(p))),
      chk(p, 'lan', 'Доступен из сети', 'Выключено — прокси доступен только самому роутеру (127.0.0.1).'),
      open);
    warn();
    return el;
  }

  function draw() {
    clear(list);
    if (!s.proxies.length) list.append(note('info', 'Дополнительных прокси пока нет.'));
    s.proxies.forEach((p, i) => list.append(card(p, i)));
    list.append(h('div', { class: 'row', style: 'margin:12px 0' }, h('button', { class: 'btn', onclick: add }, '+ Добавить прокси')));
  }

  apd(root, pageHead('Прокси', 'Свои SOCKS5 и HTTP прокси на роутере: у каждого порт, пароль и выход.'),
    s.inbounds.mixed_port ? h('p', { class: 'small mute' }, 'Основной порт ядра ' + s.inbounds.mixed_port + ' настраивается в разделе «Входящие, TUN, сеть» и здесь не показан.') : null,
    list);
  draw();
}
