import { apd, h, pageHead, field, pw, note, toast, toastErr, txt, confirmBox, chk, clear, help, progressLine } from '../ui.js';
import { get, post } from '../api.js';
import * as st from '../state.js';
import { navHeads, setNavHeads } from '../navpref.js';

// внешняя ссылка: в новой вкладке, без передачи адреса панели
const ext = (href, text) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text);

export default async function (root) {
  const S = st.S;
  const a = { password: '' };
  const l = { listen: (S.system && S.system.listen) || '' };
  const msg = h('div');
  const show = (n) => msg.replaceChildren(n || '');
  const authCard = () => {
    const on = !!(S.session && S.session.auth_enabled);
    const toggle = async (enabled) => {
      show('');
      try {
        const r = await post('api/auth', { enabled, password: a.password });
        S.session = Object.assign({}, S.session, { auth_enabled: r.auth_enabled });
        toast(enabled ? 'Вход по паролю root включён' : 'Вход выключен', 'ok');
        a.password = ''; location.reload();
      } catch (x) { show(note('err', x.message)); }
    };
    return on
      ? h('div', { class: 'card' }, h('h2', 'Вход в панель'), msg,
        S.session && S.session.no_password
          ? note('warn', 'Вход включён, но у root в системе нет пароля: войти можно пустым полем, только из локальной сети. Задайте пароль по SSH командой passwd, и панель начнёт его спрашивать.')
          : note('ok', 'Вход включён: нужен пароль root (как для SSH).'),
        h('button', { class: 'btn', onclick: async () => { if (await confirmBox('Выключить вход? Панель станет доступна без пароля устройствам локальной сети.', 'Выключить')) toggle(false); } }, 'Выключить вход'))
      : h('form', { class: 'card', onsubmit: (e) => { e.preventDefault(); toggle(true); } }, h('h2', 'Вход в панель'), msg,
        note('', 'Сейчас панель открывается без пароля, но только из локальной сети. Чтобы включить вход, подтвердите пароль root — тот же, что у вас для SSH.'),
        S.session && S.session.no_password ? note('warn', 'У root в системе нет пароля: оставьте поле пустым. Вход будет выглядеть как обычный, но пустым полем, и только из локальной сети. Надёжнее задать пароль по SSH командой passwd.') : null,
        field('Пароль root', pw(a, 'password'), 'Если пароль root не задан, оставьте поле пустым (надёжнее задать его по SSH командой passwd). Забыли пароль — по SSH: corepanel auth off.'),
        h('button', { class: 'btn primary', type: 'submit' }, 'Включить вход'));
  };
  // ---- обновление панели ----
  const updBox = h('div', { class: 'card' });
  let alive = true, updT = 0, applying = false, switching = false;
  const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleString('ru-RU') : 'ещё не проверялось');
  const mb = (n) => (n / 1048576).toFixed(1);
  async function switchChannel(target) {
    switching = true;
    drawUpd(S.update || {});
    try {
      const checked = await post('api/update/channel', { channel: target });
      if (!alive) return;
      drawUpd(checked);
      if (!checked.available || !checked.can_apply) {
        if (!checked.reason) toast('В выбранном канале нет версии для установки', '');
        return;
      }
      const targetName = target === 'dev' ? 'dev-версию' : 'стабильную версию';
      if (!(await confirmBox('Перейти на ' + targetName + ' v' + checked.latest + '? Панель установит версию и перезапустится.', 'Перейти'))) return;
      applying = true;
      drawUpd(checked);
      drawUpd(await post('api/update/apply', { target_channel: target, latest: checked.latest }));
      watch(checked.current);
    } catch (x) {
      applying = false;
      toastErr(x);
    } finally {
      switching = false;
      if (alive) drawUpd(S.update || {});
    }
  }
  function drawUpd(u) {
    S.update = u;
    clear(updBox);
    const j = u.job || {};
    const busy = !!j.running || applying || switching;
    apd(updBox, h('h2', 'Обновление'),
      h('dl', { class: 'kv' }, h('dt', 'Установлена'), h('dd', 'v' + String(u.current || '—').replace(/^v/, '')),
        h('dt', 'Канал'), h('dd', u.channel === 'dev' ? h('span', { class: 'badge warn' }, 'dev — предварительные релизы') : 'стабильные релизы'),
        h('dt', 'Последняя версия'), h('dd', u.latest ? 'v' + u.latest : '—'),
        h('dt', 'Проверено'), h('dd', fmtTime(u.checked_at))),
      u.available ? note('ok', 'Доступна новая версия v' + u.latest + '.') : (u.latest ? note('', 'Установлена последняя версия.') : null),
      u.target_channel && u.target_channel !== u.channel ? note('', 'Проверен канал: ' + (u.target_channel === 'dev' ? 'dev' : 'стабильные релизы') + '.') : null,
      u.reason ? note(u.available ? 'warn' : 'err', u.reason) : null,
      j.error ? note('err', j.error) : null,
      h('div', { class: 'row', style: 'flex-wrap:wrap;gap:8px;margin:10px 0' },
        h('button', { class: 'btn', disabled: busy, onclick: async () => {
          try { drawUpd(await post('api/update/check')); } catch (x) { toastErr(x); }
        } }, 'Проверить обновления'),
        h('button', { class: 'btn', disabled: busy, onclick: () => switchChannel(u.channel === 'dev' ? 'release' : 'dev') },
          u.channel === 'dev' ? 'Перейти на стабильную версию' : 'Перейти на dev'),
        u.available && u.can_apply ? h('button', { class: 'btn primary', disabled: busy, onclick: async () => {
          const switchingBuild = u.target_channel && u.target_channel !== u.channel;
          const targetName = u.target_channel === 'dev' ? 'dev-версию' : 'стабильную версию';
          if (!(await confirmBox((switchingBuild ? 'Перейти на ' + targetName : 'Обновить панель') + ' v' + u.latest + '? Панель установит версию и перезапустится.', switchingBuild ? 'Перейти' : 'Обновить'))) return;
          try {
            applying = true;
            drawUpd(await post('api/update/apply', { target_channel: u.target_channel || u.channel, latest: u.latest }));
            watch(u.current);
          } catch (x) { applying = false; toastErr(x); }
        } }, u.target_channel && u.target_channel !== u.channel ? 'Установить ' + (u.target_channel === 'dev' ? 'dev-' : 'стабильную ') + 'версию v' + u.latest : 'Обновить до v' + u.latest) : null,
        u.page_url ? h('a', { class: 'btn ghost', href: u.page_url, target: '_blank', rel: 'noopener noreferrer' }, 'Что нового') : null),
      chk(S.settings.update, 'auto', 'Автообновление', 'Раз в несколько часов панель проверяет релизы на GitHub и сама ставит новую версию (ядро при этом ненадолго перезапускается). По умолчанию выключено. Сохраните настройки, чтобы изменение вступило в силу.'),
      j.running && j.done ? h('div', { style: 'margin-top:10px' },
        h('div', { class: 'row small', style: 'margin-bottom:6px' }, h('span', { class: 'spin' }),
          h('span', 'Скачано ' + mb(j.done) + (j.total ? ' из ' + mb(j.total) : '') + ' МБ'), h('span', { class: 'grow' }),
          j.total ? h('span', Math.round(j.done / j.total * 100) + '%') : null),
        j.total ? progressLine(j.done / j.total * 100, 'Скачано') : null) : null,
      (j.running || (j.output && j.output.length)) ? h('pre', { class: 'mono', style: 'max-height:200px;overflow:auto;white-space:pre-wrap;margin-top:10px' }, (j.output || []).join('\n')) : null);
  }
  // после замены файла панель перезапускается: ждём, пока она снова ответит с новой версией
  function watch(prevVersion) {
    clearTimeout(updT);
    const tick = async () => {
      if (!alive) return;
      try {
        const u = await get('api/update');
        if (u.current && u.current !== prevVersion) { toast('Панель обновлена до v' + u.current, 'ok'); setTimeout(() => location.reload(), 600); return; }
        if (u.job && u.job.finished && u.job.error) { applying = false; drawUpd(u); return; }
        drawUpd(u);
      } catch (x) { /* панель перезапускается */ }
      updT = setTimeout(tick, 700);
    };
    updT = setTimeout(tick, 700);
  }
  get('api/update').then(async (u) => {
    if (!alive) return;
    drawUpd(u);
    if (u.job && u.job.running) { applying = true; watch(u.current); } // загрузка уже идёт (например, автообновление)
    if (!u.checked_at && !(u.job && u.job.running)) { const c = await post('api/update/check'); if (alive) drawUpd(c); }
  }).catch(() => {});

  // ---- платформа ----
  const platCard = () => {
    const p = (S.system && S.system.platform) || {};
    // свёрнута по умолчанию; предупреждения платформы остаются на виду
    return h('div', { class: 'card' }, h('details', { class: 'gset fold' }, h('summary', 'Платформа'), h('dl', { class: 'kv' },
      h('dt', 'Система'), h('dd', p.os_name || p.os || '—'),
      h('dt', 'Архитектура'), h('dd', (p.arch || '—') + (p.machine ? ' (' + p.machine + ')' : '')),
      h('dt', 'Память'), h('dd', p.mem_total_mb ? p.mem_total_mb + ' МБ' : '—'),
      h('dt', 'Свободно в ' + (p.bin_dir || 'каталоге ядер')), h('dd', p.bin_free_mb != null ? h('span', { class: p.bin_free_mb < 70 ? 'lowspace' : '', title: p.bin_free_mb < 70 ? 'Мало места: ядру нужно 30–40 МБ. Каталог установки меняется в «Компоненты».' : '' }, p.bin_free_mb + ' МБ') : '—'),
      h('dt', 'LAN-интерфейс'), h('dd', p.lan_iface || '—'),
      h('dt', 'Брандмауэр'), h('dd', p.firewall_backend || '—'))),
    (p.notes && p.notes.length) ? h('div', { style: 'margin-top:10px' }, p.notes.map((n) => note('', n))) : null);
  };
  // ---- перезапуск панели ----
  async function restartPanel(btn) {
    if (!(await confirmBox('Перезапустить панель? Интерфейс будет недоступен несколько секунд. Работающее ядро не останавливается.', 'Перезапустить'))) return;
    const lost = st.isDirty() ? ' Несохранённые изменения будут потеряны.' : '';
    if (!(await confirmBox('Точно перезапустить панель?' + lost, 'Да, перезапустить'))) return;
    btn.disabled = true;
    let boot;
    try { boot = (await post('api/panel/restart')).boot; } catch (x) { btn.disabled = false; toastErr(x); return; }
    toast('Панель перезапускается…', '', 6000);
    const until = Date.now() + 40000;
    const tick = async () => {
      if (!alive) return;
      try {
        if ((await get('api/system')).boot !== boot) { location.reload(); return; }
      } catch (x) { /* панель перезапускается */ }
      if (Date.now() < until) { updT = setTimeout(tick, 1000); return; }
      btn.disabled = false;
      toast('Панель не ответила. Проверьте адрес панели и обновите страницу.', 'err', 10000);
    };
    clearTimeout(updT);
    updT = setTimeout(tick, 1500);
  }

  apd(root, pageHead('Система', 'Параметры самой панели'),
    h('div', { class: 'card' }, h('h2', 'О панели'), h('dl', { class: 'kv' },
      h('dt', 'Версия'), h('dd', (S.system && S.system.panel_version) || '—'), h('dt', 'Вход'), h('dd', S.session && S.session.auth_enabled ? 'по паролю root' : 'без пароля (только из локальной сети)'),
      h('dt', 'Каталог данных'), h('dd', { class: 'mono' }, (S.system && S.system.platform && S.system.platform.data_dir) || '—'),
      h('dt', 'Проект на GitHub'), h('dd', { class: 'links' },
        ext('https://github.com/phenomenonRT/panel_awg-box_sing-box', 'Исходный код и описание'),
        ext('https://github.com/phenomenonRT/panel_awg-box_sing-box/releases', 'Релизы'),
        ext('https://github.com/phenomenonRT/panel_awg-box_sing-box/issues', 'Сообщить о проблеме'))),
      h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'btn danger', onclick: (e) => restartPanel(e.currentTarget) }, 'Перезапустить панель'))),
    platCard(),
    updBox,
    h('div', { class: 'card' }, h('h2', 'Разделы меню'),
      chk(S.settings.general, 'show_proxies', 'Показать настройки прокси', 'Добавляет в боковое меню раздел «Прокси»: свои SOCKS5 и HTTP прокси с паролями. Скрытие раздела уже созданные прокси не выключает.'),
      h('label', { class: 'check' },
        h('input', { type: 'checkbox', checked: navHeads(), onchange: (e) => setNavHeads(e.target.checked) }),
        h('span', 'Показывать названия категорий в меню', help('Подписи «Общее», «Подключения», «Сеть и трафик», «Диагностика», «Управление» над группами пунктов. По умолчанию выключено: группы разделены только линией. Настройка действует в этом браузере и не требует сохранения.')))),
    h('div', { class: 'cols' },
      authCard(),
      h('div', { class: 'card' }, h('h2', 'Адрес панели'),
        field('Слушать на', txt(l, 'listen', { ph: '0.0.0.0:8088' }), 'Адрес и порт веб-интерфейса. 127.0.0.1 — только с самого роутера; 0.0.0.0 — из всей сети. После смены панель перезапустится на новом адресе, а эта страница может перестать открываться.'),
        h('button', { class: 'btn', onclick: async () => {
          if (!l.listen.trim()) return toast('Укажите адрес', 'err');
          if (!(await confirmBox('Сменить адрес панели на ' + l.listen + '? Откройте панель по новому адресу.', 'Сменить', false))) return;
          try { await post('api/panel', { listen: l.listen.trim() }); toast('Адрес сохранён. Откройте панель по новому адресу.', 'ok', 9000); } catch (x) { toastErr(x); }
        } }, 'Применить адрес')),
      !(S.session && S.session.auth_enabled) ? null : h('div', { class: 'card' }, h('h2', 'Сессия'),
        h('button', { class: 'btn danger', onclick: async () => {
          if (st.isDirty() && !(await confirmBox('Есть несохранённые изменения. Выйти без сохранения?', 'Выйти'))) return;
          try { await post('api/logout'); } catch (x) { /* всё равно выходим */ }
          location.hash = ''; location.reload();
        } }, 'Выйти'))));
  return () => { alive = false; clearTimeout(updT); };
}
