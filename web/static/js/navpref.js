// Личная настройка этого браузера: показывать ли названия категорий в боковом меню (по умолчанию скрыты).
// Хранится в браузере, на роутер не отправляется и «Сохранить» не требует.
const KEY = 'cp-nav-heads';

export function navHeads() {
  try { return localStorage.getItem(KEY) === '1'; } catch (e) { return false; }
}

export function applyNavHeads() {
  document.body.classList.toggle('nohead', !navHeads());
}

export function setNavHeads(on) {
  try { on ? localStorage.setItem(KEY, '1') : localStorage.removeItem(KEY); } catch (e) { /* хранилище недоступно */ }
  applyNavHeads();
}
