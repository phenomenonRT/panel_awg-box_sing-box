// Личная настройка этого браузера: показывать ли названия категорий в боковом меню.
// Хранится в браузере, на роутер не отправляется и «Сохранить» не требует.
const KEY = 'cp-nav-heads';

export function navHeads() {
  try { return localStorage.getItem(KEY) !== '0'; } catch (e) { return true; }
}

export function applyNavHeads() {
  document.body.classList.toggle('nohead', !navHeads());
}

export function setNavHeads(on) {
  try { on ? localStorage.removeItem(KEY) : localStorage.setItem(KEY, '0'); } catch (e) { /* хранилище недоступно */ }
  applyNavHeads();
}
