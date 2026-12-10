// The screen. Anything another person wrote only ever goes through textContent.
import { ApiError, Chat, MAX_TEXT, NAME, cleanPassphrase, loadCrypto, newPassphrase } from './core.js';

const $ = id => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const shown = new Map(); // message id -> its element
let chat = null, current = null, invite = null, phrase, crypt;

const SAY = {
  login: "There's no account with that username and passphrase. Check both. If you're new here, make an account first.",
  busy: 'A lot of accounts were made in the last hour, so new ones are on hold. Try again in an hour.',
  invite: 'This invite link has been used or has expired. If you just made your account with it, sign in instead. Otherwise ask for a new link.',
  taken: 'Someone already has that username. Choose another.',
  name: 'Usernames are 3 to 24 lowercase letters, numbers or hyphens, and start and end with a letter or number.',
  nobody: 'Nobody here has that username. Check the spelling with them.',
  self: "That's you. Add someone else.",
  changed: 'Their keys changed, so this was not sent. Read the warning above.',
  waiting: "There's too much waiting for people who are offline. Try again once they've signed in.",
};
const explain = e => (e instanceof ApiError && SAY[e.message]) || "Couldn't reach the server. Check your connection and try again.";
const problem = (form, text = '') => { form.querySelector('.problem').textContent = text; };
const notice = text => { $('notice').textContent = text; $('notice').hidden = !text; };

// ---- signed out ----
function door(text = '') {
  chat = null; current = null;
  $('app').hidden = true; $('door').hidden = false;
  for (const d of document.querySelectorAll('dialog[open]')) d.close();
  for (const e of shown.values()) e.remove();
  shown.clear();
  for (const id of ['list', 'code']) $(id).replaceChildren();
  for (const id of ['me', 'who', 'phrase', 'copied']) $(id).textContent = '';
  for (const i of document.querySelectorAll('input:not([type=checkbox]), textarea')) i.value = '';
  for (const p of document.querySelectorAll('.problem')) p.textContent = '';
  notice(text);
  document.title = 'Private chat';
  const up = invite !== null;
  if (up) { phrase = newPassphrase(); $('phrase').textContent = phrase; }
  $('signup').hidden = !up; $('signin').hidden = up;
}

async function enter(form, wait, go) {
  const button = form.querySelector('.btn.main'), label = button.textContent;
  problem(form);
  button.disabled = true; button.textContent = wait;
  await new Promise(r => setTimeout(r, 50)); // let the button redraw: working out the key holds the page for a moment
  try {
    crypt ??= await loadCrypto(await (await fetch('/crypto.wasm')).arrayBuffer());
    const next = await Chat.open(crypt, { changed: () => { if (chat === next) draw(); } });
    await go(next);
    chat = next; invite = null; phrase = null;
    for (const t of document.querySelectorAll('[data-shows]')) { t.checked = false; $(t.dataset.shows).type = 'password'; }
    for (const i of document.querySelectorAll('#door input:not([type=checkbox])')) i.value = '';
    $('phrase').textContent = '';
    $('door').hidden = true; $('app').hidden = false;
    $('me').textContent = chat.state.id.user;
    draw();
    $('add-user').focus({ preventScroll: true });
  } catch (e) { if (!(e instanceof ApiError)) console.error(e); problem(form, explain(e)); }
  finally { button.disabled = false; button.textContent = label; }
}
$('signin').addEventListener('submit', e => {
  e.preventDefault();
  const user = $('in-user').value.trim().toLowerCase();
  if (!NAME.test(user)) return problem(e.target, SAY.login);
  enter(e.target, 'Opening', c => c.signIn(user, $('in-pass').value));
});
$('signup').addEventListener('submit', e => {
  e.preventDefault();
  const user = $('up-user').value.trim().toLowerCase();
  if (!NAME.test(user)) return problem(e.target, SAY.name);
  if (cleanPassphrase($('up-pass').value) !== phrase) return problem(e.target, "That doesn't match the passphrase above. Copy it again.");
  enter(e.target, 'Making your account', c => c.signUp(invite, user, phrase));
});
$('make').addEventListener('click', () => { invite = ''; door(); $('up-user').focus(); });
$('have').addEventListener('click', () => { invite = null; door(); $('in-user').focus(); });
$('copy').addEventListener('click', async () => {
  let ok = false;
  try { await navigator.clipboard.writeText(phrase); ok = true; }
  catch { getSelection().selectAllChildren($('phrase')); try { ok = document.execCommand('copy'); } catch {} }
  $('copied').textContent = ok ? 'Copied. Paste it somewhere safe now.' : 'Your browser blocked copying. Select the words and copy them yourself.';
});
for (const t of document.querySelectorAll('[data-shows]')) t.addEventListener('change', () => { $(t.dataset.shows).type = t.checked ? 'text' : 'password'; });

// ---- signed in ----
const STATE = { wait: 'waiting', sent: 'sent', got: 'delivered' };
const clock = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
const day = new Intl.DateTimeFormat(undefined, { weekday: 'short', hour: '2-digit', minute: '2-digit' });
const when = t => (new Date(t).toDateString() === new Date().toDateString() ? clock : day).format(t);

function draw() {
  if (chat.status === 'elsewhere') return door('You signed in somewhere else, so this page was closed.');
  if (chat.status === 'removed') return door('This account no longer exists.');
  if (chat.status === 'closed') return;
  $('offline').hidden = chat.status !== 'offline';

  const people = chat.state.peers.filter(p => !p.hidden);
  if (current && !people.some(p => p.user === current)) current = null;
  if (current && !document.hidden) chat.read(current);
  const order = new Map(chat.state.log.map((m, i) => [m.peer, i]));
  people.sort((a, b) => (order.get(b.user) ?? -1) - (order.get(a.user) ?? -1));
  const focused = $('list').contains(document.activeElement) && document.activeElement.dataset.user;
  $('list').replaceChildren(...people.map(p => {
    const li = el('li'), b = el('button');
    b.dataset.user = p.user;
    b.append(el('span', 'name', p.user));
    if (p.changed) b.append(el('span', 'new', 'keys changed')); else if (p.unread) b.append(el('span', 'new', `${p.unread} new`));
    if (p.user === current) b.setAttribute('aria-current', 'true');
    li.append(b);
    return li;
  }));
  if (focused) $('list').querySelector(`[data-user="${focused}"]`)?.focus();
  $('nobody').hidden = people.length > 0;
  $('pick').hidden = !people.length;
  const unread = people.reduce((n, p) => n + p.unread, 0);
  document.title = unread ? `(${unread}) Private chat` : 'Private chat';

  $('chat').hidden = !current;
  $('app').toggleAttribute('data-chat', !!current);
  if (current) drawChat(people.find(p => p.user === current));
}

function drawChat(p) {
  $('who').textContent = p.user;
  $('compose').querySelector('label').textContent = `Message to ${p.user}`;
  const [text, button] = p.changed ? [`${p.user}'s keys changed. They may have made a new account, or someone may be pretending to be them. Ask them in person or on a call before you carry on.`, "It's really them"]
    : p.gone ? [`${p.user}'s account has been deleted, so they won't get new messages.`]
    : !p.known ? [`${p.user} found you by your username. If you don't know them, block them.`, 'Block']
    : p.checked ? [] : [`Check this is really ${p.user} before you send anything private.`, 'Check now'];
  $('banner').hidden = !text;
  $('banner').classList.toggle('alarm', !!p.changed);
  $('banner').firstElementChild.textContent = text ?? '';
  $('banner').lastElementChild.hidden = !button;
  $('banner').lastElementChild.textContent = button ?? '';
  for (const i of $('compose').querySelectorAll('textarea, button')) i.disabled = !!p.changed;

  const log = $('log'), atBottom = newest;
  const messages = chat.state.log.filter(m => m.peer === p.user), ids = new Set(messages.map(m => m.id));
  for (const [id, e] of shown) if (!ids.has(id)) { e.remove(); shown.delete(id); }
  let added = false;
  for (const m of messages) {
    let e = shown.get(m.id);
    if (!e) {
      e = el('div', `msg${m.me ? ' me' : ''}${m.bad ? ' bad' : ''}`, m.bad ? "This message couldn't be read. It may have been changed on the way. Ask them to send it again." : m.text);
      e.append(el('small'));
      shown.set(m.id, e);
      log.append(e);
      added = true;
    }
    e.lastElementChild.textContent = m.me ? `${when(m.at)}, ${STATE[m.st]}` : when(m.at);
  }
  if (added && (atBottom || messages.at(-1).me)) log.scrollTop = log.scrollHeight;
}

function show(user) {
  if (user !== current) { for (const e of shown.values()) e.remove(); shown.clear(); $('text').value = ''; grow(); problem($('compose')); }
  current = user;
  draw();
  if (!user) return $('add-user').focus({ preventScroll: true });
  $('log').scrollTop = $('log').scrollHeight;
  if (matchMedia('(pointer: fine)').matches) $('text').focus(); else $('back').focus({ preventScroll: true });
}
$('list').addEventListener('click', e => { const b = e.target.closest('button'); if (b) show(b.dataset.user); });
$('back').addEventListener('click', () => show(null));
// Stay at the newest message when a phone's keyboard opens or the window changes size.
let newest = true;
$('log').addEventListener('scroll', () => { const l = $('log'); newest = l.scrollHeight - l.scrollTop - l.clientHeight < 80; }, { passive: true });
new ResizeObserver(() => { if (newest) $('log').scrollTop = $('log').scrollHeight; }).observe($('log'));

$('add').addEventListener('submit', async e => {
  e.preventDefault();
  const form = e.target, user = $('add-user').value.trim().toLowerCase(), button = form.querySelector('button');
  if (!NAME.test(user)) return problem(form, SAY.name);
  problem(form);
  button.disabled = true;
  try { await chat.add(user); $('add-user').value = ''; show(user); }
  catch (err) { if (chat) problem(form, explain(err)); }
  finally { button.disabled = false; }
});

function grow() { const t = $('text'); t.style.height = 'auto'; t.style.height = `${t.scrollHeight + 2}px`; }
$('text').addEventListener('input', grow);
$('text').addEventListener('keydown', e => {
  // On a phone Enter makes a new line, as people expect there.
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && matchMedia('(pointer: fine)').matches) { e.preventDefault(); $('compose').requestSubmit(); }
});
$('compose').addEventListener('submit', async e => {
  e.preventDefault();
  const t = $('text'), text = t.value.trim().slice(0, MAX_TEXT), user = current;
  if (!text) return;
  t.value = ''; grow(); problem(e.target); t.focus();
  try { await chat.say(user, text); }
  catch (err) { if (current === user) { if (!t.value) { t.value = text; grow(); } problem($('compose'), explain(err)); } }
});

// ---- who is this, and are you sure ----
function details() {
  const p = chat.peer(current), me = chat.state.id.user;
  $('person-title').textContent = `Is this really ${p.user}?`;
  $('person-why').textContent = `Ask ${p.user} to open Details for ${me} and read you their code, in person or on a call. If it matches this one, nobody is in between you.`;
  $('code').replaceChildren(...chat.code(p.user).map(n => el('span', '', n)));
  $('person-state').textContent = p.checked ? `You've checked ${p.user}.` : '';
  $('match').textContent = p.checked ? 'Undo check' : 'The codes match';
  $('match').hidden = !!p.changed;
  $('person').showModal();
}
$('details').addEventListener('click', details);
$('banner').lastElementChild.addEventListener('click', () => {
  const p = chat.peer(current);
  if (!p.changed) return p.known ? details() : block();
  ask(`Carry on with ${p.user}?`, "Only do this if they told you they made a new account. Messages they hadn't received yet will be sent to the new one.", 'Carry on', () => chat.trust(p.user));
});
function block() {
  const user = current;
  $('person').close();
  ask(`Block ${user}?`, `${user} can't reach you any more, and this chat is deleted on your side. They aren't told. To undo it, add ${user} again.`, 'Block', () => { chat.block(user); show(null); });
}
$('block').addEventListener('click', block);
$('match').addEventListener('click', () => { chat.setChecked(current, !chat.peer(current).checked); $('person').close(); });
$('clear').addEventListener('click', () => {
  const user = current;
  $('person').close();
  ask('Delete this chat?', `Your copy of the messages with ${user} will be gone for good. ${user} keeps theirs.`, 'Delete chat', () => { chat.clear(user); show(null); });
});
let yes;
function ask(title, text, button, then) {
  $('sure-title').textContent = title; $('sure-text').textContent = text; $('sure-yes').textContent = button; yes = then;
  $('sure').showModal();
  $('sure').querySelector('[data-close]').focus();
}
$('sure-yes').addEventListener('click', async () => {
  $('sure').close();
  try { await yes(); } catch (e) { if (chat) problem(current ? $('compose') : $('add'), explain(e)); }
});
for (const b of document.querySelectorAll('[data-close]')) b.addEventListener('click', () => b.closest('dialog').close());
$('signout').addEventListener('click', async e => {
  const button = e.currentTarget;
  button.disabled = true;
  await chat.signOut();
  button.disabled = false;
  door("Signed out. Your chats aren't saved on this device.");
});
$('leave').addEventListener('click', () => ask('Delete your account?', 'Your username, keys and messages are deleted from the server for good. Friends keep the messages you sent them.', 'Delete account', async () => { await chat.leave(); door('Your account has been deleted.'); }));
document.addEventListener('visibilitychange', () => { if (chat && !document.hidden) { chat.wake(); draw(); } });

// ---- start ----
$('make').hidden = !('open' in document.body.dataset); $('closed').hidden = !$('make').hidden;
$('route').hidden = location.hostname.endsWith('.onion');
function arrive() {
  const code = location.hash.slice(1);
  if (!/^[\w-]{22}$/.test(code) || chat) return false;
  invite = code;
  history.replaceState(null, '', '/'); // keep the invite out of the address bar and history
  return true;
}
addEventListener('hashchange', () => { if (arrive()) door(); });
if (typeof WebAssembly === 'undefined') notice('This page needs the Standard security level. In Tor Browser, click the shield, open Settings and choose Standard, then reload.');
else { arrive(); door(); }
