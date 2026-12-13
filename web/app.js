// The screen. Anything another person wrote only ever goes through textContent.
import { ApiError, Chat, MAX_TEXT, NAME, cleanPassphrase, loadCrypto, newPassphrase, weak } from './core.js';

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
  code: 'This account uses 2FA. Type the code to finish signing in.',
  'wrong-code': "That code isn't right, or it's been used. Wait for the next one, and check the clock on both devices.",
  wait: 'Too many wrong codes. Wait a while and try again, or use your recovery code.',
  slow: 'Too many wrong tries for this username. Wait an hour, or use a passkey.',
  'codes-off': 'Too many wrong codes, so codes no longer work for this account. Use your recovery code or a passkey.',
  passkey: "That passkey isn't for an account here. It may have been removed.",
  prf: "That passkey can sign you in, but it can't unlock your chats, so it wasn't added. Delete it from your device and try another one: your phone or a security key.",
  'passkeys-full': 'You have 10 passkeys, which is the most. Remove one first.',
  again: 'To change this, sign out and sign in again first. It shows this is really you, and not someone who found the page open.',
  bad: "That didn't work. Try again.",
};
const explain = e => (e instanceof ApiError && SAY[e.message])
  || (e?.name === 'NotAllowedError' && 'The passkey request was cancelled or ran out of time.')
  || (e?.name === 'InvalidStateError' && 'This device already has a passkey for your account.')
  || "Couldn't reach the server. Check your connection and try again.";
const problem = (form, text = '') => { form.querySelector('.problem').textContent = text; };
const notice = text => { $('notice').textContent = text; $('notice').hidden = !text; };

// ---- signed out ----
function door(text = '') {
  chat = null; current = null;
  $('app').hidden = true; $('door').hidden = false;
  for (const d of document.querySelectorAll('dialog[open]')) d.close();
  for (const e of shown.values()) e.remove();
  shown.clear();
  for (const id of ['list', 'code', 'keys']) $(id).replaceChildren();
  stopCodes(); $('in-second').hidden = true;
  for (const id of ['me', 'who', 'phrase', 'copied']) $(id).textContent = '';
  for (const i of document.querySelectorAll('input:not([type=checkbox]), textarea')) i.value = '';
  for (const p of document.querySelectorAll('.problem')) p.textContent = '';
  $('own').checked = false; chooseOwn();
  notice(text);
  document.title = 'Private chat';
  const up = invite !== null;
  if (up) { phrase = newPassphrase(); $('phrase').textContent = phrase; }
  $('signup').hidden = !up; $('signin').hidden = up;
}

async function enter(form, wait, go, button = form.querySelector('.btn.main')) {
  const label = button.textContent;
  problem(form);
  button.disabled = true; button.textContent = wait;
  await new Promise(r => setTimeout(r, 50)); // let the button redraw: working out the key holds the page for a moment
  try {
    crypt ??= await loadCrypto(await (await fetch('/crypto.wasm')).arrayBuffer());
    const next = await Chat.open(crypt, { site: document.body.dataset.key, changed: () => { if (chat === next) draw(); } });
    await go(next);
    chat = next; invite = null; phrase = null;
    for (const t of document.querySelectorAll('[data-shows]')) { t.checked = false; reveal(t); }
    for (const i of document.querySelectorAll('#door input:not([type=checkbox])')) i.value = '';
    $('phrase').textContent = ''; $('in-second').hidden = true;
    $('door').hidden = true; $('app').hidden = false;
    $('me').textContent = chat.state.id.user;
    draw();
    $('add-user').focus({ preventScroll: true });
  } catch (e) {
    if (!(e instanceof ApiError) && e?.name !== 'NotAllowedError') console.error(e);
    problem(form, explain(e));
    if (e.message === 'code') { $('in-second').hidden = false; $('in-code').focus(); }
  } finally { button.disabled = false; button.textContent = label; }
}
$('signin').addEventListener('submit', e => {
  e.preventDefault();
  const user = $('in-user').value.trim().toLowerCase();
  if (!NAME.test(user)) return problem(e.target, SAY.login);
  let recovered;
  enter(e.target, 'Opening', async c => { recovered = await c.signIn(user, $('in-pass').value, $('in-code').value.trim() || undefined); })
    .then(() => { if (recovered) security("2FA is off now, because you used your recovery code. Turn it on again to get a new one."); });
});
$('in-key').addEventListener('click', e => enter($('signin'), 'Waiting for your passkey', c => c.signInWithPasskey(), e.currentTarget));
$('signup').addEventListener('submit', e => {
  e.preventDefault();
  const user = $('up-user').value.trim().toLowerCase();
  if (!NAME.test(user)) return problem(e.target, SAY.name);
  const own = $('own').checked, pass = own ? $('up-own').value : phrase;
  const why = own && weak(user, pass);
  if (why) return problem(e.target, why);
  if (cleanPassphrase($('up-pass').value) !== cleanPassphrase(pass)) return problem(e.target, own ? "The two passwords don't match." : "That doesn't match the passphrase above. Copy it again.");
  enter(e.target, 'Making your account', c => c.signUp(invite, user, pass));
});
function chooseOwn() {
  const own = $('own').checked;
  $('given').hidden = own; $('mine').hidden = !own;
  $('up-own').required = own;
  $('up-again').textContent = own ? 'Type it again' : "Type or paste it to check you've saved it";
  problem($('signup'));
}
$('own').addEventListener('change', chooseOwn);
$('make').addEventListener('click', () => { invite = ''; door(); $('up-user').focus(); });
$('have').addEventListener('click', () => { invite = null; door(); $('in-user').focus(); });
async function copy(text, from, said) {
  let ok = false;
  try { await navigator.clipboard.writeText(text); ok = true; }
  catch { getSelection().selectAllChildren(from); try { ok = document.execCommand('copy'); } catch {} }
  said.textContent = ok ? 'Copied. Paste it somewhere safe now.' : 'Your browser blocked copying. Select it and copy it yourself.';
}
$('copy').addEventListener('click', () => copy(phrase, $('phrase'), $('copied')));
function reveal(t) { for (const id of t.dataset.shows.split(' ')) $(id).type = t.checked ? 'text' : 'password'; }
for (const t of document.querySelectorAll('[data-shows]')) t.addEventListener('change', () => reveal(t));

// ---- signed in ----
const STATE = { wait: 'waiting', sent: 'sent', got: 'delivered' };
const clock = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
const day = new Intl.DateTimeFormat(undefined, { weekday: 'short', hour: '2-digit', minute: '2-digit' });
const when = t => (new Date(t).toDateString() === new Date().toDateString() ? clock : day).format(t);

function draw() {
  if (chat.status === 'elsewhere') return door('You signed in somewhere else, so this page was closed.');
  if (chat.status === 'removed') return door('This account no longer exists.');
  if (chat.status === 'ended') return door("You've been signed out. If you didn't sign in somewhere else, sign in again and check Security.");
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

// ---- security ----
const PASSKEYS = location.origin === document.body.dataset.home && 'PublicKeyCredential' in window;
let made = null, codes = null; // a passkey that still has to be tried out, and 2FA that still has to be turned on
async function security(note = '') {
  made = null; stopCodes();
  $('safety-note').textContent = note; $('safety-note').hidden = !note;
  $('safety-problem').textContent = '';
  for (const id of ['key-add', 'codes-start', 'codes-off']) $(id).hidden = true;
  $('keys').replaceChildren(); $('codes-state').textContent = 'Checking.';
  $('key-none').hidden = PASSKEYS; $('key-trace').hidden = !PASSKEYS;
  $('key-none').textContent = location.hostname.endsWith('.onion') ? 'Passkeys don\'t work on the onion address, and Tor Browser turns them off. 2FA works here.' : "This browser or address doesn't support passkeys.";
  if (!$('safety').open) $('safety').showModal();
  await refresh();
}
async function refresh() {
  let s;
  try { s = await chat.security(); } catch (e) { if (chat) $('safety-problem').textContent = explain(e); return; }
  $('key-add').hidden = !PASSKEYS; $('key-add').textContent = made ? 'One more step: try it out' : 'Add a passkey';
  $('keys').replaceChildren(...s.passkeys.map(k => {
    const li = el('li'), b = el('button', 'btn', 'Remove');
    const name = k.added ? `Added ${new Date(k.added).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })}` : "You didn't add this one";
    b.setAttribute('aria-label', `Remove passkey: ${name}`);
    b.addEventListener('click', () => ask('Remove this passkey?', "It won't open your account any more. Delete it from your device too, in its password settings.", 'Remove', () => change(() => chat.dropPasskey(k.id))));
    li.append(el('span', '', name), b);
    return li;
  }));
  $('codes-state').textContent = s.codes ? 'On. Signing in with your passphrase also needs a code from your app. Passkeys don\'t ask for one, because they already check two things: your device and you.'
    : 'Off. With 2FA, someone who finds out your passphrase still can\'t sign in without the code from your phone.';
  $('codes-start').hidden = s.codes; $('codes-off').hidden = !s.codes;
}
// Does something, then shows how things stand, or why it didn't work.
async function change(job) {
  $('safety-problem').textContent = '';
  try { await job(); if (chat) await refresh(); return true; }
  catch (e) { if (!(e instanceof ApiError) && !['NotAllowedError', 'InvalidStateError'].includes(e?.name)) console.error(e); if (chat) { $('safety-problem').textContent = explain(e); $('safety-problem').scrollIntoView({ block: 'nearest' }); } return false; }
}
$('security').addEventListener('click', () => security());
$('key-add').addEventListener('click', async e => {
  const b = e.currentTarget;
  b.disabled = true;
  if (!made) {
    await change(async () => {
      if ((await PublicKeyCredential.getClientCapabilities?.())?.['extension:prf'] === false) throw new ApiError(400, 'prf');
      made = await chat.makePasskey();
    });
  } else { const key = made; await change(async () => { await chat.keepPasskey(key); made = null; }); }
  b.disabled = false; b.focus();
});
function stopCodes() {
  codes = null;
  $('codes').hidden = true; $('qr').replaceChildren(); $('codes-link').removeAttribute('href');
  for (const id of ['codes-typed', 'codes-recovery', 'codes-copied']) $(id).textContent = '';
  $('codes-try').value = ''; problem($('codes'));
}
$('codes-start').addEventListener('click', () => {
  codes = Chat.newCodes();
  const { link, typed, qr } = chat.codeLink(codes.secret), path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', qr.flatMap((line, y) => [...line].map((c, x) => (c === '1' ? `M${x} ${y}h1v1h-1z` : ''))).join(''));
  path.setAttribute('shape-rendering', 'crispEdges');
  $('qr').setAttribute('viewBox', `-4 -4 ${qr.length + 8} ${qr.length + 8}`);
  $('qr').replaceChildren(path);
  $('codes-link').href = link; $('codes-typed').textContent = typed; $('codes-recovery').textContent = codes.recovery;
  $('codes').hidden = false; $('codes-start').hidden = true;
  $('codes').scrollIntoView({ block: 'nearest' });
});
$('codes-stop').addEventListener('click', () => { stopCodes(); $('codes-start').hidden = false; $('codes-start').focus(); });
$('codes-copy').addEventListener('click', () => copy(codes.recovery, $('codes-recovery'), $('codes-copied')));
$('codes').addEventListener('submit', async e => {
  e.preventDefault();
  problem(e.target);
  try { await chat.codesOn(codes, $('codes-try').value); stopCodes(); await refresh(); }
  catch (err) { if (chat) problem($('codes'), explain(err)); }
});
$('codes-off').addEventListener('click', () => ask('Turn off 2FA?', 'Anyone with your passphrase could then sign in without a code.', 'Turn off', () => change(() => chat.codesOff())));
// Nothing secret stays on the page once this is closed.
$('safety').addEventListener('close', () => { stopCodes(); made = null; });

// ---- start ----
$('in-key').hidden = !PASSKEYS;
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
