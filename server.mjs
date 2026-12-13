// The chat server. No dependencies beyond the encryption file the page uses too.
// Knows: usernames, public keys, locked accounts it can't open, and, while they wait, locked messages.
// Writes to disk: the tables below. Never writes messages, addresses, sign-in times or who talks to whom.
import { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify } from 'node:crypto';
import { chmodSync, readFileSync, readdirSync, rmSync, utimesSync } from 'node:fs';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { gzipSync } from 'node:zlib';
import { loadCrypto } from './web/core.js';

const { WEB = '8810', ADMIN = '8811', DB = ':memory:', ONION = '', SITE = '', OPEN = '', TURN = 10 * 60_000 } = process.env; // OPEN=1 lets anyone make an account. TURN is for the tests.
const NAME = /^[a-z0-9](?:[a-z0-9-]{1,22}[a-z0-9])$/;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const DAY = 86_400_000;
const WAIT = 7 * DAY, INVITE = 7 * DAY;
const QUEUE_MAX = 500, QUEUE_BYTES = 8e6, SMALL = 128 * 1024, LARGE = 3e6;
// Strangers can sign up, so nobody gets to fill the disk, the memory or someone else's queue.
// ponytail: one shared limit on new accounts, so a nuisance can close open sign-up for an hour (invites still work). Proof of work is the next step if that happens.
const NEW_PER_HOUR = 30, ACCOUNTS = 2000, FROM_ONE = 100, HELD = 100e6, SAVED_PER_HOUR = 400e6, LOADING = 60e6;
const PASSKEYS = 10, MISSES = 20, WRONG_CODES = 100, RECENT = 10 * 60_000;
// Passkeys belong to one web address. Without one (a socket and no SITE) there are none.
const HOME = SITE || (/^\d+$/.test(WEB) ? `http://localhost:${WEB}` : '');

const db = new DatabaseSync(DB);
db.exec(`PRAGMA secure_delete = ON; PRAGMA synchronous = FULL; PRAGMA journal_mode = DELETE;
CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, login TEXT NOT NULL, id TEXT NOT NULL, fallback TEXT NOT NULL, vault TEXT NOT NULL, tag TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, until INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sessions(name TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS codes(name TEXT PRIMARY KEY, secret TEXT NOT NULL, recovery TEXT NOT NULL, wrong INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS passkeys(id TEXT PRIMARY KEY, name TEXT NOT NULL, spki TEXT NOT NULL, locked TEXT NOT NULL, uses INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS site(key TEXT NOT NULL);`);
const q = {
  user: db.prepare('SELECT * FROM users WHERE name = ?'),
  count: db.prepare('SELECT count(*) AS n FROM users'),
  names: db.prepare('SELECT name FROM users ORDER BY name'),
  addUser: db.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)'),
  saveVault: db.prepare('UPDATE users SET vault = ?, tag = ? WHERE name = ?'),
  saveFallback: db.prepare('UPDATE users SET fallback = ? WHERE name = ?'),
  delUser: db.prepare('DELETE FROM users WHERE name = ?'),
  addInvite: db.prepare('INSERT INTO invites VALUES (?, ?)'),
  useInvite: db.prepare('DELETE FROM invites WHERE hash = ? AND until > ?'),
  oldInvites: db.prepare('DELETE FROM invites WHERE until <= ?'),
  session: db.prepare('SELECT name FROM sessions WHERE hash = ?'),
  setSession: db.prepare('INSERT OR REPLACE INTO sessions VALUES (?, ?)'),
  code: db.prepare('SELECT * FROM codes WHERE name = ?'),
  setCode: db.prepare('INSERT OR REPLACE INTO codes VALUES (?, ?, ?, 0)'),
  wrongCode: db.prepare('UPDATE codes SET wrong = wrong + 1 WHERE name = ?'),
  rightCode: db.prepare('UPDATE codes SET wrong = 0 WHERE name = ? AND wrong > 0'),
  passkey: db.prepare('SELECT * FROM passkeys WHERE id = ?'),
  passkeys: db.prepare('SELECT id FROM passkeys WHERE name = ? ORDER BY id'),
  addPasskey: db.prepare('INSERT INTO passkeys VALUES (?, ?, ?, ?, ?)'),
  usedPasskey: db.prepare('UPDATE passkeys SET uses = ? WHERE id = ?'),
  delPasskey: db.prepare('DELETE FROM passkeys WHERE id = ? AND name = ?'),
  delSession: db.prepare('DELETE FROM sessions WHERE name = ?'),
  delCode: db.prepare('DELETE FROM codes WHERE name = ?'),
  delPasskeys: db.prepare('DELETE FROM passkeys WHERE name = ?'),
};

// The site's own key. Its public half is in the page, which then only talks to a server that can sign with it.
let pem = db.prepare('SELECT key FROM site').get()?.key;
if (!pem) {
  pem = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
  db.prepare('INSERT INTO site VALUES (?)').run(pem);
}
const siteKey = createPrivateKey(pem), sitePublic = Buffer.from(createPublicKey(siteKey).export({ format: 'jwk' }).x, 'base64url').toString('base64').replace(/=+$/, '');

// Memory only. A restart empties these; pages reconnect and resend anything undelivered.
const streams = new Map();  // name -> { send, end } for the page that's open
const proved = new Map();   // name -> when they last signed in, for changes that ask for that
const waits = new Map();    // name -> when the next 2FA code may be tried
const steps = new Map();    // name -> the last code used, so it can't be used twice
const challenges = new Map(); // random value a passkey has to sign -> when it runs out
const misses = new Map();     // name -> wrong sign-ins this hour. Names nobody has count too, so it gives nothing away.
const queues = new Map();   // name -> [{ id, from, kind, body, at }]
const otks = new Map();     // name -> [{ key, sig }]
const spent = new Set();    // names whose fallback key has been handed out
const saved = new Map();    // name -> bytes saved this hour
let held = 0;               // size of everything in queues
let made = 0;               // accounts made without an invite this hour
let loading = 0;            // size of everything being received

const weigh = list => list.reduce((n, m) => n + m.body.length + 300, 0);
function setQueue(who, list) {
  held += weigh(list) - weigh(queues.get(who) ?? []);
  if (list.length) queues.set(who, list); else queues.delete(who);
}

class Refuse extends Error { constructor(status, code) { super(code); this.status = status; } }
const need = (ok, status = 400, code = 'bad') => { if (!ok) throw new Refuse(status, code); };
const sha = s => createHash('sha256').update(s).digest('base64url');
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const b64 = (v, max) => { need(typeof v === 'string' && v.length <= max && B64.test(v)); return v; };
const key = k => ({ key: b64(k?.key, 44), sig: b64(k?.sig, 88) });
const name = v => { need(typeof v === 'string' && NAME.test(v), 400, 'name'); return v; };
const list = (v, max) => { need(v === undefined || (Array.isArray(v) && v.length <= max)); return v ?? []; };
const find = who => { const u = q.user.get(name(who)); need(u, 404, 'nobody'); return u; };

function signIn(who) {
  push(who, { elsewhere: true });
  streams.get(who)?.end();
  const token = randomBytes(32).toString('base64url');
  q.setSession.run(who, sha(token)); // one at a time: this ends any other
  proved.set(who, Date.now());
  return token;
}
function push(who, event) { streams.get(who)?.send(event); }
const letter = ({ at, ...m }) => ({ message: m });
const keysLeft = who => ({ otks: otks.get(who)?.length ?? 0, fallback: spent.has(who) });

function remove(who) {
  push(who, { removed: true });
  streams.get(who)?.end();
  const gone = q.delUser.run(who).changes > 0;
  for (const del of [q.delSession, q.delCode, q.delPasskeys]) del.run(who);
  setQueue(who, []);
  for (const m of [otks, proved, waits, steps]) m.delete(who);
  for (const [to, queue] of queues) setQueue(to, queue.filter(m => m.from !== who));
  spent.delete(who);
  return gone;
}

// ---- 2FA: the six digits an authenticator app shows (RFC 6238) ----
const digits = (secret, step) => {
  const at = Buffer.alloc(8); at.writeBigUInt64BE(BigInt(step));
  const h = createHmac('sha1', Buffer.from(secret, 'base64')).update(at).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1e6).padStart(6, '0');
};
// The step a code belongs to, allowing for a clock half a minute out. Never one that has been used, or one before it.
function stepOf(who, secret, code) {
  const now = Math.floor(Date.now() / 30_000);
  return [now, now - 1, now + 1].find(n => n > (steps.get(who) ?? 0) && same(digits(secret, n), code));
}
// Only reached with the right passphrase. Returns true if a recovery code was used, which turns 2FA off.
function secondStep(who, given) {
  const c = q.code.get(who);
  if (!c) return false;
  need(given, 403, 'code');
  need(typeof given === 'string' && given.length < 100);
  const code = given.toUpperCase().replace(/[\s-]/g, '');
  // 120 random bits, so there's nothing to gain from limiting guesses, and someone guessing digits can't block it.
  if (same(sha(code), c.recovery)) { q.delCode.run(who); return true; }
  need(c.wrong < WRONG_CODES, 403, 'codes-off');
  need(Date.now() >= (waits.get(who) ?? 0), 429, 'wait');
  const step = /^\d{6}$/.test(code) ? stepOf(who, c.secret, code) : undefined;
  if (step === undefined) {
    q.wrongCode.run(who);
    // Five free mistakes, then half a minute, doubling up to an hour.
    if (c.wrong >= 4) waits.set(who, Date.now() + Math.min(30_000 * 2 ** (c.wrong - 4), 3_600_000));
    throw new Refuse(403, 'wrong-code');
  }
  steps.set(who, step); waits.delete(who); q.rightCode.run(who);
  return false;
}

// ---- passkeys: the checks in WebAuthn level 3, section 7.2 ----
const ID = /^[\w-]{1,1364}$/;
function checkPasskey(b, spki, uses) {
  const bad = ok => need(ok, 401, 'passkey');
  const [data, auth, sig] = [b.data, b.auth, b.sig].map(v => Buffer.from(b64(v, 4000), 'base64'));
  let d; try { d = JSON.parse(data); } catch {}
  bad(d?.type === 'webauthn.get' && d.origin === HOME && !d.crossOrigin && d.topOrigin === undefined);
  const until = challenges.get(d.challenge);
  challenges.delete(d.challenge); // each works once
  bad(until > Date.now());
  bad(auth.length >= 37 && auth.subarray(0, 32).equals(createHash('sha256').update(new URL(HOME).hostname).digest()));
  const flags = auth[32];
  bad((flags & 5) === 5); // someone was there, and the device checked who (fingerprint, face or PIN)
  bad(flags & 8 || !(flags & 16));
  let ok = false;
  try {
    const key = createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' }), { asymmetricKeyType: type, asymmetricKeyDetails: more } = key;
    const known = type === 'ed25519' || (type === 'ec' && more.namedCurve === 'prime256v1') || (type === 'rsa' && more.modulusLength >= 2048 && more.modulusLength <= 4096);
    ok = known && verify(type === 'ed25519' ? null : 'sha256', Buffer.concat([auth, createHash('sha256').update(data).digest()]), key, sig);
  } catch {}
  bad(ok);
  const count = auth.readUInt32BE(33);
  bad((!count && !uses) || count > uses); // a security key counts its uses: going backwards means there are two of it
  return count;
}

const open = {
  signup(b) {
    const who = name(b.user);
    const row = [who, sha(b64(b.login, 44)), JSON.stringify({ user: who, ed: b64(b.id?.ed, 44), curve: b64(b.id?.curve, 44), sig: b64(b.id?.sig, 88) }),
      JSON.stringify(key(b.fallback)), b64(b.vault, SMALL), b64(b.tag, 44)];
    const first = list(b.otks, 60).map(key);
    const invited = b.invite !== undefined;
    if (invited) need(typeof b.invite === 'string' && b.invite.length < 100);
    else { need(OPEN, 403, 'invite'); need(made < NEW_PER_HOUR && q.count.get().n < ACCOUNTS, 429, 'busy'); }
    db.exec('BEGIN IMMEDIATE');
    try {
      if (invited) need(q.useInvite.run(sha(b.invite), Date.now()).changes, 403, 'invite');
      need(!q.user.get(who), 409, 'taken');
      q.addUser.run(...row);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    if (!invited) made++;
    otks.set(who, first);
    return { token: signIn(who) };
  },
  // ponytail: with no addresses to go by, the limit is per username, so someone can lock a name out for an hour (passkeys still work).
  login(b) {
    const who = name(b.user), missed = misses.get(who) ?? 0;
    need(missed < MISSES, 429, 'slow');
    const u = q.user.get(who);
    const given = Buffer.from(sha(b64(b.login, 44))), wanted = Buffer.from(u?.login ?? sha('nobody'));
    if (!(timingSafeEqual(given, wanted) && u)) {
      if (misses.size >= 10_000) misses.delete(misses.keys().next().value);
      misses.set(who, missed + 1);
      throw new Refuse(401, 'login');
    }
    misses.delete(who);
    const recovered = secondStep(u.name, b.code);
    return { token: signIn(u.name), vault: u.vault, tag: u.tag, recovered };
  },
  challenge() {
    need(HOME);
    if (challenges.size >= 10_000) challenges.delete(challenges.keys().next().value);
    const challenge = randomBytes(32).toString('base64url');
    challenges.set(challenge, Date.now() + 5 * 60_000);
    return { challenge };
  },
  // The passkey names its account by itself. It counts as both steps: having the device, and unlocking it.
  passkey(b) {
    need(typeof b.id === 'string' && ID.test(b.id));
    const k = q.passkey.get(b.id);
    need(k, 401, 'passkey');
    const uses = checkPasskey(b, k.spki, k.uses), u = q.user.get(k.name);
    if (uses) q.usedPasskey.run(uses, k.id);
    return { user: u.name, locked: k.locked, token: signIn(u.name), vault: u.vault, tag: u.tag };
  },
};
// Someone who finds a page left open can read it, but can't give themselves a way back in.
const recent = me => need(Date.now() - (proved.get(me) ?? 0) < RECENT, 403, 'again');
const signedIn = {
  who: (b) => ({ id: JSON.parse(find(b.user).id) }),
  claim(b) {
    const u = find(b.user);
    const otk = otks.get(u.name)?.shift();
    if (!otk) spent.add(u.name);
    return { id: JSON.parse(u.id), otk: otk ?? JSON.parse(u.fallback) };
  },
  // The only way anything changes: saves the locked account and delivers what goes with it as one step.
  // Safe to repeat: `next` shows this exact request already went through.
  sync(b, me) {
    const u = find(me);
    const ack = new Set(list(b.ack, QUEUE_MAX).map(id => b64(id, 24)));
    const keys = list(b.otks, 60).map(key), fallback = b.fallback && JSON.stringify(key(b.fallback));
    const send = list(b.send, QUEUE_MAX).map(m => {
      need(m?.kind === 0 || m?.kind === 1);
      return { to: name(m.to), ed: b64(m.ed, 44), id: b64(m.id, 24), kind: m.kind, body: b64(m.body, 64 * 1024) };
    });
    if (u.tag !== b.next) {
      need(u.tag === b.tag, 409, 'stale');
      const bytes = (saved.get(me) ?? 0) + b64(b.vault, LARGE).length;
      need(bytes < SAVED_PER_HOUR, 503, 'slow');
      saved.set(me, bytes);
      q.saveVault.run(b64(b.vault, LARGE), b64(b.next, 44), me);
    }
    if (fallback) { q.saveFallback.run(fallback, me); spent.delete(me); }
    const mine = otks.get(me) ?? [];
    otks.set(me, [...mine, ...keys.filter(k => !mine.some(m => m.key === k.key))].slice(-100));
    if (ack.size) setQueue(me, (queues.get(me) ?? []).filter(m => !ack.has(m.id)));

    const sent = {};
    for (const { to, ed, ...m } of send) {
      const peer = q.user.get(to), queue = queues.get(to) ?? [];
      if (!peer) sent[m.id] = 'gone';
      else if (JSON.parse(peer.id).ed !== ed) sent[m.id] = 'changed';
      else if (queue.some(x => x.id === m.id && x.from === me)) sent[m.id] = 'ok';
      else if (queue.length >= QUEUE_MAX || held > HELD || queue.filter(x => x.from === me).length >= FROM_ONE || queue.reduce((n, x) => n + x.body.length, m.body.length) > QUEUE_BYTES) sent[m.id] = 'full';
      else {
        const x = { ...m, from: me, at: Date.now() };
        setQueue(to, [...queue, x]);
        push(to, letter(x));
        sent[m.id] = 'ok';
      }
    }
    return { sent };
  },
  security: (_, me) => ({ codes: !!q.code.get(me), passkeys: q.passkeys.all(me).map(k => k.id) }),
  codesOn(b, me) {
    recent(me);
    need(!q.code.get(me));
    const secret = b64(b.secret, 28), step = typeof b.code === 'string' ? stepOf(me, secret, b.code.replace(/\s/g, '')) : undefined;
    need(Buffer.from(secret, 'base64').length === 20 && typeof b.recovery === 'string' && /^[A-Z2-7]{24}$/.test(b.recovery));
    need(step !== undefined, 403, 'wrong-code');
    steps.set(me, step);
    q.setCode.run(me, secret, sha(b.recovery));
    return {};
  },
  codesOff(_, me) { recent(me); q.delCode.run(me); return {}; },
  // Proves the new passkey works, with the same check a sign-in gets, before keeping it.
  passkeyAdd(b, me) {
    recent(me);
    need(typeof b.id === 'string' && ID.test(b.id) && !q.passkey.get(b.id));
    need(q.passkeys.all(me).length < PASSKEYS, 403, 'passkeys-full');
    const spki = b64(b.spki, 1000), locked = b64(b.locked, 200);
    q.addPasskey.run(b.id, me, spki, locked, checkPasskey(b, spki, 0));
    return {};
  },
  passkeyRemove(b, me) { recent(me); need(typeof b.id === 'string'); q.delPasskey.run(b.id, me); return {}; },
  logout(_, me) { q.delSession.run(me); proved.delete(me); streams.get(me)?.end(); return {}; },
  leave(_, me) { remove(me); return {}; },
};

const HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-embedder-policy': 'require-corp',
  'cross-origin-resource-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), browsing-topics=()',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'x-robots-tag': 'noindex, nofollow',
  'cache-control': 'no-store, no-transform',
};
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', wasm: 'application/wasm', woff2: 'font/woff2', webp: 'image/webp', svg: 'image/svg+xml', txt: 'text/plain; charset=utf-8' };
const typeOf = f => TYPES[f.split('.').pop()], load = f => readFileSync(new URL(`./web/${f}`, import.meta.url));
const files = new Map(readdirSync(new URL('./web/', import.meta.url)).map(f => {
  const type = typeOf(f);
  let raw = load(f);
  // Firefox switches a page's images to https, which an onion address doesn't have. Built in, they always show.
  if (f === 'index.html') raw = Buffer.from(raw.toString().replace('<body>', `<body data-key="${sitePublic}" data-home="${HOME}"${OPEN && ' data-open'}>`).replace(/src="\/([\w-]+\.(?:webp|svg))"/g, (_, i) => `src="data:${typeOf(i)};base64,${load(i).toString('base64')}"`));
  return [f === 'index.html' ? '/' : `/${f}`, { type, raw, gz: /html|text|javascript|wasm|svg/.test(type) && gzipSync(raw, { level: 9 }) }];
}));

async function read(req, max) {
  const parts = [];
  let size = 0;
  try {
    for await (const p of req) {
      size += p.length; loading += p.length;
      need(size <= max, 413, 'big');
      need(size <= SMALL || loading <= LOADING, 503, 'slow');
      parts.push(p);
    }
    return Buffer.concat(parts);
  } finally { loading -= size; }
}

// ---- the tunnel ----
// Everything the page asks, and every answer, is locked a second time between the page and here. A proxy that takes HTTPS
// off on the way (Cloudflare) sees that something was sent and how big, not what, by whom or to whom.
// The keys live in memory for 20 minutes at most, so a recording of the traffic can't be opened later, even with this computer.
const fresh = await loadCrypto(load('crypto.wasm'));
let crypt = await fresh(), tunnels = [];
const turn = () => { tunnels = [{ ...crypt('tunnel_key', {}), seen: new Set() }, ...tunnels].slice(0, 2); };
turn();
function openRequest(sealed) {
  const body = sealed.toString('base64'), id = sealed.toString('latin1', 0, 32);
  for (const t of tunnels) {
    let r;
    try { r = crypt('tunnel_open', { private: t.private, body }); } catch (e) { if (e instanceof WebAssembly.RuntimeError) throw e; continue; }
    if (t.seen.has(id)) break; // the same request twice is someone playing it back
    t.seen.add(id);
    if (t.seen.size > 200_000) turn();
    let ask; try { ask = JSON.parse(r.text); } catch {}
    need(ask && typeof ask.call === 'string' && ask.body && typeof ask.body === 'object');
    return { ...ask, answer: r.answer };
  }
  throw new Refuse(409, 'key');
}

const web = createServer({ requestTimeout: 120_000, headersTimeout: 20_000, maxHeaderSize: 8192 }, async (req, res) => {
  for (const [k, v] of Object.entries(HEADERS)) res.setHeader(k, v);
  const json = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
  try {
    const path = req.url.split('?')[0];
    if (!path.startsWith('/api/')) {
      const f = files.get(path);
      need(f && (req.method === 'GET' || req.method === 'HEAD'), 404, 'nothing here');
      if (ONION && !req.headers.host?.endsWith('.onion')) {
        res.setHeader('onion-location', ONION);
        // T1 is how Cloudflare marks the Tor network: skip Cloudflare from here on. The browser carries an invite's # part along by itself.
        // The visitor's address also arrives in a header (cf-connecting-ip). Nothing here reads it, on purpose.
        if (path === '/' && req.headers['cf-ipcountry'] === 'T1') { res.writeHead(302, { location: `${ONION}/` }); return res.end(); }
      }
      const gz = f.gz && /\bgzip\b/.test(req.headers['accept-encoding'] ?? '');
      if (gz) res.setHeader('content-encoding', 'gzip');
      res.writeHead(200, { 'content-type': f.type, vary: 'accept-encoding' });
      return res.end(req.method === 'HEAD' ? undefined : gz ? f.gz : f.raw);
    }
    need(req.method === 'POST', 404, 'nothing here');
    if (path === '/api/key') {
      const nonce = b64((await read(req, 64)).toString(), 44), { key } = tunnels[0];
      return json(200, { key, sig: sign(null, `secure-chat/tunnel-key/1|${nonce}|${key}`, siteKey).toString('base64') });
    }
    need(path === '/api/ask', 404, 'nothing here');
    const { call, token, body, answer } = openRequest(await read(req, LARGE + SMALL * 4));
    const nonce = randomBytes(32).toString('base64');
    const reply = (status, out) => {
      const sealed = crypt('answer_seal', { answer, nonce, n: 0, last: true, text: JSON.stringify({ status, out }), min: 2048 }).body;
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(Buffer.concat([Buffer.from(nonce, 'base64'), Buffer.from(sealed, 'base64')]));
    };
    try {
      if (Object.hasOwn(open, call)) return reply(200, open[call](body));
      const me = typeof token === 'string' ? q.session.get(sha(token))?.name : undefined;
      need(me, 401, 'token');
      if (call !== 'stream') { need(Object.hasOwn(signedIn, call), 404, 'nothing here'); return reply(200, signedIn[call](body, me)); }
      streams.get(me)?.end();
      // Labelled as an event stream so proxies pass each line on at once.
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write(`data: ${nonce}\n\n`);
      let n = 0;
      const page = {
        send(event) { res.write(`data: ${crypt('answer_seal', { answer, nonce, n: n++, last: false, text: JSON.stringify(event), min: 2048 }).body}\n\n`); },
        end() { if (streams.get(me) === page) streams.delete(me); res.end(); },
      };
      streams.set(me, page);
      res.on('close', page.end);
      page.send({ ready: keysLeft(me) });
      for (const m of queues.get(me) ?? []) page.send(letter(m));
    } catch (e) {
      if (!(e instanceof Refuse)) throw e;
      reply(e.status, { error: e.message });
    }
  } catch (e) {
    if (e instanceof WebAssembly.RuntimeError) crypt = await fresh();
    if (res.headersSent) return res.destroy();
    if (!(e instanceof Refuse)) return json(500, { error: 'server' });
    if (e.status === 413) res.setHeader('connection', 'close');
    json(e.status, { error: e.message });
  }
});
web.maxConnections = 300;

// Owner only: reached through a socket that just root can open. Used by the secure-chat command.
const admin = createServer((req, res) => {
  const [, call, who] = req.url.split('/');
  const out = {
    invite() {
      const code = randomBytes(16).toString('base64url');
      q.addInvite.run(sha(code), Date.now() + INVITE);
      return [ONION, SITE].filter(Boolean).map(s => `${s}/#${code}`).join('\n') || code;
    },
    list: () => q.names.all().map(u => u.name).join('\n') || 'No accounts yet.',
    remove: () => (remove(who ?? '') ? `Removed ${who}.` : `There is no account called ${who}.`),
  };
  res.end(`${Object.hasOwn(out, call) ? out[call]() : 'Use: invite, list or remove NAME'}\n`);
});

function tidy() {
  const now = Date.now();
  q.oldInvites.run(now);
  for (const [who, queue] of queues) setQueue(who, queue.filter(m => now - m.at < WAIT));
  for (const [c, until] of challenges) if (until < now) challenges.delete(c);
  for (const [who, step] of steps) if (step * 30_000 < now - 90_000) steps.delete(who);
  for (const [who, at] of proved) if (now - at > RECENT) proved.delete(who);
  for (const [who, until] of waits) if (until < now) waits.delete(who);
  // Touch the file on a fixed beat, so its date never shows when someone last used the chat.
  if (DB !== ':memory:') utimesSync(DB, 0, 0);
}
tidy();
setInterval(tidy, 5 * 60_000).unref();
// Open pages reconnect at the same time, so the keys behind their old connections go too.
setInterval(() => { turn(); for (const s of streams.values()) { s.send({ again: true }); s.end(); } }, Number(TURN)).unref();
setInterval(() => { made = 0; saved.clear(); }, 3_600_000).unref();
// The same size as a short message, so the two look alike.
setInterval(() => { for (const s of streams.values()) s.send({}); }, 20_000).unref();

const listen = (server, at, mode) => {
  if (/^\d+$/.test(at)) return server.listen(Number(at), '127.0.0.1');
  rmSync(at, { force: true });
  server.listen(at, () => chmodSync(at, mode));
};
listen(web, WEB, 0o666);
listen(admin, ADMIN, 0o600);
for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { db.close(); process.exit(0); });
