// Real server, real encryption, several people. Run: node test/chat.mjs
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Chat, Tunnel, cleanPassphrase, loadCrypto, newPassphrase, weak } from '../web/core.js';

const root = new URL('..', import.meta.url), dir = mkdtempSync(join(tmpdir(), 'chat-')), DB = join(dir, 'chat.db');
const WEB = 18810, ADMIN = 18811, EVIL = 18812, MIDDLE = 18813, base = `http://127.0.0.1:${WEB}`;
const fresh = await loadCrypto(readFileSync(new URL('web/crypto.wasm', root)));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const crypt = await fresh();
let server, out = '', open = '', site, turn = 600_000;
async function start() {
  server = spawn(process.execPath, ['--no-warnings', 'server.mjs'], { cwd: root, env: { ...process.env, WEB, ADMIN, DB, OPEN: open, TURN: turn }, stdio: ['ignore', 'pipe', 'pipe'] });
  for (const s of [server.stdout, server.stderr]) s.on('data', d => { out += d; });
  for (;;) { try { site = /data-key="([^"]+)"/.exec(await (await fetch(base)).text())[1]; return; } catch { await sleep(50); } }
}
const stop = () => new Promise(r => { server.on('exit', r); server.kill('SIGKILL'); });
const admin = async p => (await (await fetch(`http://127.0.0.1:${ADMIN}/${p}`)).text()).trim();
const until = async (what, f) => { for (let i = 0; i < 400; i++) { if (await f()) return; await sleep(50); } assert.fail(`never happened: ${what}`); };
const texts = (c, who) => c.state.log.filter(m => m.peer === who).map(m => (m.me ? '>' : '<') + (m.bad ? 'UNREADABLE' : m.text));
const last = (c, who) => c.state.log.filter(m => m.peer === who && m.me).at(-1)?.st;
// One request as anyone could send it, without the page. Gives the status, and the answer or the refusal.
const raw = async (call, body, token) => { try { return { status: 200, ...await new Tunnel(crypt, base, site).call(call, body, token) }; } catch (e) { return { status: e.status, error: e.message }; } };
const visit = (opts = {}) => Chat.open(fresh, { base, site, ...opts });
const join_ = async (user, pass = newPassphrase(), opts = {}) => { const c = await visit(opts); await c.signUp(await admin('invite'), user, pass); return [c, pass]; };
const step = async (name, f) => { const t = Date.now(); await f(); console.log(`PASS ${name} (${Date.now() - t} ms)`); };

let alice, bob, ap, bp;
try {
  await start();
  await step('two people sign up, add each other and talk', async () => {
    [alice, ap] = await join_('alice'); [bob, bp] = await join_('bob');
    assert.equal(ap.split(' ').length, 6);
    await alice.add('bob');
    await alice.say('bob', 'hi bob'); await alice.say('bob', 'två 👋 <img src=x onerror=alert(1)>');
    await until('bob reads', () => texts(bob, 'alice').length === 2);
    await bob.say('alice', 'hey');
    await until('alice reads', () => texts(alice, 'bob').length === 3);
    assert.deepEqual(texts(alice, 'bob'), ['>hi bob', '>två 👋 <img src=x onerror=alert(1)>', '<hey']);
    await until('delivered', () => last(alice, 'bob') === 'got' && last(bob, 'alice') === 'got');
    assert.deepEqual(alice.code('bob'), bob.code('alice'));
  });
  await step('both start at the same moment', async () => {
    const [x] = await join_('xavier'), [y] = await join_('yara');
    await x.add('yara'); await y.add('xavier');
    await Promise.all([x.say('yara', '1'), y.say('xavier', '2')]);
    await until('both', () => texts(x, 'yara').length === 2 && texts(y, 'xavier').length === 2);
    for (let i = 0; i < 6; i++) await Promise.all([x.say('yara', `x${i}`), y.say('xavier', `y${i}`)]);
    await until('all', () => texts(x, 'yara').length === 14 && texts(y, 'xavier').length === 14);
    assert(!texts(x, 'yara').concat(texts(y, 'xavier')).includes('<UNREADABLE'));
    await x.signOut(); await y.leave();
  });
  await step('offline messages arrive, and signing in again restores the chat', async () => {
    await bob.signOut();
    await alice.say('bob', 'while you were out');
    await alice.settled();
    bob = await visit();
    await bob.signIn('bob', `  ${bp.toUpperCase().replaceAll(' ', '-')} `);
    await until('arrives', () => texts(bob, 'alice').at(-1) === '<while you were out');
    assert.equal(texts(bob, 'alice').length, 4);
  });
  await step('server killed with a message waiting: it still arrives, once', async () => {
    await bob.signOut();
    await alice.say('bob', 'survives'); await alice.settled();
    await stop(); await start(); // memory gone, message with it
    bob = await visit();
    await bob.signIn('bob', bp);
    await until('resent', () => texts(bob, 'alice').at(-1) === '<survives');
    await until('delivered', () => last(alice, 'bob') === 'got');
    await stop(); await alice.say('bob', 'typed while down'); await start();
    await until('arrives', () => texts(bob, 'alice').at(-1) === '<typed while down');
    await sleep(1500);
    assert.equal(texts(bob, 'alice').filter(t => t === '<survives' || t === '<typed while down').length, 2);
  });
  await step('server restarts while a message is on its way: nobody is signed out', async () => {
    const real = fetch;
    globalThis.fetch = async (url, o) => {
      if (o?.body?.length > 1000) await sleep(Math.random() * 300);
      return real(url, o);
    };
    try {
      await stop(); await alice.say('bob', 'mid-restart'); await start();
      await until('arrives', () => texts(bob, 'alice').at(-1) === '<mid-restart');
      await sleep(1500);
      assert.deepEqual([alice.status, bob.status], ['online', 'online']);
    } finally { globalThis.fetch = real; }
  });
  await step('second sign-in takes over, the first stops, even if it was offline', async () => {
    const other = await visit(); await other.signIn('bob', bp);
    await until('kicked', () => bob.status === 'elsewhere');
    await stop(); await until('offline', () => other.status === 'offline'); await start();
    bob = await visit(); await bob.signIn('bob', bp);
    await until('the other finds out', () => ['ended', 'elsewhere'].includes(other.status));
    await alice.say('bob', 'new tab');
    await until('arrives', () => texts(bob, 'alice').at(-1) === '<new tab');
  });
  await step('a password of their own works exactly as typed, and guessing it is cut off', async () => {
    const own = 'Correct Horse-battery 9!';
    const [c] = await join_('olive', own);
    await c.signOut();
    await assert.rejects((await visit()).signIn('olive', own.toLowerCase()), /login/);
    const d = await visit(); await d.signIn('olive', own); await d.leave();
    assert(weak('olive', 'short') && weak('olive', 'aaaaaaaaaaaaaa') && weak('olive', 'my name is olive!') && !weak('olive', own));
    for (let i = 0; i < 20; i++) assert.equal((await raw('login', { user: 'guessme', login: randomBytes(32).toString('base64') })).error, 'login');
    assert.equal((await raw('login', { user: 'guessme', login: randomBytes(32).toString('base64') })).error, 'slow');
  });
  await step('wrong passphrase, used invite, taken name, no account', async () => {
    const c = await visit();
    await assert.rejects(c.signIn('bob', newPassphrase()), /login/);
    await assert.rejects(c.signIn('nobody', newPassphrase()), /login/);
    const invite = await admin('invite');
    await assert.rejects(c.signUp(invite, 'bob', newPassphrase()), /taken/);
    await c.signUp(invite, 'carol', newPassphrase());
    await assert.rejects((await visit()).signUp(invite, 'dave', newPassphrase()), /invite/);
    await assert.rejects(c.add('nobody'), /nobody/);
    await c.add('bob'); await c.say('bob', 'bye'); await c.settled();
    await c.leave();
    assert.equal(await admin('list'), 'alice\nbob\nxavier');
  });
  await step('replaced account: warned, nothing sent until accepted, then it works', async () => {
    await admin('remove/bob');
    await until('bob told', () => bob.status === 'removed');
    [bob, bp] = await join_('bob');
    await bob.add('alice'); await bob.say('alice', 'new me');
    await until('warned', () => alice.peer('bob').changed);
    assert(!texts(alice, 'bob').includes('<new me'));
    assert.deepEqual(alice.code('bob'), bob.code('alice'), 'the warning shows the code for the new key');
    await assert.rejects(alice.say('bob', 'secret'), /changed/);
    await alice.trust('bob');
    await until('held message shown', () => texts(alice, 'bob').at(-1) === '<new me');
    await alice.say('bob', 'ok'); await until('works', () => texts(bob, 'alice').at(-1) === '<ok');
  });

  await step('requests with no or someone else\'s sign-in are refused', async () => {
    for (const call of ['who', 'claim', 'sync', 'security', 'codesOn', 'codesOff', 'passkeyAdd', 'passkeyRemove', 'logout', 'leave', 'stream'])
      for (const token of [undefined, 'A'.repeat(43), 5, {}]) assert.equal((await raw(call, { user: 'bob' }, token)).status, 401);
    const { token } = await raw('login', await login('bob', bp));
    for (const call of ['__proto__', 'constructor', 'toString', 'invite', 'list', '../server.mjs']) { assert((await raw(call, {})).status >= 400); assert.equal((await raw(call, {}, token)).status, 404); }
    for (const p of ['/server.mjs', '/../server.mjs', '/%2e%2e/server.mjs', '/chat.db', '/web/core.js', '/__proto__']) assert.equal((await fetch(base + p)).status, 404);
    for (const p of ['/api/login', '/api/signup', '/api/sync', '/api/']) assert.equal((await fetch(base + p, { method: 'POST', body: '{}' })).status, 404, 'nothing answers outside the lock');
    bob = await visit(); await bob.signIn('bob', bp);
  });
  await step('broken and oversized requests do not stop the server', async () => {
    const post = (path, body) => fetch(base + path, { method: 'POST', body }).then(r => r.status, () => 'cut off');
    for (const body of ['', '{', '<x>', randomBytes(50), randomBytes(1200), randomBytes(40_000)]) for (const path of ['/api/ask', '/api/key']) assert((await post(path, body)) >= 400);
    assert([413, 'cut off'].includes(await post('/api/ask', 'x'.repeat(5e6))));
    const { key } = await (await fetch(`${base}/api/key`, { method: 'POST', body: 'AAAA' })).json();
    for (const text of ['', '{', 'null', '[]', '"x"', '{}', '{"call":"login"}', '{"call":5,"body":{}}', '{"call":"login","body":5}'])
      assert.equal(await post('/api/ask', Buffer.from(crypt('tunnel_seal', { key, text, min: 256 }).body, 'base64')), 400);
    for (const b of [{}, { user: {} }, { user: 'a', login: 1 }, { user: '__proto__', login: 'AAAA' }]) for (const call of ['login', 'signup', 'passkey']) assert.equal((await raw(call, b)).status, 400);
    const { token, tag } = await raw('login', await login('alice', ap));
    for (const b of [{}, { tag, next: 5 }, { tag: 'old', next: 'AAAA', vault: 'AAAA' }, { tag, next: 'AAAA', vault: '<x>' }, { tag, next: 'AAAA', vault: 'AAAA', send: [{ to: 'bob' }] }, { tag, next: 'AAAA', vault: 'AAAA', ack: 'x' }])
      assert((await raw('sync', b, token)).status >= 400);
    // alice's account must be untouched by all of that
    alice = await visit(); await alice.signIn('alice', ap);
    assert(texts(alice, 'bob').includes('>ok'));
  });

  // ---- someone standing between the page and the server, like Cloudflare ----
  await step('the middle sees no names, contacts, sign-in key or message, and every request is the same size', async () => {
    const calls = [], seen = [];
    const middle = createServer(async (req, res) => {
      const parts = []; for await (const p of req) parts.push(p);
      const body = Buffer.concat(parts); calls.push([req.url, body.length]); seen.push(Buffer.from(JSON.stringify(req.headers)), body);
      const r = await fetch(base + req.url, { method: 'POST', body });
      res.writeHead(r.status, { 'content-type': r.headers.get('content-type') });
      try { for await (const p of r.body) { seen.push(Buffer.from(p)); res.write(p); } } catch {}
      res.end();
    }).listen(MIDDLE);
    await sleep(100);
    const opts = { base: `http://127.0.0.1:${MIDDLE}` }, [x, xp] = await join_('nina', undefined, opts), [y, yp] = await join_('omar', undefined, opts);
    await x.add('omar'); await x.say('omar', 'MEETATNINE'); await until('arrives', () => texts(y, 'nina').length === 1);
    await y.say('nina', 'SEEYOUTHERE'); await until('reply', () => texts(x, 'omar').length === 2); await x.settled(); await y.settled();
    const keys = (await fresh())('keys', { user: 'nina', passphrase: xp }), { account, id } = x.state, secrets = ['MEETATNINE', 'SEEYOUTHERE', xp, yp, keys.vault, keys.login, 'nina', 'omar', id.ed, id.curve, JSON.stringify(account).slice(0, 40)];
    await x.leave(); await y.leave(); middle.closeAllConnections(); middle.close();
    const all = Buffer.concat(seen), text = all.toString('latin1'), inside = [...text.matchAll(/[A-Za-z0-9+/]{24,}={0,2}/g)].map(m => Buffer.from(m[0], 'base64').toString('latin1')).join('|');
    const find = s => [text, inside].some(t => t.includes(s) || t.includes(Buffer.from(s).toString('base64').slice(0, -4)) || (s.length > 40 && t.includes(Buffer.from(s, 'base64').toString('latin1'))));
    assert(find('data:') && find('"sig"'), 'the search itself works');
    for (const s of secrets) assert(!find(s), `the middle saw ${s.slice(0, 12)}`);
    assert.deepEqual([...new Set(calls.map(c => c[0]))].sort(), ['/api/ask', '/api/key']);
    assert.equal(new Set(calls.filter(c => c[0] === '/api/ask').map(c => c[1])).size, 1, 'sizes differ');
  });
  await step('the middle cannot pose as the server, play anything back, or sign anyone out', async () => {
    let mode, oldKey; const asked = [];
    const mine = crypt('tunnel_key', {}), middle = createServer(async (req, res) => {
      const parts = []; for await (const p of req) parts.push(p);
      const body = Buffer.concat(parts), send = (status, type, b) => { res.writeHead(status, { 'content-type': type }); res.end(b); };
      if (req.url === '/api/ask') asked.push(body);
      if (mode === 'own key' && req.url === '/api/key') { const k = generateKeyPairSync('ed25519').privateKey; return send(200, 'application/json', JSON.stringify({ key: mine.key, sig: sign(null, `secure-chat/tunnel-key/1|${body}|${mine.key}`, k).toString('base64') })); }
      if (mode === 'old key' && req.url === '/api/key') return send(200, 'application/json', oldKey);
      if (mode === 'refuse' && req.url === '/api/ask') return send(401, 'application/json', '{"error":"token"}');
      if (mode === 'pretend' && req.url === '/api/ask') return send(200, 'application/octet-stream', randomBytes(2100));
      if (mode === 'events' && req.url === '/api/ask') return send(200, 'text/event-stream', `data: ${randomBytes(32).toString('base64')}\n\ndata: {"elsewhere":true}\n\ndata: ${randomBytes(2064).toString('base64')}\n\n`);
      const r = await fetch(base + req.url, { method: 'POST', body });
      if (req.url === '/api/key') { oldKey = await r.text(); return send(200, 'application/json', oldKey); }
      res.writeHead(r.status, { 'content-type': r.headers.get('content-type') });
      try { for await (const p of r.body) res.write(p); } catch {}
      res.end();
    }).listen(MIDDLE);
    await sleep(100);
    const opts = { base: `http://127.0.0.1:${MIDDLE}` }, [x, xp] = await join_('nina', undefined, opts);
    await x.add('alice'); await x.settled();
    const replayed = await Promise.all(asked.map(body => fetch(`${base}/api/ask`, { method: 'POST', body }).then(r => r.status)));
    assert(replayed.length >= 2 && replayed.every(s => s === 409), `played back: ${replayed}`);
    const bent = Buffer.from(asked[0]); bent[bent.length - 5] ^= 1; bent[3] ^= 1;
    assert.equal((await fetch(`${base}/api/ask`, { method: 'POST', body: bent })).status, 409);
    for (mode of ['own key', 'old key']) await assert.rejects((await visit(opts)).signIn('nina', xp), /signature/, mode);
    for (const m of ['refuse', 'pretend', 'events']) {
      mode = undefined; await until('online', () => x.status === 'online');
      mode = m; middle.closeAllConnections(); x.say('alice', m).catch(() => {}); x.add('alice').catch(() => {});
      await sleep(1500); assert.equal(x.status, 'offline', `${m}: waits for the real server, not signed out`);
    }
    mode = undefined; await until('carries on', () => x.status === 'online');
    await x.leave(); middle.closeAllConnections(); middle.close();
  });

  // ---- 2FA ----
  // Checked against the numbers published in RFC 6238, so a server that agrees with this agrees with authenticator apps.
  const digits = (secret, at, n = 6) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(Math.floor(at / 30))); const h = createHmac('sha1', secret).update(b).digest(); return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 10 ** n).padStart(n, '0'); };
  for (const [at, want] of [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']]) assert.equal(digits('12345678901234567890', at, 8), want);
  const now = (codes, off = 0) => digits(codes.secret, Date.now() / 1000 + off * 30), wrong = codes => String((Number(now(codes)) + 1) % 1e6).padStart(6, '0');
  await step('2FA: the passphrase alone is no longer enough, codes work once, and guessing is slowed', async () => {
    let [x, xp] = await join_('nina'); const codes = Chat.newCodes();
    assert.match(codes.recovery, /^([A-Z2-7]{4}-){5}[A-Z2-7]{4}$/);
    const { link, typed, qr } = x.codeLink(codes.secret);
    assert(!link.includes('nina')); assert.equal(typed.replaceAll(' ', '').length, 32); assert(qr.length > 20 && qr.every(l => l.length === qr.length));
    await assert.rejects(x.codesOn(codes, wrong(codes)), /wrong-code/); assert.equal((await x.security()).codes, false);
    const used = now(codes); await x.codesOn(codes, used); assert.equal((await x.security()).codes, true);
    assert.equal((await raw('login', await login('nina', newPassphrase()))).error, 'login', 'a wrong passphrase does not reveal 2FA');
    const ask = await login('nina', xp), refused = await raw('login', ask);
    assert.deepEqual(refused, { status: 403, error: 'code' }, 'and the locked account is not handed over');
    assert.equal(x.status, 'online', 'a half-finished sign-in kicks nobody out');
    assert.equal((await raw('login', { ...ask, code: used })).error, 'wrong-code', 'used already');
    assert.equal((await raw('login', { ...ask, code: now(codes, 5) })).error, 'wrong-code', 'not valid yet');
    x = await visit(); assert.equal(await x.signIn('nina', xp, now(codes, 1)), false);
    assert.equal((await raw('login', { ...ask, code: now(codes, 1) })).error, 'wrong-code', 'used already');
    for (const code of [5, {}, [], ['123456'], '', 'x'.repeat(200)]) assert((await raw('login', { ...ask, code })).status >= 400);
    for (let i = 0; i < 4; i++) await raw('login', { ...ask, code: wrong(codes) });
    assert.equal((await raw('login', { ...ask, code: now(codes) })).error, 'wait');
    // a restart forgets the wait but not the count, and 100 wrong ones end it
    await stop(); const db = new DatabaseSync(DB); assert(db.prepare('SELECT wrong FROM codes').get().wrong >= 5); db.exec('UPDATE codes SET wrong = 100'); db.close(); await start();
    assert.equal((await raw('login', { ...ask, code: now(codes) })).error, 'codes-off');
    await until('back', () => x.status === 'online');
    await assert.rejects(x.codesOff(), /again/, 'a page left open cannot turn it off');
    const y = await visit(); assert.equal(await y.signIn('nina', xp, codes.recovery.toLowerCase()), true);
    assert.equal((await y.security()).codes, false);
    assert.equal((await raw('login', { ...ask, code: codes.recovery })).status, 200, 'off now, so no code is needed');
    await admin('remove/nina');
  });

  // ---- passkeys ----
  await step('passkeys: a real one gets in, every kind of forgery is refused', async () => {
    const home = `http://localhost:${WEB}`, hash = s => createHash('sha256').update(s).digest();
    // A pretend device. `o` bends one thing at a time.
    const device = (type = 'ec', opt = { namedCurve: 'P-256' }) => { const k = generateKeyPairSync(type, opt); return { id: randomBytes(32).toString('base64url'), key: k.privateKey, spki: k.publicKey.export({ type: 'spki', format: 'der' }).toString('base64') }; };
    const proof = (d, challenge, o = {}) => {
      const data = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin: home, crossOrigin: false, ...o.data }));
      const count = Buffer.alloc(4); count.writeUInt32BE(o.count ?? 0);
      const auth = Buffer.concat([hash(o.rp ?? 'localhost'), Buffer.from([o.flags ?? 0x1d]), count]);
      const sig = sign(d.key.asymmetricKeyType === 'ed25519' ? null : 'sha256', Buffer.concat([auth, hash(data)]), o.key ?? d.key);
      return { id: d.id, data: data.toString('base64'), auth: auth.toString('base64'), sig: sig.toString('base64') };
    };
    const challenge = async () => (await raw('challenge', {})).challenge, locked = randomBytes(72).toString('base64');
    let [x, xp] = await join_('nina'); let { token } = await raw('login', await login('nina', xp));
    const add = async (d, o) => raw('passkeyAdd', { ...proof(d, await challenge(), o), spki: d.spki, locked }, token);
    const enter = async (d, o) => raw('passkey', proof(d, await challenge(), o));

    const ec = device(), ed = device('ed25519'), rsa = device('rsa', { modulusLength: 2048 });
    for (const d of [ec, ed, rsa]) assert.equal((await add(d)).status, 200);
    for (const d of [device('ec', { namedCurve: 'P-384' }), device('rsa', { modulusLength: 1024 })]) assert.equal((await add(d)).status, 401, 'weak or unknown kind');
    assert.equal((await add({ ...device(), spki: ec.spki })).status, 401, 'a key they do not have');
    assert.equal((await add({ ...device(), id: ec.id })).status, 400, 'an id that is taken');
    assert.deepEqual((await raw('security', {}, token)).passkeys.sort(), [ec.id, ed.id, rsa.id].sort());

    for (const d of [ec, ed, rsa]) { const r = await enter(d); assert.equal(r.status, 200); assert.equal(r.user, 'nina'); assert.equal(r.locked, locked); token = r.token; }
    const once = await challenge(); assert.equal((await raw('passkey', proof(ec, once))).status, 200); assert.equal((await raw('passkey', proof(ec, once))).status, 401, 'played back');
    const forged = {
      'another site': { data: { origin: 'https://evil.example' } }, 'same site, other port': { data: { origin: 'http://localhost:1' } }, 'inside another page': { data: { crossOrigin: true } }, 'inside another page, quietly': { data: { topOrigin: 'https://evil.example' } },
      'a registration': { data: { type: 'webauthn.create' } }, 'an invented challenge': { data: { challenge: randomBytes(32).toString('base64url') } }, 'no challenge': { data: { challenge: undefined } },
      'another site id': { rp: 'evil.example' }, 'nobody there': { flags: 0x1c }, 'nobody checked': { flags: 0x19 }, 'impossible flags': { flags: 0x15 }, 'another key': { key: device().key },
    };
    for (const [what, o] of Object.entries(forged)) assert.equal((await enter(ec, o)).status, 401, what);
    assert.equal((await enter(device())).status, 401, 'never added');
    const bent = proof(ec, await challenge()); bent.auth = `A${bent.auth.slice(1)}`; assert.equal((await raw('passkey', bent)).status, 401);
    assert.equal((await enter(ec, { count: 5 })).status, 200); for (const count of [5, 4, 0]) assert.equal((await enter(ec, { count })).status, 401, 'a copied security key');

    ({ token } = await enter(ed));
    const codes = Chat.newCodes(); await raw('codesOn', { secret: codes.secret.toBase64?.() ?? Buffer.from(codes.secret).toString('base64'), recovery: codes.recovery.replaceAll('-', ''), code: now(codes) }, token);
    const r = await enter(ed); assert.equal(r.status, 200, 'a passkey is both steps'); token = r.token;
    await stop(); await start();
    for (const [call, b] of [['passkeyRemove', { id: ed.id }], ['codesOff', {}], ['codesOn', {}]]) assert.equal((await raw(call, b, token)).error, 'again', `${call} from a page left open`);
    assert.equal((await add(device())).error, 'again');
    ({ token } = await enter(ed));
    const [z, zp] = await join_('zoe'), zoe = (await raw('login', await login('zoe', zp))).token;
    await raw('passkeyRemove', { id: ed.id }, zoe); assert.equal((await enter(ed)).status, 200, "someone else can't remove it");
    ({ token } = await enter(ed)); await raw('passkeyRemove', { id: ed.id }, token); assert.equal((await enter(ed)).status, 401, 'removed');
    ({ token } = await enter(rsa)); for (let i = 0; i < 8; i++) assert.equal((await add(device())).status, 200); assert.equal((await add(device())).error, 'passkeys-full');
    await admin('remove/nina'); await admin('remove/zoe'); assert.equal((await enter(rsa)).status, 401, 'gone with the account');
    await stop(); const db = new DatabaseSync(DB); for (const t of ['codes', 'passkeys']) assert.equal(db.prepare(`SELECT count(*) AS n FROM ${t}`).get().n, 0); db.close(); await start();
  });

  await step('dishonest server: altered, swapped, repeated and misdirected messages', async () => {
    // Owns the site's key, so the page trusts it, and passes things on to the real server after changing them.
    let mode = null, kept, mallory, mallorysKey, box;
    const { privateKey, publicKey } = generateKeyPairSync('ed25519'), own = crypt('tunnel_key', {}), onward = new Tunnel(crypt, base, site);
    const evil = createServer(async (req, res) => {
      const parts = []; for await (const p of req) parts.push(p);
      const got = Buffer.concat(parts);
      if (req.url === '/api/key') return res.end(JSON.stringify({ key: own.key, sig: sign(null, `secure-chat/tunnel-key/1|${got}|${own.key}`, privateKey).toString('base64') }));
      const { text, answer } = crypt('tunnel_open', { private: own.private, body: got.toString('base64') }), { call, body, token } = JSON.parse(text), nonce = randomBytes(32).toString('base64');
      const lock = (o, n, last) => crypt('answer_seal', { answer, nonce, n, last, text: JSON.stringify(o), min: 2048 }).body;
      if (call !== 'stream') {
        let status = 200, out;
        try { out = await onward.call(call, body, token); } catch (e) { status = e.status; out = { error: e.message }; }
        if (mode === 'swap' && /who|claim/.test(call) && out.id?.user === 'bob') out = { ...out, id: { ...mallorysKey, user: 'bob' } };
        return res.end(Buffer.concat([Buffer.from(nonce, 'base64'), Buffer.from(lock({ status, out }, 0, true), 'base64')]));
      }
      res.writeHead(200, { 'content-type': 'text/event-stream' }); res.write(`data: ${nonce}\n\n`);
      let n = 0; box = e => res.write(`data: ${lock(e, n++, false)}\n\n`);
      try {
        for await (const events of onward.stream(token)) for (const e of events) {
          if (e.message && !mode) kept = structuredClone(e);
          if (e.message && mode === 'alter') { const b = Buffer.from(e.message.body, 'base64'); b[b.length - 30] ^= 1; e.message.body = b.toString('base64'); }
          if (e.message && mode === 'rename') e.message.from = 'bob';
          box(e);
        }
      } catch {}
      res.end();
    }).listen(EVIL);
    await sleep(200);
    const [eve, evesPass] = await join_('eve'); await eve.signOut();
    const evilSite = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
    const v = await visit({ base: `http://127.0.0.1:${EVIL}`, site: evilSite }); await v.signIn('eve', evesPass);
    await v.add('bob'); await v.say('bob', 'a'); await until('a', () => texts(bob, 'eve').at(-1) === '<a');
    await bob.say('eve', 'b'); await until('b', () => texts(v, 'bob').length === 2); await until('a delivered', () => last(v, 'bob') === 'got');

    const before = texts(v, 'bob').length;
    box(kept); await sleep(500);
    box({ message: { ...kept.message, id: 'AAAAAAAAAAAAAAAAAAAAAA==' } });
    await until('replay under a new id is unreadable', () => texts(v, 'bob').length === before + 1);
    assert.equal(texts(v, 'bob').at(-1), '<UNREADABLE');

    mode = 'alter'; await bob.say('eve', 'pay 10');
    await until('altered', () => texts(v, 'bob').length === before + 2);
    assert.equal(texts(v, 'bob').at(-1), '<UNREADABLE');
    [mallory] = await join_('mallory'); mallorysKey = mallory.state.id;
    mode = 'rename'; await mallory.add('eve'); await mallory.say('eve', 'it is bob');
    await until('renamed', () => texts(v, 'bob').length === before + 3);
    assert.equal(texts(v, 'bob').at(-1), '<UNREADABLE');
    mode = 'swap';
    await assert.rejects(v.add('bob'), /signature/);
    mode = null; await bob.say('eve', 'still fine');
    await until('recovers', () => texts(v, 'bob').at(-1) === '<still fine');
    await v.signOut(); evil.closeAllConnections(); evil.close();
  });

  await step('no invite: refused when closed, allowed when open, limited either way', async () => {
    const c = await visit();
    await assert.rejects(c.signUp('', 'walkin', newPassphrase()), /invite/);
    assert(!(await (await fetch(base)).text()).includes('data-open'));
    await stop(); open = '1'; await start();
    assert((await (await fetch(base)).text()).includes(' data-open>'));
    await c.signUp('', 'walkin', newPassphrase());
    const r = n => randomBytes(n).toString('base64'), fake = n => ({ user: `fill-${n}`, login: r(32), id: { ed: r(32), curve: r(32), sig: r(64) }, fallback: { key: r(32), sig: r(64) }, otks: [], vault: r(300), tag: r(16) });
    const got = []; for (let i = 0; i < 32; i++) got.push((await raw('signup', fake(i))).status);
    assert.equal(got.filter(s => s === 200).length, 29); assert.equal(got.at(-1), 429);
    const late = await visit();
    await assert.rejects(late.signUp('', 'latecomer', newPassphrase()), /busy/);
    await late.signUp(await admin('invite'), 'latecomer', newPassphrase()); // an invite still works
    await late.leave(); await c.leave();
    for (let i = 0; i < 29; i++) await admin(`remove/fill-${i}`);
  });
  await step('a stranger gets ten messages and no receipts until answered, and a block holds', async () => {
    const [host] = await join_('host'), [pest] = await join_('pest');
    await pest.add('host');
    for (let i = 0; i < 14; i++) await pest.say('host', `n${i}`);
    await until('first ten', () => texts(host, 'pest').length === 10); await sleep(600);
    assert.equal(texts(host, 'pest').length, 10);
    assert(pest.state.log.every(m => m.st !== 'got'), 'a stranger must not learn that you are here');
    await host.say('pest', 'who is this?');
    await until('receipts', () => pest.state.log.filter(m => m.st === 'got').length === 10);
    host.block('pest'); await host.settled();
    assert.equal(texts(host, 'pest').length, 0);
    await pest.say('host', 'let me in'); await sleep(600);
    assert.equal(texts(host, 'pest').length, 0); assert(host.peer('pest').hidden);
    await host.add('pest'); await pest.say('host', 'thanks');
    await until('unblocked', () => texts(host, 'pest').at(-1) === '<thanks');
    assert(!texts(host, 'pest').includes('<UNREADABLE'));
    await host.leave(); await pest.leave();
  });
  await step('one person cannot fill the queue of someone who is away', async () => {
    const [away, awayPass] = await join_('away'), [keen] = await join_('keen'), [other] = await join_('other');
    await away.signOut();
    await keen.add('away'); await other.add('away');
    for (let i = 0; i < 130; i++) keen.say('away', `k${i}`);
    await keen.settled(); await other.say('away', 'mine'); await other.settled();
    assert.equal(keen.state.log.filter(m => m.st === 'sent').length, 100);
    assert.equal(last(other, 'away'), 'sent');
    const order = texts(keen, 'away').map(t => t.slice(1));
    const back = await visit(); await back.signIn('away', awayPass); await back.add('keen');
    await keen.say('away', 'k130'); order.push('k130');
    await until('the rest follow once there is room', () => texts(back, 'keen').length === 131);
    assert.deepEqual(texts(back, 'keen').map(t => t.slice(1)), order, 'all readable, in order');
    await back.signOut();
    await keen.leave(); await other.leave(); await admin('remove/away');
  });
  await step('the server changes its keys over and over: nobody notices', async () => {
    const before = texts(bob, 'alice').length, off = []; turn = 150; await stop(); await start(); await until('back', () => alice.status === 'online' && bob.status === 'online');
    const watch = setInterval(() => { for (const c of [alice, bob]) if (c.status !== 'online') off.push(c.status); }, 5);
    for (let i = 0; i < 60; i++) { await alice.say('bob', `k${i}`); await sleep(50); }
    await until('all', () => texts(bob, 'alice').length === before + 60);
    assert.deepEqual(texts(bob, 'alice').slice(-60), Array.from({ length: 60 }, (_, i) => `<k${i}`));
    clearInterval(watch); assert.deepEqual(off, []);
    turn = 600_000; await stop(); await start();
  });
  await step('300 messages with the connection dropping', async () => {
    const before = texts(bob, 'alice').length;
    for (let i = 0; i < 300; i++) { await alice.say('bob', `n${i}`); if (i === 100 || i === 200) { await stop(); await start(); } }
    await until('all', () => texts(bob, 'alice').length === before + 300);
    assert.deepEqual(texts(bob, 'alice').slice(-300), Array.from({ length: 300 }, (_, i) => `<n${i}`));
    await until('all delivered', () => alice.state.log.every(m => !m.me || m.st === 'got'));
  });

  await step('nothing readable on disk, nothing printed', async () => {
    await alice.say('bob', 'FINDME-plaintext'); await alice.settled(); await until('in', () => texts(bob, 'alice').at(-1).includes('FINDME'));
    await bob.settled();
    const file = readFileSync(DB, 'latin1');
    for (const s of ['FINDME', 'hi bob', ap, bp, '127.0.0.1', alice.state.id && JSON.stringify(alice.state.account).slice(0, 60)]) assert(!file.includes(s), `found ${s.slice(0, 12)} on disk`);
    assert.equal(out, '');
  });
  console.log('all passed');
} catch (e) { console.error('FAIL', e, out); process.exitCode = 1; }
finally { await stop(); await sleep(200); rmSync(dir, { recursive: true, force: true }); process.exit(); }

// What someone with the real passphrase would send.
async function login(user, passphrase) { return { user, login: (await fresh())('keys', { user, passphrase: cleanPassphrase(passphrase) }).login }; }
