// Everything except the screen: encryption calls, the account, and talking to the server.
// Nothing is stored on the device. The account lives on the server, locked with a key only the passphrase gives.
import words from './words.js';

export const NAME = /^[a-z0-9](?:[a-z0-9-]{1,22}[a-z0-9])$/;
export const MAX_TEXT = 4000;
const KEEP = 7 * 86_400_000, KEEP_COUNT = 500, KEEP_CHARS = 400_000, SEEN = 300, WAITING = 400_000, BATCH = 400_000;
// Anyone can write to anyone. People you haven't answered get room to say hello, not to push out your other chats.
const STRANGERS = 25, HELLO = 10;

export async function loadCrypto(wasm) {
  const module = await WebAssembly.compile(wasm);
  return async () => {
    let memory;
    const random = (ptr, len) => {
      for (let i = 0; i < len; i += 65536) crypto.getRandomValues(new Uint8Array(memory.buffer, (ptr >>> 0) + i, Math.min(65536, len - i)));
    };
    const { exports: x } = await WebAssembly.instantiate(module, { env: { random } });
    memory = x.memory;
    return (op, args) => {
      const input = new TextEncoder().encode(JSON.stringify({ [op]: args }));
      const at = x.alloc(input.length) >>> 0;
      new Uint8Array(memory.buffer, at, input.length).set(input);
      const out = x.call(at, input.length);
      x.free(at, input.length);
      const ptr = Number(BigInt.asUintN(64, out) >> 32n), len = Number(out & 0xffffffffn);
      const r = JSON.parse(new TextDecoder().decode(new Uint8Array(memory.buffer, ptr, len)));
      x.free(ptr, len);
      if (!r.ok) throw new Error(r.err);
      return r.ok;
    };
  };
}

const to64 = bytes => { let s = ''; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s); };
const from64 = s => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
const randomBytes = n => crypto.getRandomValues(new Uint8Array(n));
const random = n => to64(randomBytes(n));
const base32 = bytes => Array.from(bytes, b => b.toString(2).padStart(8, '0')).join('').match(/.{5}/g).map(b => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(b, 2)]).join('');
// Six words from 2048 is 66 bits, too many to guess even with a copy of the locked account.
export const newPassphrase = () => Array.from(crypto.getRandomValues(new Uint16Array(6)), n => words[n % 2048]).join(' ');
// Six words from the list are forgiven capitals, hyphens and spaces. Anything else is someone's own password, taken as typed.
export const cleanPassphrase = s => {
  const six = s.toLowerCase().trim().split(/[\s-]+/);
  return six.length === 6 && six.every(w => words.includes(w)) ? six.join(' ') : s.normalize('NFC');
};
export const MIN_OWN = 12;
// Why a password of their own won't do, or nothing. The server only ever sees a key made from it, so this can only be checked here.
export const weak = (user, s) => s.length < MIN_OWN ? `Use at least ${MIN_OWN} characters.`
  : new Set(s.toLowerCase()).size < 5 ? 'Too repetitive. Mix in more different characters.'
  : s.toLowerCase().includes(user) ? "Don't put your username in it." : '';
const sleep = ms => new Promise(r => setTimeout(r, ms));

export class ApiError extends Error { constructor(status, code) { super(code); this.status = status; } }
class Ended extends Error {}

// Everything goes through here, locked to a key only the server has, on top of HTTPS. Whoever carries the traffic can't read
// names, contacts or the sign-in key, and every request looks alike. `site` is the server's own key, which came with the page.
export class Tunnel {
  #c; #base; #site; #key; #size = 32 * 1024;
  constructor(c, base, site) { this.#c = c; this.#base = base; this.#site = site; }
  async #post(path, body, signal) {
    const r = await fetch(this.#base + path, { method: 'POST', body, signal, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { 'content-type': 'application/octet-stream' } });
    // Nothing that arrives outside the lock is believed, beyond "that didn't work".
    if (!r.ok) throw new ApiError(503, (await r.json().catch(() => ({}))).error === 'key' ? 'key' : 'server');
    return r;
  }
  async #ask(call, body, token, signal) {
    for (let tries = 0; ; tries++) {
      if (!this.#key) {
        const nonce = random(32), { key, sig } = await (await this.#post('/api/key', nonce, signal)).json();
        this.#c('tunnel_check', { site: this.#site, nonce, key, sig });
        this.#key = key;
      }
      const used = this.#key;
      const { body: sealed, answer, size } = this.#c('tunnel_seal', { key: used, text: JSON.stringify({ call, body, token }), min: this.#size });
      this.#size = size; // once one has been big, they all are, so looking someone up never stands out from sending
      try { return [await this.#post('/api/ask', from64(sealed), signal), answer]; }
      catch (e) {
        if (!(e instanceof ApiError) || e.message !== 'key' || tries === 2) throw e;
        if (this.#key === used) this.#key = undefined; // the server changes its key every few minutes
      }
    }
  }
  async call(call, body, token) { return this.#read(...await this.#ask(call, body, token, AbortSignal.timeout(120_000))); }
  async #read(r, answer) {
    const bytes = new Uint8Array(await r.arrayBuffer());
    const { status, out } = JSON.parse(this.#c('answer_open', { answer, nonce: to64(bytes.subarray(0, 32)), n: 0, last: true, body: to64(bytes.subarray(32)) }).text);
    if (status !== 200) throw new ApiError(status, out.error);
    return out;
  }
  // Events as they come. Each has its number locked in, so one that's missing, repeated or moved stops it.
  async *stream(token, signal) {
    const [r, answer] = await this.#ask('stream', {}, token, signal);
    if (!r.headers.get('content-type')?.startsWith('text/event-stream')) return this.#read(r, answer); // refused
    const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
    let text = '', nonce, n = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      text += value;
      const lines = text.split('\n\n');
      text = lines.pop();
      const events = [];
      for (const l of lines) {
        if (!l.startsWith('data: ')) continue;
        if (!nonce) nonce = l.slice(6);
        else events.push(JSON.parse(this.#c('answer_open', { answer, nonce, n: n++, last: false, body: l.slice(6) }).text));
      }
      yield events;
    }
  }
}

// ---- passkeys ----
// A passkey signs in, and also gives a secret of its own (the "prf" extension) that unlocks the account. Devices that can't
// give that secret can't be used. The input is the same for everyone, because we don't know who it is until after they've signed in.
const SECRET = { prf: { eval: { first: new TextEncoder().encode('secure-chat/passkey-input/1') } } };
async function usePasskey(challenge, id) {
  const p = await navigator.credentials.get({ publicKey: {
    challenge: from64(challenge), rpId: location.hostname, userVerification: 'required', extensions: SECRET,
    allowCredentials: id ? [{ type: 'public-key', id: from64(id) }] : [],
  } });
  const prf = p.getClientExtensionResults().prf?.results?.first, { clientDataJSON, authenticatorData, signature } = p.response;
  if (!prf) throw new ApiError(400, 'prf');
  return { prf: to64(prf), proof: { id: p.id, data: to64(clientDataJSON), auth: to64(authenticatorData), sig: to64(signature) } };
}

export class Chat {
  status = 'online'; // online, offline, elsewhere, removed, ended, closed
  #net; #fresh; #c; #key; #token; #tag; #changed; #abort;
  #ack = []; #send = []; #newKeys = null; #dirty = false; #flushing = null; #held = []; #work = Promise.resolve();
  #heard = 0;
  #full = new Map(); // people the server has no more room for -> { wait, timer }. Their messages hold back, in order, until it has.

  static async open(fresh, { base = '', site, changed = () => {} } = {}) {
    const chat = new Chat();
    chat.#fresh = fresh; chat.#changed = changed; chat.#c = await fresh();
    chat.#net = new Tunnel(chat.#c, base, site);
    return chat;
  }

  // ---- account ----
  async #unlock(user, passphrase) {
    // Own instance, so the 64 MB this needs can be given back afterwards.
    const { login, vault } = (await this.#fresh())('keys', { user, passphrase: cleanPassphrase(passphrase) });
    this.#key = vault;
    return login;
  }
  async signUp(invite, user, passphrase) {
    const login = await this.#unlock(user, passphrase);
    const { account, ...id } = this.#c('new_account', { user });
    const k = this.#c('more_keys', { account, user, count: 50, fallback: true });
    this.state = { v: 1, account: k.account, id: { user, ...id }, peers: [], log: [] };
    this.#tag = random(16);
    const r = await this.#net.call('signup', { invite: invite || undefined, user, login, id, fallback: k.fallback, otks: k.otks, vault: this.#seal(), tag: this.#tag });
    this.#token = r.token;
    this.#stream();
  }
  // True if a recovery code was used, which turned 2FA off.
  async signIn(user, passphrase, code) {
    const login = await this.#unlock(user, passphrase);
    const r = await this.#net.call('login', { user, login, code });
    this.#load(r, user);
    this.#stream();
    return r.recovered;
  }
  async signInWithPasskey() {
    const { challenge } = await this.#net.call('challenge', {});
    const { prf, proof } = await usePasskey(challenge);
    const r = await this.#net.call('passkey', proof);
    this.#key = this.#c('passkey_unlock', { prf, user: r.user, locked: r.locked }).key;
    this.#load(r, r.user);
    this.#stream();
  }
  #seal() { return this.#c('seal', { key: this.#key, user: this.state.id.user, text: JSON.stringify(this.state) }).sealed; }
  #load(r, user) {
    const state = JSON.parse(this.#c('open', { key: this.#key, user, sealed: r.vault }).text);
    if (state.v !== 1 || state.id.user !== user) throw new Error('not this account');
    this.state = state; this.#token = r.token; this.#tag = r.tag;
    this.#prune();
  }
  #topUp({ otks, fallback }) {
    if (otks > 25 && !fallback) return;
    const k = this.#c('more_keys', { account: this.state.account, user: this.state.id.user, count: 50, fallback });
    this.state.account = k.account;
    this.#newKeys = { otks: k.otks, fallback: fallback ? k.fallback : undefined };
    this.#flush();
  }
  #prune() {
    const old = Date.now() - KEEP, { state } = this, drop = new Set();
    let count = 0, chars = 0;
    for (const m of state.log.toReversed()) if (m.kept < old || ++count > KEEP_COUNT || (chars += m.text?.length ?? 0) > KEEP_CHARS) drop.add(m.id);
    if (!drop.size) return;
    state.log = state.log.filter(m => !drop.has(m.id));
    for (const p of state.peers) p.out = p.out.filter(m => !drop.has(m.id));
    this.#dirty = true;
  }

  // ---- server ----
  // Keeps trying through dropped connections and server restarts.
  async #call(call, body) {
    for (let wait = 1000; ; wait = Math.min(wait * 2, 15_000)) {
      if (this.#stopped) throw new Ended();
      try { const r = await this.#net.call(call, body, this.#token); this.#say('online'); return r; }
      catch (e) {
        if (e instanceof ApiError && (e.message === 'token' || e.message === 'stale')) { this.#stop('ended'); throw new Ended(); }
        if (e instanceof ApiError && e.status < 500) throw e;
        this.#say('offline');
        await sleep(wait);
      }
    }
  }
  get #stopped() { return ['elsewhere', 'removed', 'ended', 'closed'].includes(this.status); }
  #say(status) { if (!this.#stopped && this.status !== status) { this.status = status; this.#changed(); } }
  #stop(status) { this.#say(status); this.#abort?.abort(); this.#key = null; }

  async #stream() {
    for (let wait = 1000; !this.#stopped; wait = Math.min(wait * 2, 15_000)) {
      this.#abort = new AbortController();
      let quiet, again = false;
      const alive = () => { this.#heard = Date.now(); clearTimeout(quiet); quiet = setTimeout(() => this.#abort.abort(), 60_000); };
      try {
        alive();
        for await (const events of this.#net.stream(this.#token, this.#abort.signal)) {
          alive();
          for (const e of events) {
            if (e.elsewhere) return this.#stop('elsewhere');
            if (e.removed) return this.#stop('removed');
            if (e.again) again = true; // the server is changing its keys
            if (e.ready) { this.#say('online'); wait = 1000; this.#do(() => this.#topUp(e.ready)).catch(() => {}); this.#resend(); }
          }
          const messages = events.map(e => e.message).filter(Boolean);
          if (messages.length) this.#do(() => this.#receive(messages)).catch(() => {});
        }
      } catch (e) { if (e instanceof ApiError && e.message === 'token') return this.#stop('ended'); }
      finally { clearTimeout(quiet); }
      if (this.#stopped) return;
      if (again) continue;
      this.#say('offline');
      await sleep(wait);
    }
  }
  // A phone can come back from sleep holding a dead connection.
  wake() { if (Date.now() - this.#heard > 30_000) this.#abort?.abort(); }

  // One job at a time, so no two ever work from the same encryption state.
  #do(job) {
    const run = this.#work.then(() => { if (this.#stopped) throw new Ended(); return job(); });
    this.#work = run.catch(e => { if (!(e instanceof Ended) && !(e instanceof ApiError)) console.error(e); });
    return run;
  }
  // Saves the locked account and sends what goes with it in one request.
  #flush() {
    this.#changed();
    return this.#flushing ??= (async () => {
      await null; // lets several changes made together go out together
      try {
        while (this.#dirty || this.#ack.length || this.#send.length || this.#newKeys) {
          let n = 0, size = 0;
          while (n < this.#send.length && n < 400 && (size += this.#send[n].body.length) < BATCH) n++;
          const body = { tag: this.#tag, next: random(16), vault: this.#seal(), ack: this.#ack.splice(0, 400), send: this.#send.splice(0, Math.max(n, 1)), ...this.#newKeys };
          this.#newKeys = null; this.#dirty = false;
          const { sent } = await this.#call('sync', body);
          this.#tag = body.next;
          const full = new Set(), tried = new Set();
          for (const m of body.send) {
            const peer = this.peer(m.to), mine = this.state.log.find(x => x.id === m.id && x.me);
            if (sent[m.id] === 'ok' && mine?.st === 'wait') mine.st = 'sent';
            if (sent[m.id] === 'gone' && peer) peer.gone = true;
            if (sent[m.id] === 'full') full.add(m.to); else tried.add(m.to);
            if (sent[m.id] === 'changed' && peer && !peer.changed) this.#do(() => this.#recheck(peer)).catch(() => {});
          }
          for (const user of full) this.#later(user);
          for (const user of tried) if (!full.has(user) && this.#full.delete(user)) this.#resend(user);
          this.#changed();
        }
      } catch (e) { if (!(e instanceof Ended)) console.error(e); }
      finally { this.#flushing = null; }
    })();
  }
  // Everything undelivered, oldest first. For one person: only what the server hasn't taken yet.
  #resend(only) {
    for (const p of this.state.peers) {
      if (p.changed || (only && p.user !== only)) continue;
      const out = only ? p.out.filter(m => this.state.log.find(x => x.id === m.id)?.st === 'wait') : p.out, ids = new Set(out.map(m => m.id));
      this.#send = [...this.#send.filter(m => !ids.has(m.id)), ...out.map(m => ({ ...m, to: p.user, ed: p.id.ed }))];
    }
    this.#flush();
  }
  #later(user) {
    const last = this.#full.get(user), wait = Math.min((last?.wait ?? 500) * 2, 300_000);
    clearTimeout(last?.timer);
    this.#send = this.#send.filter(m => m.to !== user);
    this.#full.set(user, { wait, timer: setTimeout(() => { if (!this.#stopped) this.#resend(user); }, wait) });
  }

  // ---- people ----
  peer(user) { return this.state.peers.find(p => p.user === user); }
  async #lookUp(user) {
    const { id } = await this.#call('who', { user });
    if (id.user !== user) throw new Error('wrong name');
    this.#c('check_peer', { peer: id });
    return id;
  }
  #pin(user, id) {
    const p = { user, id, known: false, blocked: false, checked: false, changed: null, gone: false, hidden: false, unread: 0, sessions: [], out: [], seen: [] };
    this.state.peers.push(p);
    return p;
  }
  add(user) {
    return this.#do(async () => {
      if (user === this.state.id.user) throw new ApiError(400, 'self');
      const id = await this.#lookUp(user), p = this.peer(user);
      if (!p) this.#pin(user, id).known = true;
      else { p.blocked = false; p.hidden = false; p.gone = false; if (id.ed !== p.id.ed || id.curve !== p.id.curve) p.changed = id; else await this.#greet(p); }
      this.#dirty = true; this.#flush();
    });
  }
  async #recheck(p) {
    const id = await this.#lookUp(p.user);
    p.gone = false;
    if (id.ed === p.id.ed && id.curve === p.id.curve) return false;
    p.changed = id; p.checked = false; this.#dirty = true; this.#flush();
    return true;
  }
  code(user) { const p = this.peer(user); return this.#c('safety_code', { a: this.state.id, b: p.changed ?? p.id }).code; }
  setChecked(user, yes) { const p = this.peer(user); p.checked = yes; this.#dirty = true; this.#flush(); }
  read(user) { const p = this.peer(user); if (p?.unread) { p.unread = 0; this.#dirty = true; } }
  // Keeps the person's key, so a swapped key is still noticed if they write again.
  clear(user) {
    const p = this.peer(user);
    this.state.log = this.state.log.filter(m => m.peer !== p.user);
    Object.assign(p, { hidden: true, unread: 0, out: [] });
    this.#dirty = true; this.#flush();
  }
  // Strangers get no receipts, because those would show them when you're here. Once you add or answer someone they get the ones they missed.
  async #greet(p) {
    if (p.known) return;
    p.known = true;
    const ids = this.state.log.filter(m => m.peer === p.user && !m.me && !m.bad).map(m => m.id);
    if (ids.length) await this.#encrypt(p, { k: 'r', ids });
  }
  // Happens here, not on the server, which never learns who blocked whom. Adding them again undoes it.
  block(user) { Object.assign(this.peer(user), { blocked: true, known: false }); this.clear(user); }
  trust(user) {
    return this.#do(async () => {
      const p = this.peer(user);
      if (!p?.changed) return;
      Object.assign(p, { id: p.changed, changed: null, checked: false, gone: false, sessions: [], out: [] });
      for (const m of this.state.log.filter(m => m.me && m.peer === p.user && m.st !== 'got')) await this.#encrypt(p, { k: 'm', text: m.text, t: m.at }, m.id);
      const held = this.#held.filter(m => m.from === p.user);
      this.#held = this.#held.filter(m => m.from !== p.user);
      this.#dirty = true;
      await this.#receive(held);
    });
  }

  // ---- messages ----
  async #encrypt(p, content, id = random(16)) {
    if (!p.sessions.length) {
      const r = await this.#call('claim', { user: p.user });
      if (r.id.ed !== p.id.ed || r.id.curve !== p.id.curve) { await this.#recheck(p); throw new ApiError(409, 'changed'); }
      p.sessions = [this.#c('start', { account: this.state.account, peer: p.id, otk: r.otk }).session];
    }
    const { id: me } = this.state;
    const text = JSON.stringify({ ...content, id, from: me.user, to: p.user, fromKey: me.ed, toKey: p.id.ed });
    const { session, kind, body } = this.#c('encrypt', { session: p.sessions[0], text });
    p.sessions[0] = session;
    if (content.k === 'm') p.out.push({ id, kind, body });
    if (!this.#full.has(p.user)) this.#send.push({ id, kind, body, to: p.user, ed: p.id.ed });
    this.#dirty = true;
  }
  say(user, text) {
    return this.#do(async () => {
      const p = this.peer(user);
      if (p.changed) throw new ApiError(409, 'changed');
      if (this.state.peers.flatMap(x => x.out).reduce((n, m) => n + m.body.length, 0) > WAITING) throw new ApiError(429, 'waiting');
      await this.#greet(p);
      const id = random(16), at = Date.now();
      await this.#encrypt(p, { k: 'm', text: text.slice(0, MAX_TEXT), t: at }, id);
      this.state.log.push({ id, peer: p.user, me: true, text: text.slice(0, MAX_TEXT), at, kept: at, st: 'wait' });
      this.#prune();
      this.#flush();
    });
  }
  async #receive(messages) {
    const receipts = new Map();
    const got = (p, id) => p.known && receipts.set(p, [...(receipts.get(p) ?? []), id]);
    for (const m of messages) {
      let p = this.peer(m.from);
      if (!p) {
        if (!NAME.test(m.from) || this.state.peers.filter(x => !x.known && !x.blocked && !x.hidden).length >= STRANGERS) { this.#ack.push(m.id); continue; }
        try { p = this.#pin(m.from, await this.#lookUp(m.from)); }
        catch (e) { if (e instanceof Ended) throw e; this.#ack.push(m.id); continue; }
      }
      if (p.blocked) { this.#ack.push(m.id); continue; }
      if (p.seen.includes(m.id)) { this.#ack.push(m.id); if (!p.changed) got(p, m.id); continue; }
      if (!p.known && this.state.log.filter(x => x.peer === p.user).length >= HELLO) { this.#ack.push(m.id); continue; }
      if (p.changed) { this.#held.push(m); continue; }
      let inner;
      try {
        const r = this.#c('decrypt', { account: this.state.account, sessions: p.sessions, curve: p.id.curve, kind: m.kind, body: m.body });
        this.state.account = r.account; p.sessions = r.sessions; this.#dirty = true;
        inner = JSON.parse(r.text);
        // The encryption proves which key wrote this. These prove it was written to us, as this message.
        const { id: me } = this.state;
        if (inner.id !== m.id || inner.from !== p.user || inner.to !== me.user || inner.fromKey !== p.id.ed || inner.toKey !== me.ed) throw new Error('not meant for this chat');
      } catch {
        if (await this.#recheck(p).catch(e => { if (e instanceof Ended) throw e; })) { this.#held.push(m); continue; }
        inner = { k: 'bad' };
      }
      this.#ack.push(m.id);
      p.seen = [...p.seen, m.id].slice(-SEEN);
      if (inner.k === 'r' && Array.isArray(inner.ids)) {
        p.out = p.out.filter(x => !inner.ids.includes(x.id));
        for (const x of this.state.log) if (x.me && x.peer === p.user && inner.ids.includes(x.id)) x.st = 'got';
      } else {
        const now = Date.now(), ok = inner.k === 'm' && typeof inner.text === 'string';
        this.state.log.push({ id: m.id, peer: p.user, me: false, ...(ok ? { text: inner.text.slice(0, MAX_TEXT) } : { bad: true }), at: Math.min(Number(inner.t) || now, now), kept: now });
        p.hidden = false; p.unread++;
        if (ok) got(p, m.id);
      }
    }
    for (const [p, ids] of receipts) await this.#encrypt(p, { k: 'r', ids }).catch(e => { if (e instanceof Ended) throw e; });
    this.#prune();
    this.#flush();
  }

  // ---- security ----
  // Two lines for 2FA: what the authenticator app needs, and what to keep in case it's lost.
  static newCodes() { return { secret: randomBytes(20), recovery: base32(randomBytes(15)).match(/.{4}/g).join('-') }; }
  // The label has no username in it, because authenticator apps often copy their list to a cloud account.
  codeLink(secret) { const link = `otpauth://totp/Private%20chat?secret=${base32(secret)}&issuer=Private%20chat`; return { link, typed: base32(secret).match(/.{4}/g).join(' '), qr: this.#c('qr', { text: link }).lines }; }
  async security() {
    const r = await this.#call('security', {}), names = this.state.passkeys ?? {};
    return { codes: r.codes, passkeys: r.passkeys.map(id => ({ id, added: names[id] })) };
  }
  codesOn({ secret, recovery }, code) { return this.#call('codesOn', { secret: to64(secret), recovery: recovery.replaceAll('-', ''), code }); }
  codesOff() { return this.#call('codesOff', {}); }
  // Two steps, each from its own click, because Safari wants one for each time it asks for a fingerprint.
  async makePasskey() {
    const { passkeys } = await this.security();
    const day = new Date().toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }), name = `Private chat, added ${day}`;
    const p = await navigator.credentials.create({ publicKey: {
      rp: { id: location.hostname, name: 'Private chat' },
      user: { id: randomBytes(32), name, displayName: name }, // no username: devices show this, and copy it to a cloud account
      challenge: randomBytes(32), // nothing to check yet: trying the passkey out, next, is what proves it
      pubKeyCredParams: [-7, -8, -257].map(alg => ({ type: 'public-key', alg })),
      authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
      excludeCredentials: passkeys.map(k => ({ type: 'public-key', id: from64(k.id) })),
      attestation: 'none', extensions: { prf: {} },
    } });
    if (p.getClientExtensionResults().prf?.enabled === false) throw new ApiError(400, 'prf');
    return { id: p.id, spki: to64(p.response.getPublicKey()) };
  }
  async keepPasskey({ id, spki }) {
    const { challenge } = await this.#call('challenge', {});
    const { prf, proof } = await usePasskey(challenge, id);
    const { locked } = this.#c('passkey_lock', { prf, user: this.state.id.user, key: this.#key });
    await this.#call('passkeyAdd', { ...proof, spki, locked });
    this.state.passkeys = { ...this.state.passkeys, [id]: Date.now() };
    this.#dirty = true; this.#flush();
  }
  async dropPasskey(id) {
    await this.#call('passkeyRemove', { id });
    if (this.state.passkeys) delete this.state.passkeys[id];
    this.#dirty = true; this.#flush();
  }

  // ---- leaving ----
  async settled() { await this.#work; await this.#flushing; }
  async signOut() {
    await Promise.race([this.settled(), sleep(5000)]);
    await this.#net.call('logout', {}, this.#token).catch(() => {});
    this.#stop('closed');
    this.state = null;
  }
  async leave() { await this.#call('leave', {}); this.#stop('closed'); this.state = null; }
}
