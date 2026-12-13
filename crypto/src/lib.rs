//! Thin JSON wrapper around vodozemac (Olm) and Argon2id for the chat page.
//! Every call is a pure function: state in, new state out. The page sends the new
//! state to the server locked, in the same request as the message it belongs to,
//! so a crash can never make it reuse a message key.

use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable, kdf::HkdfSha256, kem::XWing};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature, base64_decode, base64_encode};

const MAX_SESSIONS: usize = 5;
type Res<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Call {
    NewAccount { user: String },
    MoreKeys { account: AccountPickle, user: String, count: usize, fallback: bool },
    CheckPeer { peer: Peer },
    SafetyCode { a: Peer, b: Peer },
    Start { account: AccountPickle, peer: Peer, otk: SignedKey },
    Encrypt { session: SessionPickle, text: String },
    Decrypt { account: AccountPickle, sessions: Vec<SessionPickle>, curve: String, kind: usize, body: String },
    Keys { user: String, passphrase: String },
    Seal { key: String, user: String, text: String },
    Open { key: String, user: String, sealed: String },
    PasskeyLock { prf: String, user: String, key: String },
    PasskeyUnlock { prf: String, user: String, locked: String },
    TunnelKey {},
    TunnelCheck { site: String, nonce: String, key: String, sig: String },
    TunnelSeal { key: String, text: String, min: usize },
    TunnelOpen { private: String, body: String },
    AnswerSeal { answer: String, nonce: String, n: u64, last: bool, text: String, min: usize },
    AnswerOpen { answer: String, nonce: String, n: u64, last: bool, body: String },
    Qr { text: String },
}

#[derive(Deserialize)]
struct Peer {
    user: String,
    ed: String,
    curve: String,
    sig: String,
}

#[derive(Serialize, Deserialize)]
struct SignedKey {
    key: String,
    sig: String,
}

// Every signature covers a different label, so one can't be passed off as another.
fn identity_text(user: &str, curve: &str) -> String {
    format!("secure-chat/identity/1|{user}|{curve}")
}
fn otk_text(user: &str, key: &str) -> String {
    format!("secure-chat/one-time-key/1|{user}|{key}")
}

fn verify(ed: &str, text: &str, sig: &str) -> Res<()> {
    let key = Ed25519PublicKey::from_base64(ed).map_err(err)?;
    let sig = Ed25519Signature::from_base64(sig).map_err(err)?;
    key.verify(text.as_bytes(), &sig).map_err(|_| "bad signature".into())
}

fn check_peer(p: &Peer) -> Res<Curve25519PublicKey> {
    verify(&p.ed, &identity_text(&p.user, &p.curve), &p.sig)?;
    Curve25519PublicKey::from_base64(&p.curve).map_err(err)
}

fn signed(account: &Account, user: &str, key: Curve25519PublicKey) -> SignedKey {
    let key = key.to_base64();
    let sig = account.sign(otk_text(user, &key)).to_base64();
    SignedKey { key, sig }
}

// Argon2id, 64 MiB, 3 passes. The salt is the username, so signing in from a new
// browser needs nothing from the server. Passphrases are generated unless someone picks their own.
fn stretch(user: &str, passphrase: &str) -> Res<[u8; 32]> {
    let mut out = [0u8; 32];
    let params = argon2::Params::new(64 * 1024, 3, 1, Some(32)).map_err(err)?;
    let salt = Sha256::digest(format!("secure-chat/salt/1|{user}"));
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), &salt[..16], &mut out)
        .map_err(err)?;
    Ok(out)
}

fn cipher(key: &str) -> Res<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(&base64_decode(key).map_err(err)?).map_err(err)
}
fn vault_label(user: &str) -> String {
    format!("secure-chat/vault/1|{user}")
}
fn passkey_label(user: &str) -> String {
    format!("secure-chat/passkey/1|{user}")
}
fn lock(key: &str, label: &str, msg: &[u8]) -> Res<String> {
    let mut out = [0u8; 24].to_vec();
    getrandom::fill(&mut out).map_err(err)?;
    let nonce: [u8; 24] = out[..].try_into().map_err(err)?;
    out.extend(cipher(key)?.encrypt(&nonce.into(), Payload { msg, aad: label.as_bytes() }).map_err(err)?);
    Ok(base64_encode(out))
}
fn unlock(key: &str, label: &str, sealed: &str) -> Res<Vec<u8>> {
    let sealed = base64_decode(sealed).map_err(err)?;
    let (nonce, msg) = sealed.split_first_chunk::<24>().ok_or("too short")?;
    cipher(key)?.decrypt(&(*nonce).into(), Payload { msg, aad: label.as_bytes() }).map_err(err)
}
// What a passkey's secret output is turned into before it locks anything.
fn passkey_key(prf: &str) -> Res<String> {
    let prf = base64_decode(prf).map_err(err)?;
    if prf.len() != 32 {
        return Err("wrong length".into());
    }
    let mut k = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, &prf).expand(b"secure-chat/passkey-key/1", &mut k).map_err(err)?;
    Ok(base64_encode(k))
}

// ---- the tunnel ----
// The same construction as Oblivious HTTP (RFC 9458), with the streaming form from draft-ietf-ohai-chunked-ohttp:
// HPKE to the server's short-lived key, and answers under a key only the two ends can work out. The key exchange is
// X-Wing (X25519 and ML-KEM-768 together), so traffic recorded today needs both broken. The wire format is our own.
type Channel = hpke::aead::ChaCha20Poly1305;
const TUNNEL: &[u8] = b"secure-chat/tunnel/1";
const ENC: usize = 1120;

fn tunnel_key_text(nonce: &str, key: &str) -> String {
    format!("secure-chat/tunnel-key/1|{nonce}|{key}")
}
fn answer_cipher(answer: &str, nonce: &str, n: u64) -> Res<(ChaCha20Poly1305, [u8; 12])> {
    let (answer, nonce) = (base64_decode(answer).map_err(err)?, base64_decode(nonce).map_err(err)?);
    if answer.len() != ENC + 32 || nonce.len() != 32 {
        return Err("wrong length".into());
    }
    let (enc, secret) = answer.split_at(ENC);
    let kdf = hkdf::Hkdf::<Sha256>::new(Some(&[enc, &nonce].concat()), secret);
    let (mut key, mut iv) = ([0u8; 32], [0u8; 12]);
    kdf.expand(b"key", &mut key).map_err(err)?;
    kdf.expand(b"nonce", &mut iv).map_err(err)?;
    for (a, b) in iv[4..].iter_mut().zip(n.to_be_bytes()) {
        *a ^= b;
    }
    Ok((ChaCha20Poly1305::new_from_slice(&key).map_err(err)?, iv))
}
// Marks the end, so an answer can't be cut short unnoticed.
fn final_mark(last: bool) -> &'static [u8] {
    if last { b"final" } else { b"" }
}

// Hide length: pad to `min` bytes, then to each doubling of that.
fn pad(text: &str, min: usize) -> Vec<u8> {
    let mut v = text.as_bytes().to_vec();
    v.push(0x80);
    let size = v.len().next_power_of_two().max(min);
    v.resize(size, 0);
    v
}
fn unpad(mut v: Vec<u8>) -> Res<String> {
    let end = v.iter().rposition(|b| *b != 0).filter(|i| v[*i] == 0x80).ok_or("bad padding")?;
    v.truncate(end);
    String::from_utf8(v).map_err(err)
}

fn run(call: Call) -> Res<Value> {
    Ok(match call {
        Call::NewAccount { user } => {
            let account = Account::new();
            let curve = account.curve25519_key().to_base64();
            json!({
                "ed": account.ed25519_key().to_base64(),
                "sig": account.sign(identity_text(&user, &curve)).to_base64(),
                "curve": curve,
                "account": account.pickle(),
            })
        }
        Call::MoreKeys { account, user, count, fallback } => {
            let mut account = Account::from_pickle(account);
            account.generate_one_time_keys(count.min(account.max_number_of_one_time_keys()));
            let otks: Vec<_> = account.one_time_keys().into_values().map(|k| signed(&account, &user, k)).collect();
            if fallback {
                account.generate_fallback_key();
            }
            let fallback = account.fallback_key().into_values().next().map(|k| signed(&account, &user, k));
            account.mark_keys_as_published();
            json!({ "account": account.pickle(), "otks": otks, "fallback": fallback })
        }
        Call::CheckPeer { peer } => {
            check_peer(&peer)?;
            json!({})
        }
        // 60 digits that only match if both people hold the same two sets of keys.
        Call::SafetyCode { a, b } => {
            let mut sides = [&a, &b].map(|p| format!("{}|{}|{}", p.user, p.ed, p.curve));
            sides.sort();
            let hash = Sha512::digest(format!("secure-chat/code/1|{}|{}", sides[0], sides[1]));
            let groups = hash.chunks_exact(5).take(12);
            let code = groups.map(|c| c.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)) % 100_000);
            json!({ "code": code.map(|n| format!("{n:05}")).collect::<Vec<_>>() })
        }
        Call::Start { account, peer, otk } => {
            let curve = check_peer(&peer)?;
            verify(&peer.ed, &otk_text(&peer.user, &otk.key), &otk.sig)?;
            let otk = Curve25519PublicKey::from_base64(&otk.key).map_err(err)?;
            let session = Account::from_pickle(account)
                .create_outbound_session(SessionConfig::version_1(), curve, otk)
                .map_err(err)?;
            json!({ "session": session.pickle() })
        }
        Call::Encrypt { session, text } => {
            let mut session = Session::from_pickle(session);
            let (kind, body) = session.encrypt(pad(&text, 256)).map_err(err)?.to_parts();
            json!({ "session": session.pickle(), "kind": kind, "body": base64_encode(body) })
        }
        Call::Decrypt { account, sessions, curve, kind, body } => {
            let mut account = Account::from_pickle(account);
            let curve = Curve25519PublicKey::from_base64(&curve).map_err(err)?;
            let message = OlmMessage::from_parts(kind, &base64_decode(body).map_err(err)?).map_err(err)?;
            let mut sessions: Vec<Session> = sessions.into_iter().map(Session::from_pickle).collect();

            let known = match &message {
                OlmMessage::PreKey(m) => {
                    if m.identity_key() != curve {
                        return Err("message is from a different key".into());
                    }
                    sessions.iter().position(|s| s.session_keys() == m.session_keys())
                }
                OlmMessage::Normal(_) => None,
            };
            let (session, text) = match (&message, known) {
                (OlmMessage::PreKey(m), None) => {
                    let new = account.create_inbound_session(SessionConfig::version_1(), curve, m).map_err(err)?;
                    (new.session, new.plaintext)
                }
                (_, Some(i)) => {
                    let mut s = sessions.remove(i);
                    let text = s.decrypt(&message).map_err(err)?;
                    (s, text)
                }
                (_, None) => {
                    let (i, text) = sessions
                        .iter_mut()
                        .enumerate()
                        .find_map(|(i, s)| s.decrypt(&message).ok().map(|t| (i, t)))
                        .ok_or("no session could decrypt this")?;
                    (sessions.remove(i), text)
                }
            };
            // The session that worked last goes first: both sides settle on the same one.
            sessions.insert(0, session);
            sessions.truncate(MAX_SESSIONS);
            json!({
                "account": account.pickle(),
                "sessions": sessions.iter().map(Session::pickle).collect::<Vec<_>>(),
                "text": unpad(text)?,
            })
        }
        // Two unrelated keys: the server is sent `login` and can't work out `vault`.
        Call::Keys { user, passphrase } => {
            let master = hkdf::Hkdf::<Sha256>::new(None, &stretch(&user, &passphrase)?);
            let derive = |label: &[u8]| {
                let mut k = [0u8; 32];
                master.expand(label, &mut k).map(|()| base64_encode(k)).map_err(err)
            };
            json!({ "login": derive(b"secure-chat/login/1")?, "vault": derive(b"secure-chat/vault-key/1")? })
        }
        Call::Seal { key, user, text } => {
            json!({ "sealed": lock(&key, &vault_label(&user), &pad(&text, 16 * 1024))? })
        }
        Call::Open { key, user, sealed } => {
            json!({ "text": unpad(unlock(&key, &vault_label(&user), &sealed)?)? })
        }
        // A passkey holds its own copy of the key that unlocks the account.
        Call::PasskeyLock { prf, user, key } => {
            json!({ "locked": lock(&passkey_key(&prf)?, &passkey_label(&user), &base64_decode(key).map_err(err)?)? })
        }
        Call::PasskeyUnlock { prf, user, locked } => {
            json!({ "key": base64_encode(unlock(&passkey_key(&prf)?, &passkey_label(&user), &locked)?) })
        }
        Call::TunnelKey {} => {
            let (private, key) = XWing::gen_keypair();
            json!({ "private": base64_encode(private.to_bytes()), "key": base64_encode(key.to_bytes()) })
        }
        // `site` came with the page. Only its owner can vouch for a tunnel key, and only for the nonce we just made up.
        Call::TunnelCheck { site, nonce, key, sig } => {
            verify(&site, &tunnel_key_text(&nonce, &key), &sig)?;
            json!({})
        }
        Call::TunnelSeal { key, text, min } => {
            let key = <XWing as hpke::Kem>::PublicKey::from_bytes(&base64_decode(key).map_err(err)?).map_err(err)?;
            let (enc, mut ctx) = hpke::setup_sender::<Channel, HkdfSha256, XWing>(&OpModeS::Base, &key, TUNNEL).map_err(err)?;
            let (mut body, mut secret) = (enc.to_bytes().to_vec(), [0u8; 32]);
            ctx.export(b"secure-chat/answer/1", &mut secret).map_err(err)?;
            let answer = base64_encode([&body[..], &secret].concat());
            let text = pad(&text, min);
            body.extend(ctx.seal(&text, b"").map_err(err)?);
            json!({ "body": base64_encode(body), "answer": answer, "size": text.len() })
        }
        Call::TunnelOpen { private, body } => {
            let key = <XWing as hpke::Kem>::PrivateKey::from_bytes(&base64_decode(private).map_err(err)?).map_err(err)?;
            let body = base64_decode(body).map_err(err)?;
            let (enc, sealed) = body.split_at_checked(ENC).ok_or("too short")?;
            let from = <XWing as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(err)?;
            let mut ctx = hpke::setup_receiver::<Channel, HkdfSha256, XWing>(&OpModeR::Base, &key, &from, TUNNEL).map_err(err)?;
            let (text, mut secret) = (unpad(ctx.open(sealed, b"").map_err(err)?)?, [0u8; 32]);
            ctx.export(b"secure-chat/answer/1", &mut secret).map_err(err)?;
            json!({ "text": text, "answer": base64_encode([enc, &secret].concat()) })
        }
        Call::AnswerSeal { answer, nonce, n, last, text, min } => {
            let (cipher, iv) = answer_cipher(&answer, &nonce, n)?;
            let msg = pad(&text, min);
            json!({ "body": base64_encode(cipher.encrypt(&iv.into(), Payload { msg: &msg, aad: final_mark(last) }).map_err(err)?) })
        }
        Call::AnswerOpen { answer, nonce, n, last, body } => {
            let (cipher, iv) = answer_cipher(&answer, &nonce, n)?;
            let msg = base64_decode(body).map_err(err)?;
            json!({ "text": unpad(cipher.decrypt(&iv.into(), Payload { msg: &msg, aad: final_mark(last) }).map_err(err)?)? })
        }
        // One string of 0s and 1s per line.
        Call::Qr { text } => {
            let qr = qrcodegen::QrCode::encode_text(&text, qrcodegen::QrCodeEcc::Medium).map_err(err)?;
            let line = |y| (0..qr.size()).map(|x| if qr.get_module(x, y) { '1' } else { '0' }).collect::<String>();
            json!({ "lines": (0..qr.size()).map(line).collect::<Vec<_>>() })
        }
    })
}

pub fn handle(input: &[u8]) -> Vec<u8> {
    let out = serde_json::from_slice(input).map_err(err).and_then(run);
    serde_json::to_vec(&match out {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "err": e }),
    })
    .unwrap_or_default()
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        fn random(ptr: *mut u8, len: usize);
    }

    #[unsafe(no_mangle)]
    unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
        unsafe { random(dest, len) };
        Ok(())
    }

    #[unsafe(no_mangle)]
    extern "C" fn alloc(len: usize) -> *mut u8 {
        Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
    }

    /// Frees a buffer from `alloc` or `call`, wiping it first: it may hold keys.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn free(ptr: *mut u8, len: usize) {
        let mut b = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        b.fill(0);
        std::hint::black_box(&b);
    }

    /// Returns pointer in the high half, length in the low half.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn call(ptr: *const u8, len: usize) -> u64 {
        let out = super::handle(unsafe { std::slice::from_raw_parts(ptr, len) }).into_boxed_slice();
        let len = out.len() as u64;
        ((Box::into_raw(out).cast::<u8>() as usize as u64) << 32) | len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(v: Value) -> Result<Value, String> {
        let out: Value = serde_json::from_slice(&handle(&serde_json::to_vec(&v).unwrap())).unwrap();
        out.get("ok").cloned().ok_or_else(|| out["err"].as_str().unwrap().to_owned())
    }
    fn person(user: &str) -> (Value, Value, Value) {
        let a = call(json!({"new_account":{"user":user}})).unwrap();
        let k = call(json!({"more_keys":{"account":a["account"],"user":user,"count":2,"fallback":true}})).unwrap();
        (k["account"].clone(), json!({"user":user,"ed":a["ed"],"curve":a["curve"],"sig":a["sig"]}), k)
    }
    fn enc(s: &mut Value, text: &str) -> Value {
        let m = call(json!({"encrypt":{"session":s,"text":text}})).unwrap();
        *s = m["session"].clone();
        m
    }
    fn dec(acc: &mut Value, ss: &mut Value, from: &Value, m: &Value) -> Result<String, String> {
        let r = call(json!({"decrypt":{"account":acc,"sessions":ss,"curve":from["curve"],"kind":m["kind"],"body":m["body"]}}))?;
        *acc = r["account"].clone();
        *ss = r["sessions"].clone();
        Ok(r["text"].as_str().unwrap().to_owned())
    }

    #[test]
    fn two_people_talk() {
        let (mut aa, a, _) = person("alice");
        let (mut ba, b, bk) = person("bob");
        let mut s = call(json!({"start":{"account":aa,"peer":b,"otk":bk["otks"][0]}})).unwrap()["session"].clone();
        let mut bs = json!([]);
        let (m1, m2) = (enc(&mut s, "hi"), enc(&mut s, "två 👋"));
        assert_eq!(m1["body"].as_str().unwrap().len(), m2["body"].as_str().unwrap().len(), "length is hidden");
        // out of order
        assert_eq!(dec(&mut ba, &mut bs, &a, &m2).unwrap(), "två 👋");
        assert_eq!(dec(&mut ba, &mut bs, &a, &m1).unwrap(), "hi");
        assert_eq!(bs.as_array().unwrap().len(), 1);
        // the same message again is refused
        assert!(dec(&mut ba, &mut bs, &a, &m1).is_err());
        // reply
        let mut b0 = bs[0].clone();
        let r = enc(&mut b0, "yo");
        let mut as_ = json!([s]);
        assert_eq!(dec(&mut aa, &mut as_, &b, &r).unwrap(), "yo");
        // one changed byte is refused
        let mut raw = base64_decode(enc(&mut b0, "pay 10")["body"].as_str().unwrap()).unwrap();
        let n = raw.len() - 20;
        raw[n] ^= 1;
        assert!(dec(&mut aa, &mut as_, &b, &json!({"kind":1,"body":base64_encode(raw)})).is_err());
    }

    #[test]
    fn swapped_keys_are_refused() {
        let (aa, _, _) = person("alice");
        let (mut ba, b, bk) = person("bob");
        let (ma, m, mk) = person("mallory");
        let start = |peer: &Value, otk: &Value| call(json!({"start":{"account":aa,"peer":peer,"otk":otk}}));
        assert!(start(&b, &mk["otks"][0]).is_err(), "someone else's one-time key");
        let mut forged = b.clone();
        forged["curve"] = m["curve"].clone();
        assert!(start(&forged, &bk["otks"][0]).is_err(), "someone else's identity key");
        let mut renamed = m.clone();
        renamed["user"] = json!("bob");
        assert!(start(&renamed, &mk["otks"][0]).is_err(), "mallory under bob's name");
        // mallory's message can't be passed off as alice's
        let mut s = call(json!({"start":{"account":ma,"peer":b,"otk":bk["otks"][0]}})).unwrap()["session"].clone();
        let x = enc(&mut s, "it's alice");
        assert!(dec(&mut ba, &mut json!([]), &json!({"curve": b["curve"]}), &x).is_err());
        // garbage never panics
        for body in ["", "AA", "!!", "AwAAAAAAAAAA"] {
            for kind in 0..3 {
                assert!(dec(&mut ba, &mut json!([]), &m, &json!({"kind":kind,"body":body})).is_err());
            }
        }
        assert!(handle(b"{}").starts_with(b"{\"err\""));
    }

    #[test]
    fn padding() {
        for t in ["", "a", &"x".repeat(255), &"x".repeat(256), "\0\0", "\u{80}"] {
            assert_eq!(unpad(pad(t, 256)).unwrap(), t);
        }
        assert!(unpad(vec![0; 256]).is_err());
    }

    #[test]
    fn tunnel() {
        let k = call(json!({"tunnel_key":{}})).unwrap();
        let seal = |text: &str| call(json!({"tunnel_seal":{"key":k["key"],"text":text,"min":1024}})).unwrap();
        let open = |private: &Value, body: &Value| call(json!({"tunnel_open":{"private":private,"body":body}}));
        let (a, b) = (seal("who is ben"), seal("who is ben"));
        assert_ne!(a["body"], b["body"]);
        assert_eq!(a["body"].as_str().unwrap().len(), seal("x")["body"].as_str().unwrap().len(), "length is hidden");
        let got = open(&k["private"], &a["body"]).unwrap();
        assert_eq!(got["text"], "who is ben");
        assert_eq!(got["answer"], a["answer"]);
        assert_ne!(a["answer"], b["answer"]);
        assert!(open(&call(json!({"tunnel_key":{}})).unwrap()["private"], &a["body"]).is_err(), "another key");
        // a change anywhere is refused: X25519 part, ML-KEM part, text, tag
        let raw = base64_decode(a["body"].as_str().unwrap()).unwrap();
        for i in [0, 500, 1088, 1119, 1120, raw.len() - 1] {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert!(open(&k["private"], &json!(base64_encode(bad))).is_err(), "byte {i}");
        }
        for n in [0, 1, 1119, 1120, 1130] {
            assert!(open(&k["private"], &json!(base64_encode(&raw[..n]))).is_err());
        }

        // answers: in order, not cut short, not from another request
        let nonce = base64_encode([7u8; 32]);
        let part = |n: u64, last: bool, text: &str| call(json!({"answer_seal":{"answer":a["answer"],"nonce":nonce,"n":n,"last":last,"text":text,"min":256}})).unwrap()["body"].clone();
        let read = |answer: &Value, nonce: &str, n: u64, last: bool, body: &Value| call(json!({"answer_open":{"answer":answer,"nonce":nonce,"n":n,"last":last,"body":body}}));
        let (p0, p1) = (part(0, false, "one"), part(1, true, "two"));
        assert_eq!(read(&a["answer"], &nonce, 0, false, &p0).unwrap()["text"], "one");
        assert_eq!(read(&a["answer"], &nonce, 1, true, &p1).unwrap()["text"], "two");
        assert_ne!(part(0, false, "one"), part(1, false, "one"));
        assert!(read(&a["answer"], &nonce, 1, false, &p0).is_err(), "moved");
        assert!(read(&a["answer"], &nonce, 0, true, &p0).is_err(), "cut short");
        assert!(read(&b["answer"], &nonce, 0, false, &p0).is_err(), "another request");
        assert!(read(&a["answer"], &base64_encode([8u8; 32]), 0, false, &p0).is_err(), "another answer");
    }

    #[test]
    fn tunnel_key_needs_the_sites_signature() {
        let site = Account::new();
        let sig = site.sign(tunnel_key_text("n1", "k1")).to_base64();
        let check = |ed: &str, nonce: &str, key: &str| call(json!({"tunnel_check":{"site":ed,"nonce":nonce,"key":key,"sig":sig}}));
        let ed = site.ed25519_key().to_base64();
        assert!(check(&ed, "n1", "k1").is_ok());
        assert!(check(&ed, "n2", "k1").is_err(), "an old answer played back");
        assert!(check(&ed, "n1", "k2").is_err(), "someone else's key");
        assert!(check(&Account::new().ed25519_key().to_base64(), "n1", "k1").is_err(), "another site");
    }

    #[test]
    fn passkey_lock() {
        let (prf, other, key) = (base64_encode([1u8; 32]), base64_encode([2u8; 32]), base64_encode([3u8; 32]));
        let locked = call(json!({"passkey_lock":{"prf":prf,"user":"bob","key":key}})).unwrap()["locked"].clone();
        let unlock = |prf: &str, user: &str| call(json!({"passkey_unlock":{"prf":prf,"user":user,"locked":locked}}));
        assert_eq!(unlock(&prf, "bob").unwrap()["key"], json!(key));
        assert!(unlock(&other, "bob").is_err());
        assert!(unlock(&prf, "eve").is_err(), "moved to another account");
        assert!(call(json!({"passkey_lock":{"prf":"AAAA","user":"bob","key":key}})).is_err(), "too short");
    }

    #[test]
    fn argon2id_matches_reference() {
        // argon2-cffi: hash_secret_raw(b"correct horse", sha256(b"secure-chat/salt/1|bob")[:16], 3, 65536, 1, 32, ID)
        assert_eq!(base64_encode(stretch("bob", "correct horse").unwrap()), "L1ZorTdipF0q3+mig1RN3o8+rMG5bdwFi20a63Du8YE");
    }

    #[test]
    fn vault_and_code() {
        let keys = |u: &str, p: &str| call(json!({"keys":{"user":u,"passphrase":p}})).unwrap();
        let (k, other) = (keys("bob", "a b c"), keys("bob", "a b d"));
        assert_ne!(k["login"], k["vault"]);
        assert_ne!(k["vault"], other["vault"]);
        assert_ne!(k["vault"], keys("eve", "a b c")["vault"]);
        let open = |key: &Value, user: &str, sealed: &Value| call(json!({"open":{"key":key,"user":user,"sealed":sealed}}));
        let v = call(json!({"seal":{"key":k["vault"],"user":"bob","text":"state"}})).unwrap()["sealed"].clone();
        assert_eq!(open(&k["vault"], "bob", &v).unwrap()["text"], "state");
        assert!(open(&other["vault"], "bob", &v).is_err(), "wrong passphrase");
        assert!(open(&k["login"], "bob", &v).is_err(), "what the server knows");
        assert!(open(&k["vault"], "eve", &v).is_err(), "another account's vault");
        assert!(open(&k["vault"], "bob", &json!("AAAA")).is_err());

        let (_, a, _) = person("alice");
        let (_, b, _) = person("bob");
        let (_, m, _) = person("bob");
        let code = |a: &Value, b: &Value| call(json!({"safety_code":{"a":a,"b":b}})).unwrap()["code"].clone();
        assert_eq!(code(&a, &b), code(&b, &a));
        assert_ne!(code(&a, &b), code(&a, &m));
        assert_eq!(code(&a, &b).as_array().unwrap().len(), 12);
    }
}
