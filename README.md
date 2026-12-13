# Secure chat

End-to-end encrypted one-to-one text chat in a web page, for running on a small computer at home. It works in normal browsers and as a Tor onion site. Tested in Chromium and Firefox, not yet in Safari. There is no app, no email, no phone number, and nothing is saved on the device.

**Nobody independent has audited this.** The encryption comes from established libraries, but the app around them is new. If your safety depends on it, use [Signal](https://signal.org).

## How it works

- **Account:** a username and six random words. The words make two separate keys (Argon2id, then HKDF). One signs you in. The other locks your account and never leaves the page. Nobody can reset them.
- **Messages:** Olm, the double ratchet from Matrix, using [vodozemac](https://github.com/matrix-org/vodozemac). It's Rust compiled to WebAssembly, in `crypto/`. Padding hides how long a message is.
- **Storage:** your keys, contacts and last 7 days of messages are one locked blob (XChaCha20-Poly1305) kept on the server, so you can sign in anywhere.
- **Server:** one Node file with no dependencies. It can reach nothing but two local sockets and its database. Undelivered messages wait in memory only, and the sender's page sends them again if the server restarts.
- **Logs:** there aren't any, and the database holds no times except when an invite runs out.

## What it protects, and what it doesn't

| | |
|---|---|
| Someone who steals the server's disk | Sees usernames, public keys and locked blobs. No messages, contacts or times. |
| Whoever runs the server | Can see who is messaging whom while it happens. Can't read messages, **unless they change the page** to send them your words. That is the basic weakness of any encryption in a web page. |
| Cloudflare or another proxy, if you use one | Sees everything the server sees: IP addresses, usernames, when people are on, and who is messaging whom. It also sees the key that signs you in, so it could sign in as you and get your locked blob or delete your account. It can't unlock the blob or read messages, **unless it changes the page**. The onion address skips it. |
| Someone pretending to be your friend | Compare the safety codes under Details. If a friend's keys ever change, sending stops until you say it's fine. |
| Strangers | Can find out whether a username exists and write to it. They get ten messages until you answer, can't tell whether you've seen them, and can be blocked. |

Not here: groups, photos, calls, notifications. Messages only arrive while the page is open.

## Try it

Needs Node 24 or newer.

```sh
OPEN=1 node --no-warnings server.mjs
```

Open http://localhost:8810. Without `DB` set, everything is forgotten when it stops.

## Put it on a server

For Debian or Raspberry Pi OS with systemd. Copy the folder over and run this as root:

```sh
bash pi/install.sh
```

It installs Tor, **replaces `/etc/tor/torrc`** (the old one is kept as `torrc.original`), and sets up the chat as a locked-down service with its own onion address, which is in `/var/lib/tor/secure-chat/hostname`. Back up that folder. Losing it loses the address, and anyone who has it can impersonate your site. Running the script again updates the chat and keeps accounts.

By default people need an invite:

```sh
secure-chat invite        # a link that works once, for 7 days
secure-chat list
secure-chat remove NAME
```

Settings go in `/etc/secure-chat.env`, followed by `systemctl restart secure-chat`:

| | |
|---|---|
| `OPEN=1` | Anyone can make an account: 30 an hour and 2000 in total. Invites skip those limits. |
| `SITE=https://chat.example.org` | Adds your normal web address to invite links. |

Think before opening it up. You'd be running a public service, and you can't see what people use it for.

### Normal browsers too

Anything that serves HTTPS and passes requests to `/run/secure-chat/web.sock` works. With a Cloudflare tunnel no port has to be opened and your home address stays hidden:

```yaml
ingress:
  - hostname: chat.example.org
    service: unix:/run/secure-chat/web.sock
```

- cloudflared writes a log line, with the time, whenever a connection drops. `pi/tunnel-no-log.conf` is a systemd drop-in that throws those lines away.
- Visitors who come through Tor are sent on to the onion address.
- The sign-in page tells people what Cloudflare can see. If you use something else, change that line in `web/index.html`.

## Tests

```sh
node test/chat.mjs                              # real server, several people, and a server that lies
python test/browsers.py http://127.0.0.1:8810   # the page itself, in Chromium and Firefox
sh crypto/build.sh                              # tests and rebuilds web/crypto.wasm
```

With Rust 1.98.1, `build.sh` should give a `crypto.wasm` identical to the one here, so you can check that it matches the source.

## Licence

MIT. Fonts, photo, word list and libraries have their own, listed in [THIRD-PARTY.md](THIRD-PARTY.md).
