"""The real page in real browsers: two throwaway people sign up, talk, block and leave. Needs: pip install playwright

  python test/browsers.py http://127.0.0.1:8810          a local copy started with OPEN=1 (one in Chromium, one in Firefox)
  python test/browsers.py https://chat.example.org       a live site, also checks the files arrive unchanged
  python test/browsers.py http://....onion --tor TOR     through Tor, both in Firefox. TOR is the tor program, for example Tor Browser's

--quiet SECONDS leaves both pages alone that long, then checks messages still arrive. --shots FOLDER saves screenshots.
"""
import argparse, gzip, hashlib, secrets, subprocess, tempfile, time, urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

arg = argparse.ArgumentParser()
arg.add_argument("site"); arg.add_argument("--tor"); arg.add_argument("--quiet", type=int, default=0); arg.add_argument("--shots")
arg.add_argument("--firefox", help="a Firefox build to use instead of Playwright's")
arg = arg.parse_args()
site, web, tor = arg.site.rstrip("/"), Path(__file__).resolve().parent.parent / "web", None
shots = Path(arg.shots or tempfile.mkdtemp())

def get(path):
    with urllib.request.urlopen(urllib.request.Request(site + path, headers={"User-Agent": "Mozilla/5.0"}), timeout=30) as r:
        b = r.read()
        return gzip.decompress(b) if r.headers.get("content-encoding") == "gzip" else b

if arg.tor:
    data = Path(tempfile.mkdtemp()); (data / "torrc").write_text("")
    tor = subprocess.Popen([arg.tor, "-f", str(data / "torrc"), "--defaults-torrc", str(data / "torrc"), "--SocksPort", "127.0.0.1:9155", "--DataDirectory", str(data / "d")], stdout=subprocess.PIPE, text=True)
    for line in tor.stdout:
        if "Bootstrapped 100%" in line: break
else:
    wrong = [f.name for f in web.iterdir() if f.name != "index.html" and hashlib.sha256(get("/" + f.name)).digest() != hashlib.sha256(f.read_bytes()).digest()]
    print("files changed on the way:", wrong or "none", "| scripts in the page:", get("/").count(b"<script"))

# Our own wrong passphrase, fonts Tor Browser hides, and a domain that forwards Tor visitors to the onion address.
EXPECTED = ("status of 401", "Request for font", "bounce tracker")
def check(what, ok):
    print("PASS" if ok else "FAIL", what); assert ok, what

try:
    with sync_playwright() as p:
        fox = {"executable_path": arg.firefox} if arg.firefox else {}
        if tor:  # Tor Browser's privacy settings
            b = p.firefox.launch(**fox, proxy={"server": "socks5://127.0.0.1:9155"}, firefox_user_prefs={"network.dns.blockDotOnion": False, "network.proxy.socks_remote_dns": True,
                "privacy.resistFingerprinting": True, "dom.securecontext.allowlist_onions": True, "dom.security.https_only_mode": False})
            browsers = [b, b]
        else: browsers = [p.chromium.launch(), p.firefox.launch(**fox)]
        said, people, tag = [], [], secrets.token_hex(2)
        names = [f"zz-{tag}-a", f"zz-{tag}-b"]
        for name, browser, size in zip(names, browsers, [(1100, 780), (390, 800)]):
            x = browser.new_context(viewport={"width": size[0], "height": size[1]}).new_page()
            x.on("console", lambda m, n=name: said.append(f"{n} {m.type}: {m.text[:200]}") if m.type in ("error", "warning") and not any(w in m.text for w in EXPECTED) else None)
            x.on("pageerror", lambda e, n=name: said.append(f"{n} crash: {e}"))
            x.goto(site, timeout=60000, wait_until="domcontentloaded")
            x.locator("#in-user").fill("nobody-here"); x.locator("#in-pass").fill("not a real passphrase"); x.get_by_role("button", name="Open my chats").click()
            x.get_by_text("There's no account with that").wait_for(timeout=60000)
            onion = ".onion" in x.url
            check(f"{name}: {x.url.split('/')[2][:24]} says who can see the address: {not onion}", x.locator("#route").is_visible() != onion)
            x.screenshot(path=str(shots / f"signin_{name[-1]}.png"), full_page=True)
            x.get_by_role("button", name="Make an account").click()
            x.locator("#up-user").fill(name); x.locator("#up-pass").fill(x.locator("#phrase").inner_text())
            t = time.time(); x.get_by_role("button", name="Make my account").click(); x.locator("#app").wait_for(timeout=60000)
            print(f"     account made in {time.time() - t:.1f}s")
            people.append(x)
        a, b = people
        def send(frm, to, text):
            t = time.time(); frm.locator("#text").fill(text); frm.get_by_role("button", name="Send").click()
            to.locator(".msg", has_text=text).wait_for(timeout=40000)
            return round(time.time() - t, 2)
        try:
            a.locator("#add-user").fill(names[1]); a.get_by_role("button", name="Add", exact=True).click()
            a.locator("#text").fill("first"); a.keyboard.press("Enter")
            b.locator("#list button").click(timeout=40000); b.locator(".msg", has_text="first").wait_for()
            check("a stranger is introduced as one", "found you by your username" in b.locator("#banner").inner_text())
            b.screenshot(path=str(shots / "stranger.png"))
            check("and isn't told you're here", "delivered" not in a.locator(".msg.me small").first.inner_text())
            send(b, a, "reply"); a.locator(".msg.me small", has_text="delivered").first.wait_for(timeout=30000)
            print("     seconds per message:", [send(a, b, f"a-{i}.") for i in range(4)] + [send(b, a, f"b-{i}.") for i in range(4)])
            codes = []
            for x in people:
                x.get_by_role("button", name="Details").click(); codes.append(x.locator("#code").inner_text()); x.screenshot(path=str(shots / f"details_{len(codes)}.png")); x.get_by_role("button", name="Close").click()
            check("safety codes match", codes[0] == codes[1])
            check("nothing saved in the browser", all(x.evaluate("async () => [localStorage.length, sessionStorage.length, document.cookie, (await indexedDB.databases()).length].join()") == "0,0,,0" for x in people))
            if arg.quiet:
                count = lambda: [x.evaluate("performance.getEntriesByType('resource').filter(e => e.name.endsWith('/stream')).length") for x in people]
                before = count(); a.wait_for_timeout(arg.quiet * 1000)
                print(f"     reconnected during {arg.quiet} quiet seconds: {count() != before}")
                print("     then a message took", send(a, b, "still here"), "and back", send(b, a, "me too"))
            for x, n in zip(people, "ab"): x.screenshot(path=str(shots / f"chat_{n}.png"))
            b.get_by_role("button", name="Details").click(); b.locator("#block").click(); b.locator("#sure-yes").click()
            check("a blocked chat is gone", b.locator("#list button").count() == 0)
            a.locator("#text").fill("hello?"); a.keyboard.press("Enter"); b.wait_for_timeout(4000)
            check("and stays gone", b.locator("#list button").count() == 0)
        finally:
            for x in people:
                if x.locator("#back").is_visible(): x.locator("#back").click()
                x.locator("#leave").click(); x.locator("#sure-yes").click(); x.get_by_text("Your account has been deleted.").wait_for(timeout=30000)
        check(f"no browser complaints {said or ''}", not said)
finally:
    if tor: tor.kill()
