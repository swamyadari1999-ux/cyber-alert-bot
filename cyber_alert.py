"""
Cyber Incident Alert Bot for WhatsApp and Arattai (IT and OT sent separately)
---------------------------------------------------------------
Checks trusted cyber-security news feeds, finds NEW incident stories,
sorts each one into:
   🏭 OT  - industrial / operational technology (SCADA, ICS, PLC,
            power, water, oil & gas, factories, Siemens, Rockwell ...)
   💻 IT  - everything else (corporate networks, cloud, apps, data ...)
and sends each group as its OWN WhatsApp message via the free
CallMeBot API.

Uses only Python's standard library - nothing to install.

Settings come from environment variables (GitHub Secrets):
  WHATSAPP_PHONE      your number with country code, e.g. +919876543210
  CALLMEBOT_APIKEY    the API key CallMeBot sent you on WhatsApp
Optional - send OT alerts to a DIFFERENT WhatsApp number:
  WHATSAPP_PHONE_OT   and   CALLMEBOT_APIKEY_OT
Optional:
  DRY_RUN=1           print messages instead of sending them
"""

import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from html import unescape

# ---------------------------------------------------------------
# 1. NEWS SOURCES  (name, url, type)
#    type "general" -> sorted into IT or OT by keywords
#    type "ot"      -> OT news site, always counted as OT
#    type "ot_adv"  -> official ICS advisories, always OT, always sent
# ---------------------------------------------------------------
FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "general"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "general"),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "general"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/", "general"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "general"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml", "general"),
    ("The Record", "https://therecord.media/feed", "general"),
    ("Security Affairs", "https://securityaffairs.com/feed", "general"),
    ("Infosecurity Magazine", "https://www.infosecurity-magazine.com/rss/news/", "general"),
    ("UK NCSC", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "general"),
    # --- OT / industrial sources ---
    ("SecurityWeek ICS/OT", "https://www.securityweek.com/category/ics-ot/feed/", "ot"),
    ("Industrial Cyber", "https://industrialcyber.co/feed/", "ot"),
    ("CISA ICS Advisories", "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml", "ot_adv"),
]

# ---------------------------------------------------------------
# 1b. INDIA SOURCES - Google News (India edition) searches.
#     Covers CERT-In alerts, ET CISO, Times of India, The Hindu,
#     Moneycontrol, etc. Every story from here is tagged 🇮🇳.
#     Add your own: (name, search words, type)
# ---------------------------------------------------------------
INDIA_SEARCHES = [
    ("India cyber news",
     '(cyberattack OR "cyber attack" OR ransomware OR "data breach" OR hacked OR "data leak") India',
     "general"),
    ("CERT-In", '"CERT-In" (advisory OR alert OR vulnerability OR warns)', "general"),
    ("ET CISO", "site:ciso.economictimes.indiatimes.com", "general"),
    ("India OT/Infra",
     '(SCADA OR "power grid" OR "critical infrastructure" OR NCIIPC OR "power plant" OR refinery OR port) '
     '(cyberattack OR "cyber attack" OR ransomware OR hacked OR malware) India',
     "ot"),
]
# WORLDWIDE Google News searches (all countries, all newspapers)
WORLD_SEARCHES = [
    ("World cyber news",
     '(cyberattack OR "cyber attack" OR ransomware OR "data breach" OR hacked OR "zero-day")',
     "general"),
    ("World OT/Infra",
     '(SCADA OR "power grid" OR "critical infrastructure" OR "water utility" OR "industrial control") '
     '(cyberattack OR "cyber attack" OR ransomware OR hacked OR malware)',
     "ot"),
]
for _name, _query, _type in WORLD_SEARCHES:
    FEEDS.append((
        _name,
        "https://news.google.com/rss/search?"
        + urllib.parse.urlencode({"q": _query + " when:1d", "hl": "en-US",
                                  "gl": "US", "ceid": "US:en"}),
        _type,
        False,          # not India-specific
        True,           # Google News: split " - Publisher" from title
    ))

for _name, _query, _type in INDIA_SEARCHES:
    FEEDS.append((
        _name,
        "https://news.google.com/rss/search?"
        + urllib.parse.urlencode({"q": _query + " when:2d", "hl": "en-IN",
                                  "gl": "IN", "ceid": "IN:en"}),
        _type,
        True,  # India source
    ))

# Stories mentioning these are tagged 🇮🇳 and shown first
INDIA_WORDS = [
    "india", "indian", "cert-in", "nciipc", "rbi", "sebi", "npci", "upi",
    "aadhaar", "aiims", "irctc", "isro", "drdo", "meity", "delhi", "mumbai",
    "bengaluru", "bangalore", "hyderabad", "chennai", "kolkata", "pune",
    "ahmedabad", "gujarat", "maharashtra", "karnataka", "tamil nadu", "kerala",
]

# CISA's list of vulnerabilities that attackers are actively exploiting
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

# Set False if CISA ICS advisories (~10 a week) are too many for you
SEND_ALL_ICS_ADVISORIES = True

# ---------------------------------------------------------------
# 2. INCIDENT FILTER - only stories containing one of these words
#    are sent. Set ONLY_INCIDENTS = False to receive every story.
# ---------------------------------------------------------------
ONLY_INCIDENTS = True
INCIDENT_WORDS = [
    "breach", "hacked", "hack", "hackers", "ransomware", "attack", "attacks",
    "leak", "leaked", "zero-day", "0-day", "exploited", "exploit", "ddos",
    "malware", "compromised", "stolen", "outage", "espionage", "apt",
    "phishing", "backdoor", "wiper", "extortion", "sabotage", "intrusion",
    "critical vulnerability", "vulnerability", "vulnerabilities", "flaw", "flaws",
]

# ---------------------------------------------------------------
# 3. OT DETECTION - a story mentioning any of these is sent as OT
# ---------------------------------------------------------------
OT_WORDS = [
    "ot", "ics", "scada", "plc", "plcs", "hmi", "dcs", "rtu", "modbus", "dnp3",
    "opc ua", "operational technology", "industrial", "industrial control",
    "critical infrastructure", "power grid", "electric grid", "substation",
    "power plant", "nuclear", "utility", "utilities", "water", "wastewater",
    "water treatment", "pipeline", "oil", "gas", "oil and gas", "energy",
    "refinery", "plant", "plants", "automaker", "manufacturing", "factory", "factories", "railway", "rail",
    "maritime", "shipping", "airport", "smart grid", "building automation",
    "siemens", "schneider electric", "rockwell", "abb", "honeywell", "emerson",
    "yokogawa", "mitsubishi electric", "ge vernova", "hitachi energy",
    "phoenix contact", "omron", "delta electronics", "moxa", "aveva",
    "johnson controls", "wago", "beckhoff", "codesys", "unitronics",
]

STATE_FILE = "seen.json"        # remembers what was already sent
MAX_ALERTS_PER_GROUP = 15       # per run (every 30 min), for IT and OT separately
INDIA_FIRST = True              # False = no special order, world news mixed equally
MAX_MESSAGE_CHARS = 900         # CallMeBot works best with short texts
USER_AGENT = "Mozilla/5.0 (CyberAlertBot; +https://github.com)"


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------
def fetch(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def clean(text):
    text = unescape(re.sub(r"<[^>]+>", " ", text or ""))
    return re.sub(r"\s+", " ", text).strip()


def local(tag):
    return tag.rsplit("}", 1)[-1]


def child_text(node, name):
    for c in node:
        if local(c.tag) == name:
            return (c.text or "").strip()
    return ""


def parse_feed(xml_bytes):
    """Return a list of {id, title, link, summary} from an RSS or Atom feed."""
    items = []
    root = ET.fromstring(xml_bytes)
    for node in root.iter():
        if local(node.tag) not in ("item", "entry"):
            continue
        title = clean(child_text(node, "title"))
        link = child_text(node, "link")
        if not link:  # Atom style: <link href="..."/>
            for c in node:
                if local(c.tag) == "link" and c.get("href"):
                    link = c.get("href")
                    break
        summary = clean(child_text(node, "description") or child_text(node, "summary"))
        uid = child_text(node, "guid") or child_text(node, "id") or link or title
        if title:
            items.append({"id": uid, "title": title, "link": link.strip(),
                          "summary": summary[:400]})
    return items


def has_any(text, words):
    t = text.lower()
    return any(re.search(r"(?<![\w-])" + re.escape(w) + r"(?![\w-])", t) for w in words)


# Headlines with these words are crime/violence news, not cyber incidents
NOT_CYBER_WORDS = ["hacked to death", "machete", "murder", "murdered", "stabbed",
                   "knife", "sickle", "axe", "beheaded"]


def is_incident(item):
    if has_any(item["title"], NOT_CYBER_WORDS):
        return False
    return (not ONLY_INCIDENTS) or has_any(item["title"], INCIDENT_WORDS)


def category(item):
    """Return 'OT' or 'IT'."""
    if item.get("feed_type") in ("ot", "ot_adv"):
        return "OT"
    return "OT" if has_any(item["title"] + " " + item.get("summary", ""), OT_WORDS) else "IT"


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None  # first run


def save_state(seen_ids):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump({"seen": seen_ids[-6000:]}, f, indent=0)


def send_whatsapp(text, group="IT"):
    if os.environ.get("DRY_RUN"):
        print(f"---- (dry run) WhatsApp message [{group}] ----\n{text}\n")
        return True
    phone = os.environ.get("WHATSAPP_PHONE", "").strip()
    apikey = os.environ.get("CALLMEBOT_APIKEY", "").strip()
    if group == "OT" and os.environ.get("WHATSAPP_PHONE_OT", "").strip():
        phone = os.environ["WHATSAPP_PHONE_OT"].strip()
        apikey = os.environ.get("CALLMEBOT_APIKEY_OT", "").strip()
    if not phone or not apikey:
        print(f"WhatsApp not set up (no secrets) - skipping [{group}] WhatsApp message.")
        return False
    url = "https://api.callmebot.com/whatsapp.php?" + urllib.parse.urlencode(
        {"phone": phone, "text": text, "apikey": apikey}
    )
    try:
        body = fetch(url, timeout=40).decode("utf-8", "ignore")
        ok = "error" not in body.lower()
        print(f"CallMeBot [{group}]:", "sent" if ok else body[:300])
        return ok
    except Exception as e:
        print(f"CallMeBot [{group}] request failed:", e)
        return False


# ---------------------------------------------------------------
# Collect news
# ---------------------------------------------------------------
def collect():
    found = []
    for feed in FEEDS:
        source, url, ftype = feed[:3]
        india_src = len(feed) > 3 and feed[3]
        google_news = "news.google.com" in url
        try:
            for it in parse_feed(fetch(url)):
                it["source"] = source
                it["feed_type"] = ftype
                if india_src:
                    it["india"] = True
                if google_news:
                    # Google News titles end with " - Publisher": show it as source
                    if " - " in it["title"]:
                        it["title"], pub = it["title"].rsplit(" - ", 1)
                        it["source"] = pub.strip()
                if ftype == "ot_adv" and SEND_ALL_ICS_ADVISORIES:
                    it["always"] = True
                found.append(it)
            print(f"OK   {source}")
        except Exception as e:
            print(f"SKIP {source}: {e}")

    try:
        kev = json.loads(fetch(CISA_KEV_URL))
        vulns = sorted(kev.get("vulnerabilities", []),
                       key=lambda v: v.get("dateAdded", ""), reverse=True)[:30]
        for v in vulns:
            found.append({
                "id": "KEV-" + v.get("cveID", ""),
                "title": (f"Actively exploited: {v.get('vendorProject','')} "
                          f"{v.get('product','')} ({v.get('cveID','')}) - "
                          f"{v.get('vulnerabilityName','')}"),
                "summary": v.get("shortDescription", ""),
                "link": "https://nvd.nist.gov/vuln/detail/" + v.get("cveID", ""),
                "source": "CISA KEV",
                "feed_type": "general",
                "always": True,
            })
        print("OK   CISA KEV")
    except Exception as e:
        print("SKIP CISA KEV:", e)
    return found


def is_india(item):
    return has_any(item["title"], INDIA_WORDS)


def build_messages(items, header):
    # India stories first
    if INDIA_FIRST:
        items = sorted(items, key=lambda it: 0 if is_india(it) else 1)
    extra = len(items) - MAX_ALERTS_PER_GROUP
    items = items[:MAX_ALERTS_PER_GROUP]
    messages, current = [], header + "\n"
    for it in items:
        flag = "🇮🇳 " if is_india(it) else ""
        block = f"\n• {flag}*{it['title']}*\n  _{it['source']}_ {it['link']}\n"
        if len(current) + len(block) > MAX_MESSAGE_CHARS:
            messages.append(current)
            current = header + " (cont.)\n"
        current += block
    if extra > 0:
        current += f"\n…and {extra} more. Check the sources for details."
    messages.append(current)
    return messages


# ---------------------------------------------------------------
# ARATTAI: the bot also publishes two news feeds in this repository:
#   feeds/it.xml  and  feeds/ot.xml
# IFTTT (free) watches these feeds and posts each new alert into
# your Arattai group/channel. See README "Arattai setup".
# ---------------------------------------------------------------
FEED_DIR = "feeds"
FEED_HISTORY = os.path.join(FEED_DIR, "history.json")
FEED_KEEP = 30


def _xml(text):
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace('"', "&quot;"))


def arattai_text(items):
    if INDIA_FIRST:
        items = sorted(items, key=lambda it: 0 if is_india(it) else 1)
    extra = len(items) - MAX_ALERTS_PER_GROUP
    lines = []
    for it in items[:MAX_ALERTS_PER_GROUP]:
        flag = "🇮🇳 " if is_india(it) else ""
        lines.append(f"• {flag}{it['title']} ({it['source']})\n  {it['link']}")
    if extra > 0:
        lines.append(f"…and {extra} more.")
    return "\n\n".join(lines)


def publish_arattai_feeds(new_entries):
    """new_entries: list of (group, title, text, link)."""
    os.makedirs(FEED_DIR, exist_ok=True)
    try:
        with open(FEED_HISTORY, encoding="utf-8") as f:
            history = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        history = {"IT": [], "OT": []}
    now = time.gmtime()
    stamp = time.strftime("%a, %d %b %Y %H:%M:%S +0000", now)
    ist = time.strftime("%d %b %H:%M", time.gmtime(time.time() + 5.5 * 3600)) + " IST"
    for group, title, text, link in new_entries:
        history.setdefault(group, []).insert(0, {
            "guid": f"{group}-{int(time.time())}-{len(history[group])}",
            "title": f"{title} - {ist}", "text": text, "link": link, "date": stamp,
        })
        history[group] = history[group][:FEED_KEEP]
    with open(FEED_HISTORY, "w", encoding="utf-8") as f:
        json.dump(history, f, ensure_ascii=False, indent=0)
    for group in ("IT", "OT"):
        items_xml = "".join(
            f"<item><title>{_xml(e['title'])}</title><link>{_xml(e['link'])}</link>"
            f"<description>{_xml(e['text'])}</description>"
            f"<guid isPermaLink=\"false\">{_xml(e['guid'])}</guid>"
            f"<pubDate>{e['date']}</pubDate></item>"
            for e in history.get(group, []))
        xml = ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
               f"<title>Cyber Alerts {group}</title><link>https://github.com</link>"
               f"<description>{group} cyber incident alerts</description>"
               f"{items_xml}</channel></rss>")
        with open(os.path.join(FEED_DIR, f"{group.lower()}.xml"), "w", encoding="utf-8") as f:
            f.write(xml)


# ---------------------------------------------------------------
# ARATTAI DAILY DIGEST: new alerts are collected all day and published
# once a day (after DIGEST_HOUR_IST) as ONE item in feeds/daily.xml,
# with separate IT and OT sections. One post a day keeps IFTTT's free
# plan within its monthly credits.
# ---------------------------------------------------------------
DIGEST_HOUR_IST = 8             # 8 AM India time
DIGEST_MAX_PER_GROUP = 10
PENDING_FILE = os.path.join(FEED_DIR, "pending.json")
DAILY_FEED = os.path.join(FEED_DIR, "daily.xml")
DAILY_HISTORY = os.path.join(FEED_DIR, "daily_history.json")


def _slim(it):
    return {k: it.get(k) for k in ("title", "source", "link", "summary", "india")}


def digest_section(items):
    if INDIA_FIRST:
        items = sorted(items, key=lambda it: 0 if is_india(it) else 1)
    lines = []
    for it in items[:DIGEST_MAX_PER_GROUP]:
        flag = "🇮🇳 " if is_india(it) else ""
        link = it.get("link") or ""
        # Google News links are very long; show only short, direct links
        tail = f"\n  {link}" if link and len(link) <= 150 else ""
        lines.append(f"• {flag}{it['title']} ({it['source']}){tail}")
    extra = len(items) - DIGEST_MAX_PER_GROUP
    if extra > 0:
        lines.append(f"…and {extra} more.")
    return "\n\n".join(lines) if lines else "No new incidents."


# Words too common to tell two stories apart
CLUSTER_STOP = set("""a an the and or of to in on at for from by with after amid over into as is are
was were be its it this that new says said say report reports reported hit hits hits struck
cyber cyberattack cyberattacks attack attacks attacked hacker hackers hack hacked hacking
ransomware breach breaches data security incident incidents malware global company firm
suspected confirms confirmed amid following halt halts halted shuts shut down systems system
production operations network networks major giant warns warning probe investigation
claims claim stolen leak leaked exposes exposed affected impact update updated breaking
news week day today latest more than how why what who
exploit exploits exploited exploiting exposing expose discloses disclose disclosed
restores restore restored warn warns warned customer customers user users people
million millions email emails addresses information personal records details
vulnerability vulnerabilities flaw flaws zero patch patched active actively critical
involving cybersecurity under no yet now could may""".split())


def _tokens(title):
    return {w for w in re.findall(r"[a-z0-9]+", title.lower())
            if len(w) >= 2 and w not in CLUSTER_STOP and not w.isdigit()}


GEO_WORDS = set("""us usa uk eu india indian china chinese russia russian korea korean south north
japan japanese australia australian iran iranian israel german germany french france swiss
african africa american europe european asia asian global world worldwide""".split())


def _lead(title, n=3):
    """First few meaningful words - headlines usually start with the victim's name."""
    words = [w for w in re.findall(r"[a-z0-9]+", title.lower())
             if len(w) >= 2 and w not in CLUSTER_STOP and not w.isdigit()]
    return set(words[:n])


def cluster(items):
    """Group reports of the same story. Biggest stories (most sources) first."""
    df = {}
    for it in items:
        for t in _tokens(it["title"]):
            df[t] = df.get(t, 0) + 1
    clusters = []
    for it in items:
        tk, lead = _tokens(it["title"]), _lead(it["title"])
        for c in clusters:
            same_name = {t for t in (lead & c["lead"])
                         if t not in GEO_WORDS and len(t) >= 2 and df.get(t, 0) <= 15}
            if len(tk & c["seed"]) >= 2 or same_name:
                c["items"].append(it)
                break
        else:
            clusters.append({"seed": tk, "lead": lead, "items": [it]})
    for c in clusters:
        c["sources"] = len({i["source"] for i in c["items"]})
        # prefer a report with a short, direct link as the one we show
        c["best"] = sorted(c["items"], key=lambda i: (len(i.get("link") or "") > 150,))[0]
        c["india"] = any(is_india(i) for i in c["items"])
        ot = sum(1 for i in c["items"] if i.get("grp") == "OT")
        c["grp"] = "OT" if ot and ot * 2 >= len(c["items"]) else "IT"
    clusters.sort(key=lambda c: (-c["sources"], 0 if (INDIA_FIRST and c["india"]) else 1))
    return clusters


def _line(c, tag=""):
    it = c["best"]
    flag = "🇮🇳 " if c["india"] else ""
    link = it.get("link") or ""
    tail = f"\n  {link}" if link and len(link) <= 150 else ""
    n = f" - 📰 {c['sources']} reports" if c["sources"] > 1 else ""
    return f"• {tag}{flag}{it['title']} ({it['source']}){n}{tail}"


TOP_STORIES = 5
IT_LINES = 8
OT_LINES = 6


def digest_text(it_items, ot_items):
    items = [dict(i, grp="IT") for i in it_items] + [dict(i, grp="OT") for i in ot_items]
    allc = cluster(items)
    top = [c for c in allc if c["sources"] >= 3][:TOP_STORIES]
    rest = [c for c in allc if c not in top]
    rest_it = [c for c in rest if c["grp"] == "IT"]
    rest_ot = [c for c in rest if c["grp"] == "OT"]
    parts = []
    if top:
        parts.append("🔥 TOP STORIES (most reported)\n\n" + "\n\n".join(
            _line(c, "🏭 " if c["grp"] == "OT" else "💻 ") for c in top))

    def section(head, cl, n):
        lines = [_line(c) for c in cl[:n]] or ["No new incidents."]
        if len(cl) > n:
            lines.append(f"…and {len(cl) - n} more stories.")
        return head + "\n\n" + "\n\n".join(lines)
    parts.append(section("💻 IT INCIDENTS", rest_it, IT_LINES))
    parts.append(section("🏭 OT / INDUSTRIAL INCIDENTS", rest_ot, OT_LINES))
    return "\n\n━━━━━━━━━━\n\n".join(parts)


def write_daily_feed(entries):
    items_xml = "".join(
        f"<item><title>{_xml(e['title'])}</title><link>{_xml(e['link'])}</link>"
        f"<description>{_xml(e['text'])}</description>"
        f"<guid isPermaLink=\"false\">{_xml(e['guid'])}</guid>"
        f"<pubDate>{e['date']}</pubDate></item>" for e in entries)
    xml = ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
           "<title>Cyber Alerts Daily</title><link>https://github.com</link>"
           "<description>Daily cyber incident digest</description>"
           f"{items_xml}</channel></rss>")
    with open(DAILY_FEED, "w", encoding="utf-8") as f:
        f.write(xml)


def add_daily_entry(title, text, link):
    os.makedirs(FEED_DIR, exist_ok=True)
    try:
        with open(DAILY_HISTORY, encoding="utf-8") as f:
            hist = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        hist = []
    hist.insert(0, {"guid": f"daily-{int(time.time())}", "title": title, "text": text,
                    "link": link, "date": time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime())})
    hist = hist[:15]
    with open(DAILY_HISTORY, "w", encoding="utf-8") as f:
        json.dump(hist, f, ensure_ascii=False, indent=0)
    write_daily_feed(hist)


def update_daily_digest(groups):
    os.makedirs(FEED_DIR, exist_ok=True)
    if not os.path.exists(DAILY_FEED):
        add_daily_entry("✅ Cyber Alert Bot is active",
                        "You'll get one daily digest here every morning at 8 AM IST, "
                        "with 💻 IT and 🏭 OT cyber incidents from around the world. "
                        "🇮🇳 India stories come first.", "https://github.com")
    try:
        with open(PENDING_FILE, encoding="utf-8") as f:
            pending = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        pending = {"IT": [], "OT": [], "last_digest": ""}
    for g in ("IT", "OT"):
        pending.setdefault(g, [])
        pending[g] = (pending[g] + [_slim(it) for it in groups.get(g, [])])[-200:]

    ist_now = time.gmtime(time.time() + 5.5 * 3600)
    today = time.strftime("%Y-%m-%d", ist_now)
    # No digest on Sundays: Sunday's news comes in Monday's digest. This keeps
    # IFTTT's free plan (1,000 credits, 35 per post) within its monthly limit.
    if (ist_now.tm_hour >= DIGEST_HOUR_IST and ist_now.tm_wday != 6
            and pending.get("last_digest") != today):
        it_items, ot_items = pending["IT"], pending["OT"]
        title = (f"🛡️ Daily Cyber Incident Digest - {time.strftime('%d %b %Y', ist_now)} "
                 f"({len(it_items)} IT, {len(ot_items)} OT)")
        text = digest_text(it_items, ot_items)
        link = (it_items or ot_items or [{"link": "https://github.com"}])[0]["link"]
        add_daily_entry(title, text, link)
        pending = {"IT": [], "OT": [], "last_digest": today}
        print(f"Published daily digest: {len(it_items)} IT, {len(ot_items)} OT.")

    with open(PENDING_FILE, "w", encoding="utf-8") as f:
        json.dump(pending, f, ensure_ascii=False, indent=0)


def round_robin(items):
    """Mix items from different sources so one site doesn't fill the list."""
    by_src, order = {}, []
    for it in items:
        if it["source"] not in by_src:
            by_src[it["source"]] = []
            order.append(it["source"])
        by_src[it["source"]].append(it)
    out = []
    while any(by_src.values()):
        for src in order:
            if by_src[src]:
                out.append(by_src[src].pop(0))
    return out


def post_catchup(all_items):
    """Run by hand (Actions > Run workflow > catch-up): posts the latest
    incidents that are in the news feeds right now, as one Arattai post."""
    groups, keys = {"IT": [], "OT": []}, set()
    for it in all_items:
        key = re.sub(r"[^a-z0-9]", "", it["title"].lower())[:70]
        if key in keys:
            continue
        keys.add(key)
        if it.get("always") and it.get("source") == "CISA KEV":
            continue  # old exploited-vulnerability list, not news
        if it.get("always") or is_incident(it):
            groups[category(it)].append(it)
    it_items, ot_items = round_robin(groups["IT"]), round_robin(groups["OT"])
    ist_now = time.gmtime(time.time() + 5.5 * 3600)
    title = (f"📋 Latest Cyber Incidents (catch-up) - {time.strftime('%d %b %Y %H:%M', ist_now)} IST "
             f"({len(it_items)} IT, {len(ot_items)} OT)")
    text = digest_text(it_items, ot_items)
    link = (it_items or ot_items or [{"link": "https://github.com"}])[0]["link"]
    # replace any earlier catch-up post that IFTTT hasn't picked up yet
    try:
        with open(DAILY_HISTORY, encoding="utf-8") as f:
            hist = json.load(f)
        hist = [e for e in hist if not e["title"].startswith("📋")]
        with open(DAILY_HISTORY, "w", encoding="utf-8") as f:
            json.dump(hist, f, ensure_ascii=False, indent=0)
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    add_daily_entry(title, text, link)
    print(f"Posted catch-up: {len(it_items)} IT, {len(ot_items)} OT.")
    print(title)
    print(text)


# ---------------------------------------------------------------
# Main
# ---------------------------------------------------------------
def main():
    state = load_state()
    first_run = state is None
    seen = list(state["seen"]) if state else []
    seen_set = set(seen)

    groups = {"OT": [], "IT": []}
    all_items = collect()
    if os.environ.get("CATCHUP", "").lower() == "true":
        post_catchup(all_items)
    for it in all_items:
        # same story from several newspapers -> send once
        title_key = "T:" + re.sub(r"[^a-z0-9]", "", it["title"].lower())[:70]
        if it["id"] in seen_set or title_key in seen_set:
            continue
        seen += [it["id"], title_key]
        seen_set.update([it["id"], title_key])
        if it.get("always") or is_incident(it):
            groups[category(it)].append(it)

    if first_run:
        save_state(seen)
        send_whatsapp("✅ *Cyber Alert Bot is active.*\n"
                      "You'll get 🏭 *OT* and 💻 *IT* incidents from around the world as separate messages. 🇮🇳 India stories come first.",
                      "IT")
        if os.environ.get("WHATSAPP_PHONE_OT", "").strip():
            send_whatsapp("✅ *Cyber Alert Bot is active.*\n"
                          "This number will receive 🏭 *OT* incidents.", "OT")
        publish_arattai_feeds([
            ("IT", "✅ Cyber Alert Bot is active (IT)",
             "You'll get 💻 IT cyber incidents from around the world here.", "https://github.com"),
            ("OT", "✅ Cyber Alert Bot is active (OT)",
             "You'll get 🏭 OT / industrial cyber incidents from around the world here.", "https://github.com"),
        ])
        update_daily_digest({})
        print(f"First run: stored {len(seen)} existing stories.")
        return

    print(f"New: {len(groups['OT'])} OT, {len(groups['IT'])} IT.")
    outbox = []
    if groups["OT"]:
        outbox += [("OT", m) for m in build_messages(groups["OT"], "🏭 *OT / Industrial Cyber Alert*")]
    if groups["IT"]:
        outbox += [("IT", m) for m in build_messages(groups["IT"], "💻 *IT Cyber Incident Alert*")]

    feed_entries = []
    if groups["OT"]:
        feed_entries.append(("OT", f"🏭 OT / Industrial Cyber Alert ({len(groups['OT'])} new)",
                             arattai_text(groups["OT"]), groups["OT"][0]["link"]))
    if groups["IT"]:
        feed_entries.append(("IT", f"💻 IT Cyber Incident Alert ({len(groups['IT'])} new)",
                             arattai_text(groups["IT"]), groups["IT"][0]["link"]))
    if feed_entries:
        publish_arattai_feeds(feed_entries)
    update_daily_digest(groups)

    if not os.environ.get("WHATSAPP_PHONE") and not os.environ.get("DRY_RUN"):
        outbox = []  # Arattai-only mode: no WhatsApp secrets set

    for i, (group, msg) in enumerate(outbox):
        send_whatsapp(msg, group)
        if i < len(outbox) - 1:
            time.sleep(10)  # be gentle with the free API

    save_state(seen)


if __name__ == "__main__":
    main()
