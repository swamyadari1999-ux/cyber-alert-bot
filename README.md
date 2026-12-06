# Cyber Incident Alert Bot for Arattai and WhatsApp (free)

Every 30 minutes this bot reads cyber-security news from around the world
(The Hacker News, BleepingComputer, SecurityWeek, Dark Reading, The Record,
Security Affairs, Infosecurity Magazine, Krebs on Security, CISA, UK NCSC,
plus Google News searches across world newspapers), picks out new incidents
(breaches, ransomware, zero-days, attacks…) and sends them to Arattai (via IFTTT)
and/or WhatsApp.

Alerts come as **two separate messages**:

- 🏭 **OT / Industrial** – SCADA, ICS, PLCs, power grids, water, oil & gas, factories,
  and vendors such as Siemens, Schneider, Rockwell and ABB.
- 💻 **IT** – everything else: corporate networks, cloud, apps, data breaches…

🇮🇳 Incidents involving India (CERT-In, ET CISO, Indian newspapers) are marked 🇮🇳 and shown first.
The same story from several newspapers is sent only once.

**Cost: ₹0.** Runs on GitHub Actions (free for public repositories).

## Arattai setup

The bot publishes two feeds in this repository. **IFTTT** (free) posts each new alert into Arattai.

- IT feed: https://raw.githubusercontent.com/swamyadari1999-ux/cyber-alert-bot/main/feeds/it.xml
- OT feed: https://raw.githubusercontent.com/swamyadari1999-ux/cyber-alert-bot/main/feeds/ot.xml

1. In Arattai, create two channels you manage: "Cyber Alerts IT" and "Cyber Alerts OT".
2. In IFTTT (https://ifttt.com) tap **Create**:
   - **If This** → **RSS Feed** → **New feed item** → paste the IT feed link.
   - **Then That** → **Arattai** → **Post a message** → choose "Cyber Alerts IT".
   - **Text**: add `EntryTitle`, press Enter, then add `EntryContent`.
   - **Continue → Finish**.
3. Repeat with the OT feed link and "Cyber Alerts OT".

The free IFTTT plan checks feeds about once an hour, so Arattai alerts can be up to an hour late.
If IFTTT says you've run out of credits, change the schedule in
`.github/workflows/cyber-alert.yml` from `*/30 * * * *` to `0 */2 * * *`.

## Optional: WhatsApp too (CallMeBot, free for personal use)

1. Save **+34 644 97 54 14** in your contacts and send it on WhatsApp:
   `I allow callmebot to send me messages`. It replies with your API key.
2. Repository → **Settings → Secrets and variables → Actions → New repository secret**:
   `WHATSAPP_PHONE` (e.g. `+919876543210`) and `CALLMEBOT_APIKEY`.

## Customising (edit cyber_alert.py)

- `FEEDS` – add news sources (any RSS/Atom URL).
- `ONLY_INCIDENTS = False` – get every story, not just incidents.
- `INCIDENT_WORDS`, `OT_WORDS`, `INDIA_WORDS` – what counts as an incident, OT, or India.
- `INDIA_SEARCHES` – Indian news searches (add your company, city or sector).
- `INDIA_FIRST = False` – mix world and India news equally.
- `SEND_ALL_ICS_ADVISORIES = False` – fewer CISA ICS advisories.
- `MAX_ALERTS_PER_GROUP` – maximum alerts per check for IT and OT each.

## Running it by hand / troubleshooting

Actions tab → **Cyber Incident Alerts** → **Run workflow**. Open the latest run to read its log.
GitHub pauses schedules after 60 days without activity; the bot commits whenever there's news,
but if it's ever paused, press "Enable workflow" in the Actions tab.
