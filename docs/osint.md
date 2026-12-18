# OSINT, social media, dark web, and breach checks

Open **OSINT & exposure** in the console. These checks help find exposed employee data and
suspicious payment or ERP activity. They only use data you enter, local imported records, and
optional provider API keys. They do not log in to social networks or scrape private content.

## Social media monitoring

Add an employee account with platform, handle, optional email, optional profile URL, and known
visibility. Supported platforms: X, Facebook, Instagram, LinkedIn, TikTok, YouTube, GitHub,
Threads, Snapchat, other.

**Check all accounts** with *allow public page read* off uses the visibility you entered and local
breach/dark web indicators. With it on, NYXARA fetches the public profile URL (safe URL check,
public addresses only, 512 KB limit, read-only) and looks for public markers, email addresses,
phone patterns, and contact/address wording.

Limits: many social networks show a login wall to unknown clients, so the result can stay
`unknown`. Reliable checks for X, Meta, LinkedIn, TikTok, YouTube, and GitHub need approved API
access and a key in **API integrations**.

Findings create `exposure_found` events and rule `nyx-1037`.

## Employee exposure check

Enter name and any of email, phone, username, department, or role. NYXARA checks:

- local breach and dark web records (see below)
- monitored social accounts for that employee or email
- public account findings

The result gives a risk score (0–100), severity, findings, and a saved report under
`GET /api/defense/osint/reports`. It creates an alert when it finds exposure.

## Dark web and breached data

- **Import records**: `POST /api/defense/osint/breach/import` with a JSON list (max 1000) of
  `{type, value, source}`. Types: email, phone, username, domain, ip. Values are stored as
  indicators tagged `breach` and `darkweb`. Do not import plaintext passwords.
- **Check identifiers**: `POST /api/defense/osint/darkweb/check` with email, phone, username,
  domain, or an identifiers list. It checks local indicators and, if Have I Been Pwned is enabled
  with an API key, asks the HIBP API for email accounts.
- **Providers needing a key**: HIBP, DeHashed, LeakCheck, Intelligence X. Add keys in
  **OSINT & exposure → API integrations**. Live lookups need internet access; air-gapped sites can
  use imported records.

## API integrations

The integration list has four groups: payment, ERP, dark web, social. Add a key only for providers
you have access to. Keys are write-only in the API.

## Legal and ethical use

Use these checks only for your own organization and staff, with a lawful basis. Do not use them to
harass, stalk, or profile people outside your security scope. Tell employees what is monitored and
follow applicable local cybersecurity and data protection
rules.
