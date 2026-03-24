# TripleThreat Security Lab

**Break it. Fix it. Understand it.**

I built this to learn web security the way it actually clicks — by attacking a real app, seeing why it breaks, and then switching on the defenses. It's a Flask + React web app with intentional vulnerabilities that you can toggle on and off with a 3-way mode switch.

If you're studying cybersecurity, building a portfolio, or teaching a class — this is for you.

---

## What Is This?

Think of it like a practice lock for websites. You get to pick it, see why it opened, then watch the upgraded lock stop the same technique.

The app has three modes you can switch between instantly:

- **Vulnerable** — Everything is broken on purpose. SQL injection works, XSS executes, you can view anyone's profile and password. This is what bad code looks like.
- **Partial** — Some stuff is fixed (SQLi, passwords, rate limiting), but XSS and IDOR are still wide open. This is the lesson most people miss — patching one thing doesn't mean you're safe.
- **Secure** — All defenses on. Parameterized queries, bcrypt, HTML escaping, access control, rate limiting. Same attacks, they all fail now.

No security background needed. The app shows you what to try and explains why it works (or doesn't).

---

## Quick Start

You need Python 3.10+ and Node.js 18+.

```bash
git clone https://github.com/S1YOL/TripleThreat-Security-Lab.git
cd TripleThreat-Security-Lab
python -m venv venv && source venv/bin/activate
pip install flask bcrypt
cd frontend && npm install && npm run build && cd ..
python app.py
```

Open **http://localhost:5000/app/** and log in:

| Username | Password    |
|----------|-------------|
| admin    | password123 |
| alice    | alice2024   |
| bob      | letmein     |

---

## The 3 Modes

The mode selector at the top changes how the entire backend behaves — no page reload needed.

| What's vulnerable?        | Vulnerable | Partial | Secure |
|--------------------------|:----------:|:-------:|:------:|
| SQL Injection (login)     | Yes        | No      | No     |
| SQL Injection (blind)     | Yes        | No      | No     |
| SQL Injection (2nd-order) | Yes        | No      | No     |
| Stored XSS (comments)    | Yes        | Yes     | No     |
| IDOR (profile access)    | Yes        | Yes     | No     |
| Plain-text passwords      | Exposed    | Hashed  | Hashed |
| Rate limiting             | Off        | On      | On     |
| Detection engine          | Logs only  | Logs only | Blocks |

The point of Partial mode: fixing SQL injection is great, but if you stop there, attackers can still steal sessions through XSS and read other people's data through IDOR. Security is layers.

---

## What's Inside

### Login Page
SQL injection playground. In vulnerable mode, `' OR '1'='1' --` gets you in as admin. In secure mode, same payload just fails — parameterized query treats it as a literal string. Rate limiting kicks in after 5 bad attempts.

### Dashboard
Live event log that polls every 5 seconds. Shows every login, attack, comment, and IDOR access with risk scores and color-coded badges. Vulnerability reference cards flip between ACTIVE and FIXED depending on the mode.

### Lab (5 Tabs)

**Query Visualizer** — Type any username/password and see the raw SQL that gets built, side by side. Vulnerable path shows your injection highlighted in red. Parameterized path shows how it stays safe. Live risk scoring as you type.

**Attack Simulator** — 8 pre-built payloads you can fire with one click. Classic OR bypass, UNION dump, blind probes, stacked queries, schema enum, error-based extraction. Each shows CVSS score, whether it succeeded or got blocked, and what query was executed.

**Blind SQLi** — Boolean and time-based injection demos. The response only says "found" or "not found" — no data visible — but you can still extract info by asking the database yes/no questions. Clickable example payloads.

**Second-Order Injection** — Two-stage attack. Stage 1 stores a payload safely (parameterized INSERT). Stage 2 uses that stored value in a string-concatenated query — and the injection fires. Shows why data from your own DB isn't automatically safe.

**Detection Engine** — Paste any string and see which of the 35 regex signatures match, what risk score it gets, and why. Quick-fire chips for common payloads. Full signature library browser.

### Comments Page
Stored XSS demo. Post `<script>alert('XSS')</script>` in vulnerable mode and it actually runs. In secure mode, it gets escaped to harmless text.

### Profile Page
IDOR demo. Change the user ID in the URL to see other people's profiles and plain-text passwords. In secure mode, you get a 403.

---

## The Vulnerabilities

### SQL Injection
The vulnerable login does `"SELECT * FROM users WHERE username='" + input + "'"`. Enter `' OR '1'='1' --` and the WHERE clause becomes always-true — you're in. The fix is parameterized queries: `cursor.execute("SELECT * FROM users WHERE username = ?", (input,))`. The input is data, never code. Equifax got breached in 2017 through SQLi — 147 million records.

### Stored XSS
Comments in vulnerable mode render as raw HTML. A `<script>` tag in a comment runs in every user's browser. The fix is HTML escaping — `<` becomes `&lt;`, so the browser shows it as text instead of running it. British Airways lost 380,000 payment cards to XSS in 2018.

### IDOR
The profile URL is `/profile/<user_id>`. Vulnerable mode doesn't check if you're allowed to see that profile — just fetches whatever ID you give it. The fix is checking `if requested_id != session_user_id: return 403`. Simple but constantly forgotten.

### Plain-Text Passwords
Vulnerable mode stores passwords as-is. If the database leaks, every password is readable. The fix is bcrypt — a one-way hash. Even with a full DB dump, attackers can't reverse the hashes. LinkedIn learned this the hard way in 2012.

### No Rate Limiting
Vulnerable mode lets you try passwords forever. The fix is tracking failed attempts per IP and locking out after 5 failures for 60 seconds. Without this, credential stuffing attacks can test thousands of stolen passwords per minute.

### Second-Order Injection
The payload enters through a safe channel (parameterized INSERT) and sits in the DB looking harmless. When another query pulls that value out and concatenates it into SQL — the injection fires. Harder to detect because the entry point is clean. Automated scanners usually miss it.

### Blind SQLi
When the app only returns "found" or "not found" — no error messages, no data — attackers can still extract everything by asking true/false questions one character at a time. Time-based variant uses sleep delays as the signal. sqlmap automates this entirely.

---

## How It's Built

| Layer     | Tech                              |
|-----------|-----------------------------------|
| Backend   | Python 3, Flask                   |
| Database  | SQLite                            |
| Hashing   | bcrypt                            |
| Frontend  | React 18, Vite, Framer Motion     |
| Styling   | Custom CSS (no UI framework)      |

### Architecture

The core idea is a **dual-path system**. Every security-sensitive operation has two implementations:

```python
# Vulnerable: string concatenation (injectable)
def login_vulnerable(username, password):
    query = "SELECT * FROM users WHERE username='{}' AND password_plain='{}'".format(username, password)
    return conn.execute(query).fetchone()

# Secure: parameterized query + bcrypt
def login_secure(username, password):
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if bcrypt.checkpw(password.encode(), row["password_hash"].encode()):
        return row
```

The mode switch just picks which function to call. Same UI, same inputs, different backend behavior.

### Project Structure

```
TripleThreat-Security-Lab/
├── app.py              # Flask routes, rate limiting, auth
├── database.py         # SQLite — vulnerable & secure query paths
├── detector.py         # 35-signature regex detection engine
├── simulator.py        # 8 attack payloads
├── templates/          # Jinja2 templates (legacy HTML version)
├── static/             # Legacy CSS/JS
└── frontend/           # React SPA (served at /app/)
    └── src/
        ├── api/        # API client
        ├── context/    # Auth + Mode state
        ├── components/ # Navbar, RiskBadge, Toast, ParticleCanvas, etc.
        └── pages/      # Login, Dashboard, Lab (5 tabs), Comments, Profile
```

### API Endpoints

| Method | Path                       | What it does                          | Auth? |
|--------|----------------------------|---------------------------------------|:-----:|
| GET    | `/api/mode`                | Get current mode                      | No    |
| POST   | `/api/mode`                | Switch mode                           | No    |
| POST   | `/api/login`               | Login (returns JSON)                  | No    |
| GET    | `/api/me`                  | Current session user                  | No*   |
| GET    | `/api/logs`                | Event log (last 200)                  | Yes   |
| POST   | `/api/logs/clear`          | Wipe event log                        | Yes   |
| POST   | `/api/query`               | Query visualizer                      | Yes   |
| GET    | `/api/payloads`            | Attack payload list (creds stripped)   | Yes   |
| POST   | `/api/attack`              | Run an attack payload                 | Yes   |
| GET    | `/api/blind`               | Blind SQLi probe                      | Yes   |
| POST   | `/api/second-order/store`  | Store display name (Stage 1)          | Yes   |
| GET    | `/api/second-order/query`  | Trigger second-order query (Stage 2)  | Yes   |
| GET    | `/api/detect`              | Run detection engine on text          | No    |
| GET/POST | `/api/comments`          | Read/post comments                    | Yes   |
| GET    | `/api/users`               | List users (id + username only)       | Yes   |
| GET    | `/api/profile/<id>`        | Profile data                          | Yes   |

*Returns 401 if not logged in.

### Detection Engine

35 regex signatures across 9 categories: AUTH_BYPASS, UNION_ATTACK, STACKED_QUERIES, BLIND_BOOLEAN, BLIND_TIME, SCHEMA_ENUM, ERROR_BASED, XSS, COMMENT_ABUSE. Each has a weight (1-10). Scores sum up to 0-100, mapped to risk levels (Low/Medium/High/Critical).

---

## Development

Two terminals:

```bash
# Terminal 1 — Flask
source venv/bin/activate && python app.py

# Terminal 2 — Vite (hot reload)
cd frontend && npm run dev
```

Vite proxies `/api/*` to Flask. Visit `http://localhost:5173/app/`.

### Adding payloads

Drop a new entry in the `PAYLOADS` list in `simulator.py`. The Attack Simulator picks it up automatically.

### Adding detection signatures

Add to `SIGNATURES` in `detector.py`. Same — the engine picks it up on next request.

### Adding new vuln demos

1. Write `vulnerable_thing()` and `secure_thing()` in `database.py`
2. Add a Flask route that picks based on `app_mode["value"]`
3. Create a React tab component in `frontend/src/pages/lab/`
4. Register it in `LabPage.jsx`

---

## Heads Up

> **This app is vulnerable on purpose.** That's the whole point.
>
> - Don't put it on the internet
> - Don't enter real passwords
> - Don't use these techniques on anything you don't own
> - Unauthorized access is a crime — seriously

---

## License

MIT — do whatever you want with it.

Copyright (c) 2026 S1YOL
