# 🔐 PassGuard — Password Leak Checker

A cybersecurity web application that helps users evaluate password security.
Built with **FastAPI** (Python) + **vanilla HTML/CSS/JS**.

---

## Features

| Feature | Description |
|---|---|
| **Leak Checker** | SHA-256 hashes password, compares against ~1000 common leaked hashes in SQLite |
| **Strength Meter** | Evaluates 6 criteria with animated progress bar |
| **Security Score** | 0–100 score with animated SVG ring |
| **Recommendations** | Rule-based, contextual security advice |
| **Password Generator** | Cryptographically secure via Python `secrets` module |
| **Copy to Clipboard** | One-click copy with toast notification |

---

## Project Structure

```
password-leak-checker/
├── frontend/
│   ├── index.html          Single-page dashboard
│   ├── style.css           Dark cybersecurity theme
│   └── script.js           All UI logic + API integration
│
├── backend/
│   ├── __init__.py
│   ├── main.py             FastAPI app, Pydantic models, routes
│   ├── database.py         SQLite init, seeding, hash lookup
│   ├── password_checker.py SHA-256 hashing, leak detection
│   ├── strength_checker.py Six-criterion strength evaluator
│   ├── generator.py        Secure password generator
│   ├── recommendations.py  Rule-based recommendation engine
│   └── database.db         Auto-created on first run
│
├── requirements.txt
└── README.md
```

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Run the server

```bash
# Run from the project root directory
uvicorn backend.main:app --reload
```

### 3. Open the app

Navigate to **http://localhost:8000** in your browser.

API documentation is available at **http://localhost:8000/api/docs**

---

## API Reference

### `POST /api/check-password`

Check a password for leaks and evaluate its strength.

**Request:**
```json
{ "password": "your_password" }
```

**Response:**
```json
{
  "leak_status": "found",
  "strength": "medium",
  "strength_criteria": {
    "length_8": true,
    "length_12": false,
    "uppercase": false,
    "lowercase": true,
    "numbers": true,
    "special": false
  },
  "score": 0,
  "recommendations": [
    "⚠️ Change this password immediately...",
    "Never reuse a password..."
  ]
}
```

---

### `GET /api/generate-password?length=16`

Generate a cryptographically secure random password.

**Response:**
```json
{ "generated_password": "K#8v!2Lm$Q7xP@4R" }
```

---

## Security Architecture

| Concern | Implementation |
|---|---|
| **No plain-text storage** | Only SHA-256 hex digests stored in `leaked_passwords` table |
| **No password logging** | Log statements explicitly omit passwords and hashes |
| **Input validation** | Pydantic models enforce `min_length=1`, `max_length=256` |
| **SQL injection** | Parameterised queries only — no string concatenation |
| **XSS prevention** | `escapeHtml()` applied to all API text rendered in the DOM |
| **CSPRNG** | Password generator uses Python `secrets` module (OS-level RNG) |
| **Idempotent seeding** | Database seeded only once; existing data preserved on restart |

---

## Scoring Logic

| Condition | Effect |
|---|---|
| Very Strong password | Base score: **100** |
| Strong password | Base score: **80** |
| Medium password | Base score: **50** |
| Weak password | Base score: **20** |
| Password leaked | **−50 points** (floored at 0) |

**Example:** Strong + Leaked = 80 − 50 = **30 / 100**

---

## Strength Criteria

| Criterion | Condition |
|---|---|
| Length ≥ 8 | At least 8 characters |
| Length ≥ 12 | At least 12 characters |
| Uppercase | Contains A–Z |
| Lowercase | Contains a–z |
| Numbers | Contains 0–9 |
| Special Chars | Contains `!@#$%^&*…` |

Criteria met → Strength level:
- **0–2** → Weak
- **3–4** → Medium
- **5** → Strong
- **6** → Very Strong
