# Password Leak Checker — Implementation Plan

A full-stack cybersecurity web application built with FastAPI (Python) and a modern HTML/CSS/JS frontend. The app allows users to check if their password appears in a leaked-password database, evaluate strength, generate secure passwords, and receive tailored security recommendations.

---

## Proposed Changes

### Backend (`backend/`)

#### [NEW] `main.py`
FastAPI entry point. Defines CORS middleware, mounts static files, and registers routes:
- `POST /api/check-password` — hashes password, queries DB, computes strength & score, returns recommendations
- `GET /api/generate-password?length=16` — returns a cryptographically random password

#### [NEW] `database.py`
- Initializes SQLite `database.db` with `leaked_passwords(id, password_hash)` table
- Seeds ~1000 SHA-256 hashes of commonly leaked passwords (loaded from an embedded list)
- Exposes `check_hash(sha256_hex) -> bool`

#### [NEW] `password_checker.py`
- `hash_password(password: str) -> str` — SHA-256 hexdigest (password never stored)
- `check_leak(password: str) -> bool` — hashes then delegates to `database.check_hash`

#### [NEW] `strength_checker.py`
- `evaluate_strength(password: str) -> dict` containing:
  - Per-criterion pass/fail (`length_8`, `length_12`, `uppercase`, `lowercase`, `numbers`, `special`)
  - `level`: Weak / Medium / Strong / Very Strong
  - `score_base` (20 / 50 / 80 / 100)

#### [NEW] `generator.py`
- `generate_password(length: int) -> str` — uses `secrets` module; guarantees at least one char from each character class

#### [NEW] `recommendations.py`
- `get_recommendations(strength_level, is_leaked) -> list[str]` — rule-based engine; returns ordered, actionable advice

#### [NEW] `database.db`
Auto-created at runtime from `database.py` seed logic.

---

### Frontend (`frontend/`)

#### [NEW] `index.html`
Single-page app with three logical sections:
1. **Hero / Password Input** — input field, show/hide toggle, "Check Password" CTA
2. **Results Dashboard** — leak status badge, animated strength meter, circular security score gauge, recommendations list
3. **Password Generator** — length selector, generate button, password display with copy-to-clipboard

#### [NEW] `style.css`
- Dark cybersecurity theme (deep navy + electric cyan + neon red accents)
- Google Fonts: `Inter` + `JetBrains Mono` (for generated passwords)
- Glassmorphism cards, animated gradients, micro-animations
- Fully responsive (mobile-first)

#### [NEW] `script.js`
- Calls `/api/check-password` and renders results dynamically
- Animated score counter, strength bar fill animation
- Copy-to-clipboard with toast feedback
- Show/hide password toggle
- Form validation with real-time feedback

---

### Root Files

#### [NEW] `requirements.txt`
```
fastapi
uvicorn[standard]
```

#### [NEW] `README.md`
Setup instructions, architecture notes, security notes.

---

## Architecture Diagram

```
User Browser
    │
    ▼
frontend/index.html + style.css + script.js
    │  (fetch API calls)
    ▼
FastAPI (main.py)  ←→  SQLite (database.db)
    ├── password_checker.py  (SHA-256, leak check)
    ├── strength_checker.py  (criteria evaluation)
    ├── generator.py         (secrets-based generation)
    └── recommendations.py  (rule engine)
```

---

## Security Implementation

| Concern | Solution |
|---|---|
| Password never stored | Only SHA-256 hash used for comparison; password object never persisted |
| No logging of passwords | Logger configured to redact request bodies |
| Input validation | Pydantic models on all POST bodies; max length enforced |
| CORS | Restricted origins in production; open for local dev |
| Hash-only DB | ~1000 SHA-256 hashes of known-leaked passwords seeded at startup |

---

## Verification Plan

### Automated
- Run `uvicorn backend.main:app --reload` and confirm startup
- `curl -X POST /api/check-password` with a known-leaked password (e.g. `password123`) → expect `leak_status: found`
- `curl /api/generate-password?length=16` → expect 16-char password

### Manual
- Open `http://localhost:8000` → confirm UI renders correctly
- Test all four features end-to-end
- Verify responsive layout on mobile viewport
