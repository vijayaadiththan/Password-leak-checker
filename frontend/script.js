/**
 * script.js — Password Leak Checker Frontend
 * ============================================
 * Permanent-fix architecture:
 *   - ALL document.getElementById / querySelectorAll calls happen INSIDE
 *     initDOM(), which is called from the DOMContentLoaded handler.
 *     This guarantees every element exists before any property is accessed.
 *   - The <script> tag also carries the `defer` attribute (see index.html)
 *     for a second layer of safety.
 *   - Every setAttribute() call is wrapped through safeSetAttr(), which
 *     performs a null-check and logs a warning if the element is missing,
 *     instead of throwing an uncaught TypeError.
 *
 * Sections:
 *   1.  Constants
 *   2.  Application State
 *   3.  DOM Reference Object  ← populated inside initDOM(), NOT at top level
 *   4.  Safe DOM Helpers
 *   5.  Utility Helpers
 *   6.  Password Visibility Toggle
 *   7.  API: Check Password
 *   8.  Render: Results dispatcher
 *   9.  Render: Leak Status
 *   10. Render: Strength Meter
 *   11. Render: Security Score Ring
 *   12. Render: Criteria Checklist
 *   13. Render: Recommendations
 *   14. API: Generate Password
 *   15. Copy to Clipboard + Toast
 *   16. Length Selector
 *   17. Smooth Scroll
 *   18. Init — wired to DOMContentLoaded
 *
 * Security Note:
 *   Passwords are sent to the backend over HTTP (use HTTPS in production).
 *   They are hashed server-side and NEVER stored or logged.
 *   No password value is logged anywhere in this file.
 */

"use strict";

/* ══════════════════════════════════════════════════════════════════════════
   1. CONSTANTS
   ══════════════════════════════════════════════════════════════════════════ */

const API_BASE         = "";               // Same origin — FastAPI serves both
const SCORE_CIRC       = 2 * Math.PI * 55; // SVG circle circumference for r=55
const COUNTER_DURATION = 1200;             // Score counter animation (ms)

const STRENGTH_COLORS = {
  weak:        "weak",
  medium:      "medium",
  strong:      "strong",
  very_strong: "vstrong",
};

const STRENGTH_LABELS = {
  weak:        "Weak",
  medium:      "Medium",
  strong:      "Strong",
  very_strong: "Very Strong",
};

/** How many bar segments light up per strength level (out of 6 total). */
const STRENGTH_SEGMENTS = {
  weak:        2,
  medium:      4,
  strong:      5,
  very_strong: 6,
};

/** Metadata for the six strength criteria checklist items. */
const CRITERIA_META = [
  { key: "length_8",  label: "Length \u2265 8",    icon: "\uD83D\uDCCF" },
  { key: "length_12", label: "Length \u2265 12",   icon: "\uD83D\uDCD0" },
  { key: "uppercase", label: "Uppercase",          icon: "\uD83D\uDD20" },
  { key: "lowercase", label: "Lowercase",          icon: "\uD83D\uDD21" },
  { key: "numbers",   label: "Numbers",            icon: "\uD83D\uDD22" },
  { key: "special",   label: "Special Chars",      icon: "\u2726"       },
];

/* ══════════════════════════════════════════════════════════════════════════
   2. APPLICATION STATE
   ══════════════════════════════════════════════════════════════════════════ */

/** Mutable runtime state — never contains a raw password. */
let state = {
  selectedLength:    16,
  generatedPassword: "",
  passwordVisible:   false,
  isChecking:        false,
};

/* ══════════════════════════════════════════════════════════════════════════
   3. DOM REFERENCE OBJECT
   ══════════════════════════════════════════════════════════════════════════ */

/**
 * DOM is populated lazily inside initDOM() which runs under DOMContentLoaded.
 * Declaring it as `let` (not `const`) at the top level keeps the reference
 * accessible to all functions while ensuring lookups only happen once the
 * parser has finished building the element tree.
 *
 * @type {Record<string, HTMLElement | NodeList | null>}
 */
let DOM = {};

/**
 * Populate the DOM reference object.
 * Called once, at the start of init(), after DOMContentLoaded fires.
 * Any getElementById that returns null here means the id is missing from
 * index.html — a warning is printed so the mismatch is immediately visible.
 */
function initDOM() {
  const get = (id) => {
    const el = document.getElementById(id);
    if (!el) {
      console.warn(`[PassGuard] initDOM: element #${id} not found in HTML.`);
    }
    return el;
  };

  DOM = {
    /* ── Password Input ─────────────────────────────────────────── */
    passwordInput:    get("passwordInput"),
    toggleVisibility: get("toggleVisibility"),
    iconEyeOpen:      get("iconEyeOpen"),
    iconEyeClosed:    get("iconEyeClosed"),
    checkBtn:         get("checkBtn"),
    errorBanner:      get("errorBanner"),
    errorMessage:     get("errorMessage"),

    /* ── Results ────────────────────────────────────────────────── */
    resultsSection:      get("resultsSection"),
    leakStatusBox:       get("leakStatusBox"),
    strengthLevelLabel:  get("strengthLevelLabel"),
    strengthBar:         get("strengthBar"),        // <div id="strengthBar"> — aria-valuenow target
    strengthHint:        get("strengthHint"),
    scoreRingFill:       get("scoreRingFill"),      // <circle id="scoreRingFill">
    scoreValue:          get("scoreValue"),
    criteriaGrid:        get("criteriaGrid"),
    recommendationsList: get("recommendationsList"),

    /* ── Strength bar segments (ids: seg0 … seg5) ───────────────── */
    segments: [0, 1, 2, 3, 4, 5].map((i) => {
      const seg = document.getElementById(`seg${i}`);
      if (!seg) {
        console.warn(`[PassGuard] initDOM: element #seg${i} not found in HTML.`);
      }
      return seg;
    }),

    /* ── Password Generator ─────────────────────────────────────── */
    generateBtn:       get("generateBtn"),
    generatedPassword: get("generatedPassword"),
    copyBtn:           get("copyBtn"),

    /* ── Length buttons (class selector, not id) ────────────────── */
    lenBtns: document.querySelectorAll(".len-btn"),

    /* ── Toast ──────────────────────────────────────────────────── */
    toast: get("toast"),
  };
}

/* ══════════════════════════════════════════════════════════════════════════
   4. SAFE DOM HELPERS
   ══════════════════════════════════════════════════════════════════════════ */

/**
 * Null-safe wrapper around Element.setAttribute().
 * If `el` is null or undefined a console warning is emitted instead of
 * throwing a TypeError, preventing uncaught exceptions from surfacing to
 * the user.
 *
 * @param {HTMLElement|null|undefined} el   - Target element.
 * @param {string}                    name  - Attribute name.
 * @param {string}                    value - Attribute value.
 */
function safeSetAttr(el, name, value) {
  if (el) {
    el.setAttribute(name, value);
  } else {
    console.warn(`[PassGuard] safeSetAttr: tried to set "${name}" on a null element.`);
  }
}

/**
 * Null-safe wrapper around Element.textContent setter.
 * @param {HTMLElement|null|undefined} el
 * @param {string} text
 */
function safeText(el, text) {
  if (el) {
    el.textContent = text;
  }
}

/**
 * Null-safe wrapper around classList operations.
 * @param {HTMLElement|null|undefined} el
 * @param {"add"|"remove"|"toggle"} method
 * @param {...string} classes
 */
function safeClass(el, method, ...classes) {
  if (el) {
    el.classList[method](...classes);
  }
}

/* ══════════════════════════════════════════════════════════════════════════
   5. UTILITY HELPERS
   ══════════════════════════════════════════════════════════════════════════ */

/**
 * Show or hide the error banner.
 * @param {string|null} message — pass null to hide.
 */
function setError(message) {
  if (message) {
    safeText(DOM.errorMessage, message);
    safeClass(DOM.errorBanner, "add", "visible");
  } else {
    safeClass(DOM.errorBanner, "remove", "visible");
  }
}

/**
 * Animate a numeric counter from 0 to `target` over `duration` ms.
 * @param {HTMLElement|null} el
 * @param {number} target
 * @param {number} duration
 */
function animateCounter(el, target, duration) {
  if (!el) return;
  const start = performance.now();

  function tick(now) {
    const elapsed  = now - start;
    const progress = Math.min(elapsed / duration, 1);
    const eased    = 1 - Math.pow(1 - progress, 3); // ease-out cubic
    el.textContent = Math.round(target * eased);
    if (progress < 1) requestAnimationFrame(tick);
  }

  requestAnimationFrame(tick);
}

/**
 * Map a 0-100 score to a CSS custom-property colour token.
 * @param {number} score
 * @returns {string}
 */
function scoreColor(score) {
  if (score >= 80) return "var(--vstrong-color)";
  if (score >= 60) return "var(--strong-color)";
  if (score >= 35) return "var(--medium-color)";
  return "var(--weak-color)";
}

/**
 * Minimal HTML entity escaper — prevents XSS when inserting API text into DOM.
 * @param {string} str
 * @returns {string}
 */
function escapeHtml(str) {
  return String(str)
    .replace(/&/g,  "&amp;")
    .replace(/</g,  "&lt;")
    .replace(/>/g,  "&gt;")
    .replace(/"/g,  "&quot;")
    .replace(/'/g,  "&#039;");
}

/* ══════════════════════════════════════════════════════════════════════════
   6. PASSWORD VISIBILITY TOGGLE
   ══════════════════════════════════════════════════════════════════════════ */

function togglePasswordVisibility() {
  state.passwordVisible = !state.passwordVisible;
  const input = DOM.passwordInput;
  if (!input) return;

  if (state.passwordVisible) {
    input.type = "text";
    if (DOM.iconEyeOpen)   DOM.iconEyeOpen.style.display   = "none";
    if (DOM.iconEyeClosed) DOM.iconEyeClosed.style.display = "block";
    safeSetAttr(DOM.toggleVisibility, "aria-label", "Hide password");
  } else {
    input.type = "password";
    if (DOM.iconEyeOpen)   DOM.iconEyeOpen.style.display   = "block";
    if (DOM.iconEyeClosed) DOM.iconEyeClosed.style.display = "none";
    safeSetAttr(DOM.toggleVisibility, "aria-label", "Show password");
  }

  input.focus();
}

/* ══════════════════════════════════════════════════════════════════════════
   7. API: CHECK PASSWORD
   ══════════════════════════════════════════════════════════════════════════ */

async function checkPassword() {
  if (!DOM.passwordInput) return;
  const password = DOM.passwordInput.value;

  // Client-side validation
  if (!password || !password.trim()) {
    setError("Please enter a password to check.");
    DOM.passwordInput.focus();
    return;
  }
  if (password.length > 256) {
    setError("Password must be 256 characters or fewer.");
    return;
  }

  setError(null);
  setCheckBtnLoading(true);

  try {
    const response = await fetch(`${API_BASE}/api/check-password`, {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ password }),
    });

    if (!response.ok) {
      const err = await response.json().catch(() => ({}));
      throw new Error(err.detail || `Server error (${response.status})`);
    }

    const data = await response.json();
    renderResults(data);

  } catch (err) {
    setError(err.message || "Unable to reach the server. Is the backend running?");
    console.error("[PassGuard] check-password error:", err.message);
  } finally {
    setCheckBtnLoading(false);
  }
}

/** Switch the Check button between its normal and loading visual states. */
function setCheckBtnLoading(loading) {
  state.isChecking = loading;
  if (!DOM.checkBtn) return;
  DOM.checkBtn.disabled = loading;
  DOM.checkBtn.classList.toggle("loading", loading);
}

/* ══════════════════════════════════════════════════════════════════════════
   8. RENDER: RESULTS DISPATCHER
   ══════════════════════════════════════════════════════════════════════════ */

function renderResults(data) {
  const { leak_status, strength, strength_criteria, score, recommendations } = data;

  // Reveal results section
  safeClass(DOM.resultsSection, "remove", "hidden");

  setTimeout(() => {
    if (DOM.resultsSection) {
      DOM.resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, 100);

  renderLeakStatus(leak_status);
  renderStrengthMeter(strength, strength_criteria);
  renderScore(score);
  renderCriteria(strength_criteria);
  renderRecommendations(recommendations, leak_status);
}

/* ══════════════════════════════════════════════════════════════════════════
   9. RENDER: LEAK STATUS
   ══════════════════════════════════════════════════════════════════════════ */

function renderLeakStatus(status) {
  if (!DOM.leakStatusBox) return;
  const found = status === "found";

  const html = found
    ? `<div class="leak-badge found" role="status" aria-label="Password found in breach database">
         <span aria-hidden="true">\u26A0\uFE0F</span> FOUND
       </div>
       <p class="leak-desc">
         This password exists in a known data breach database.
         <strong>Change it immediately.</strong>
       </p>`
    : `<div class="leak-badge not-found" role="status" aria-label="Password not found in breach database">
         <span aria-hidden="true">\u2705</span> NOT FOUND
       </div>
       <p class="leak-desc">
         Not found in our leak database. This does not guarantee
         the password is fully secure \u2014 check strength below.
       </p>`;

  DOM.leakStatusBox.innerHTML = html;
}

/* ══════════════════════════════════════════════════════════════════════════
   10. RENDER: STRENGTH METER
   ══════════════════════════════════════════════════════════════════════════ */

function renderStrengthMeter(strength, criteria) {
  const colorClass  = STRENGTH_COLORS[strength]  || "weak";
  const label       = STRENGTH_LABELS[strength]  || "Unknown";
  const litCount    = STRENGTH_SEGMENTS[strength] || 0;
  const criteriaMet = Object.values(criteria).filter(Boolean).length;

  // Strength level label
  if (DOM.strengthLevelLabel) {
    DOM.strengthLevelLabel.textContent = label;
    DOM.strengthLevelLabel.style.color =
      `var(--${colorClass === "vstrong" ? "vstrong" : colorClass}-color)`;
  }

  // Hint text
  safeText(DOM.strengthHint, `${criteriaMet} of 6 criteria met`);

  // ARIA meter value — guarded via safeSetAttr
  safeSetAttr(DOM.strengthBar, "aria-valuenow", String(criteriaMet));

  // Animate bar segments with staggered delay
  DOM.segments.forEach((seg, i) => {
    if (!seg) return;                    // null-guard per segment
    seg.className = "strength-seg";     // reset previous state
    setTimeout(() => {
      if (seg && i < litCount) {
        seg.classList.add("lit", colorClass);
      }
    }, 60 + i * 60);
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   11. RENDER: SECURITY SCORE RING
   ══════════════════════════════════════════════════════════════════════════ */

function renderScore(score) {
  const ring = DOM.scoreRingFill;
  if (!ring) return;

  const circumference = SCORE_CIRC;
  const offset        = circumference * (1 - score / 100);

  // Step 1: reset with no transition so the ring is "empty" instantly
  ring.style.transition       = "none";
  ring.style.strokeDasharray  = String(circumference);
  ring.style.strokeDashoffset = String(circumference);
  ring.style.stroke            = scoreColor(score);

  // Step 2: double rAF ensures the browser has committed the reset before
  // the animated transition starts
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      ring.style.transition =
        "stroke-dashoffset 1.4s cubic-bezier(0.4, 0, 0.2, 1), stroke 0.5s ease";
      ring.style.strokeDashoffset = String(offset);
    });
  });

  animateCounter(DOM.scoreValue, score, COUNTER_DURATION);
}

/* ══════════════════════════════════════════════════════════════════════════
   12. RENDER: CRITERIA CHECKLIST
   ══════════════════════════════════════════════════════════════════════════ */

function renderCriteria(criteria) {
  if (!DOM.criteriaGrid) return;

  const html = CRITERIA_META.map(({ key, label, icon }) => {
    const pass = !!criteria[key];
    return `<div class="criterion-item ${pass ? "pass" : "fail"}" role="listitem"
                 aria-label="${escapeHtml(label)}: ${pass ? "passed" : "failed"}">
              <span class="crit-icon" aria-hidden="true">${pass ? "\u2705" : "\u274C"}</span>
              <span class="crit-label">${icon} ${escapeHtml(label)}</span>
            </div>`;
  }).join("");

  DOM.criteriaGrid.innerHTML = html;
}

/* ══════════════════════════════════════════════════════════════════════════
   13. RENDER: RECOMMENDATIONS
   ══════════════════════════════════════════════════════════════════════════ */

function renderRecommendations(recommendations, leakStatus) {
  if (!DOM.recommendationsList) return;
  const isLeaked = leakStatus === "found";

  const html = recommendations.map((rec, i) => {
    const leakedClass = isLeaked && i < 4 ? " leaked-rec" : "";
    return `<li class="rec-item${leakedClass}">${escapeHtml(rec)}</li>`;
  }).join("");

  DOM.recommendationsList.innerHTML = html;
}

/* ══════════════════════════════════════════════════════════════════════════
   14. API: GENERATE PASSWORD
   ══════════════════════════════════════════════════════════════════════════ */

async function generatePassword() {
  if (DOM.generateBtn) DOM.generateBtn.disabled = true;

  try {
    const res = await fetch(
      `${API_BASE}/api/generate-password?length=${state.selectedLength}`
    );

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Server error (${res.status})`);
    }

    const data     = await res.json();
    const password = data.generated_password;

    state.generatedPassword = password;

    const el = DOM.generatedPassword;
    if (el) {
      safeClass(el, "remove", "placeholder");
      el.style.opacity = "0";
      el.textContent   = password;
      // Announce new password to screen readers
      safeSetAttr(el, "aria-label", `Generated password: ${password}`);

      requestAnimationFrame(() => {
        el.style.transition = "opacity 0.3s ease";
        el.style.opacity    = "1";
      });
    }

    if (DOM.copyBtn) DOM.copyBtn.disabled = false;

  } catch (err) {
    console.error("[PassGuard] generate-password error:", err.message);
    const el = DOM.generatedPassword;
    if (el) {
      el.textContent = "\u26A0\uFE0F Generation failed \u2014 is the server running?";
      safeClass(el, "add", "placeholder");
    }
  } finally {
    if (DOM.generateBtn) DOM.generateBtn.disabled = false;
  }
}

/* ══════════════════════════════════════════════════════════════════════════
   15. COPY TO CLIPBOARD + TOAST
   ══════════════════════════════════════════════════════════════════════════ */

async function copyToClipboard() {
  if (!state.generatedPassword) return;

  try {
    await navigator.clipboard.writeText(state.generatedPassword);
    showToast("\u2705 Password copied to clipboard!");
  } catch {
    // Fallback for non-HTTPS or older browsers
    try {
      const ta       = document.createElement("textarea");
      ta.value       = state.generatedPassword;
      ta.style.cssText = "position:fixed;opacity:0;pointer-events:none";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      showToast("\u2705 Password copied to clipboard!");
    } catch {
      showToast("\u274C Copy failed \u2014 please copy manually.");
    }
  }
}

let toastTimer = null;

/**
 * Show a transient status toast at the bottom of the viewport.
 * @param {string} message
 * @param {number} [duration=2500]
 */
function showToast(message, duration = 2500) {
  const toast = DOM.toast;
  if (!toast) return;
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), duration);
}

/* ══════════════════════════════════════════════════════════════════════════
   16. LENGTH SELECTOR
   ══════════════════════════════════════════════════════════════════════════ */

function selectLength(length, activeBtn) {
  state.selectedLength = length;
  DOM.lenBtns.forEach((btn) => {
    const isActive = btn === activeBtn;
    btn.classList.toggle("active", isActive);
    // safeSetAttr not needed here — btn comes from querySelectorAll (always real)
    btn.setAttribute("aria-pressed", isActive ? "true" : "false");
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   17. SMOOTH SCROLL (respects sticky header height)
   ══════════════════════════════════════════════════════════════════════════ */

function initSmoothScroll() {
  document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
    anchor.addEventListener("click", (e) => {
      const href   = anchor.getAttribute("href");
      const target = href && href !== "#" ? document.querySelector(href) : null;
      if (!target) return;
      e.preventDefault();
      const header = document.querySelector(".site-header");
      const offset = (header ? header.offsetHeight : 0) + 20;
      const top    = target.getBoundingClientRect().top + window.scrollY - offset;
      window.scrollTo({ top, behavior: "smooth" });
    });
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   18. INIT — wired to DOMContentLoaded
   ══════════════════════════════════════════════════════════════════════════ */

function init() {
  // ── Step 1: Resolve all DOM references (safe, guaranteed post-parse) ──
  initDOM();

  // ── Step 2: Validate critical elements exist before wiring events ─────
  const criticalIds = [
    "passwordInput", "checkBtn", "toggleVisibility",
    "generateBtn", "copyBtn", "toast",
  ];
  const missing = criticalIds.filter((id) => !document.getElementById(id));
  if (missing.length > 0) {
    console.error("[PassGuard] init: missing critical elements:", missing);
    // Continue anyway — safe helpers will swallow individual null accesses
  }

  // ── Step 3: Initialise score ring dasharray ───────────────────────────
  if (DOM.scoreRingFill) {
    DOM.scoreRingFill.style.strokeDasharray  = String(SCORE_CIRC);
    DOM.scoreRingFill.style.strokeDashoffset = String(SCORE_CIRC);
  }

  // ── Step 4: Wire up event listeners ──────────────────────────────────

  if (DOM.toggleVisibility) {
    DOM.toggleVisibility.addEventListener("click", togglePasswordVisibility);
  }

  if (DOM.checkBtn) {
    DOM.checkBtn.addEventListener("click", () => {
      if (!state.isChecking) checkPassword();
    });
  }

  if (DOM.passwordInput) {
    DOM.passwordInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !state.isChecking) checkPassword();
    });

    DOM.passwordInput.addEventListener("input", () => {
      setError(null);
      if (DOM.resultsSection && !DOM.resultsSection.classList.contains("hidden")) {
        DOM.resultsSection.style.opacity = "0.6";
      }
    });

    DOM.passwordInput.addEventListener("focus", () => {
      if (DOM.resultsSection) DOM.resultsSection.style.opacity = "";
    });
  }

  DOM.lenBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const len = parseInt(btn.dataset.length, 10);
      if (!isNaN(len)) selectLength(len, btn);
    });
  });

  if (DOM.generateBtn) {
    DOM.generateBtn.addEventListener("click", generatePassword);
  }

  if (DOM.copyBtn) {
    DOM.copyBtn.addEventListener("click", copyToClipboard);
  }

  // ── Step 5: Smooth scroll ─────────────────────────────────────────────
  initSmoothScroll();
}

// Entry point — guaranteed to fire after the entire HTML document is parsed.
document.addEventListener("DOMContentLoaded", init);
