"""
validate.py — End-to-end smoke test for Password Leak Checker
"""
import re, json, sys, urllib.request, urllib.error

# Force UTF-8 on Windows consoles
sys.stdout.reconfigure(encoding="utf-8")

BASE = "http://localhost:8000"
OK   = "[PASS]"
FAIL = "[FAIL]"

def post_json(path, body):
    data = json.dumps(body).encode()
    req  = urllib.request.Request(
        f"{BASE}{path}", data=data,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())

def get_json(path):
    with urllib.request.urlopen(f"{BASE}{path}", timeout=5) as r:
        return json.loads(r.read())

results = []

# 1 Leaked password
try:
    r  = post_json("/api/check-password", {"password": "password123"})
    ok = r["leak_status"] == "found" and r["score"] < 50
    results.append((ok, "Leaked password detected",
                    f"leak={r['leak_status']} strength={r['strength']} score={r['score']}"))
except Exception as e:
    results.append((False, "Leaked password detected", str(e)))

# 2 Strong non-leaked password
try:
    r  = post_json("/api/check-password", {"password": "Xt@7mP2qL#9kR5vN"})
    ok = r["leak_status"] == "not_found" and r["strength"] == "very_strong" and r["score"] == 100
    results.append((ok, "Strong password analysis",
                    f"leak={r['leak_status']} strength={r['strength']} score={r['score']}"))
except Exception as e:
    results.append((False, "Strong password analysis", str(e)))

# 3 All 6 strength criteria present
try:
    r  = post_json("/api/check-password", {"password": "Xt@7mP2qL#9kR5vN"})
    sc = r["strength_criteria"]
    ok = all(sc.get(k) for k in ["length_8","length_12","uppercase","lowercase","numbers","special"])
    results.append((ok, "All 6 strength criteria returned", str(sc)))
except Exception as e:
    results.append((False, "All 6 strength criteria returned", str(e)))

# 4 Recommendations returned
try:
    r  = post_json("/api/check-password", {"password": "abc"})
    ok = isinstance(r["recommendations"], list) and len(r["recommendations"]) > 0
    results.append((ok, "Recommendations returned",
                    f"{len(r['recommendations'])} items"))
except Exception as e:
    results.append((False, "Recommendations returned", str(e)))

# 5 Generate password length=16
try:
    r   = get_json("/api/generate-password?length=16")
    pwd = r["generated_password"]
    ok  = len(pwd) == 16
    results.append((ok, "Generate password length=16", f"'{pwd}' ({len(pwd)} chars)"))
except Exception as e:
    results.append((False, "Generate password length=16", str(e)))

# 6 Generate password length=20
try:
    r   = get_json("/api/generate-password?length=20")
    pwd = r["generated_password"]
    ok  = len(pwd) == 20
    results.append((ok, "Generate password length=20", f"'{pwd}' ({len(pwd)} chars)"))
except Exception as e:
    results.append((False, "Generate password length=20", str(e)))

# 7 Whitespace-only password rejected
try:
    try:
        post_json("/api/check-password", {"password": "   "})
        results.append((False, "Blank password rejected (422)", "No error raised"))
    except urllib.error.HTTPError as e:
        results.append((e.code == 422, "Blank password rejected (422)", f"HTTP {e.code}"))
except Exception as e:
    results.append((False, "Blank password rejected (422)", str(e)))

# 8 Health check
try:
    r  = get_json("/api/health")
    ok = r.get("status") == "ok"
    results.append((ok, "Health check /api/health", str(r)))
except Exception as e:
    results.append((False, "Health check /api/health", str(e)))

# 9 JS/HTML ID cross-reference
with open("frontend/index.html", encoding="utf-8") as f:
    html = f.read()
with open("frontend/script.js", encoding="utf-8") as f:
    js = f.read()

html_ids = set(re.findall(r'id=["\']([^"\']+)["\']', html))
js_ids   = set(re.findall(r'getElementById\(["\']([^"\']+)["\']\)', js))
for i in range(6):
    js_ids.add(f"seg{i}")
missing = js_ids - html_ids
ok = len(missing) == 0
results.append((ok, "JS/HTML element ID cross-reference",
                "All IDs present in HTML" if ok else f"MISSING from HTML: {sorted(missing)}"))

# 10 No top-level DOM lookups (all inside functions) — skip comment lines
lines = js.split("\n")
depth = 0
top_level = []
for line in lines:
    s = line.strip()
    # Skip pure comment lines
    if s.startswith("*") or s.startswith("//") or s.startswith("/*"):
        continue
    depth += s.count("{") - s.count("}")
    if "getElementById" in s and depth <= 0:
        top_level.append(s[:80])
ok = len(top_level) == 0
ok = len(top_level) == 0
results.append((ok, "No top-level getElementById calls",
                "All lookups inside functions" if ok
                else f"Top-level calls: {top_level}"))

# 11 safeSetAttr used instead of raw setAttribute on DOM members
raw_set_attr_on_dom = [
    l.strip() for l in lines
    if "DOM." in l and ".setAttribute(" in l and "safeSetAttr" not in l
    and l.strip().startswith("DOM.")
]
ok = len(raw_set_attr_on_dom) == 0
results.append((ok, "Raw setAttribute via DOM.x guarded",
                "All setAttribute calls use safeSetAttr" if ok
                else f"Unguarded: {raw_set_attr_on_dom}"))

# Print report
print()
print("=" * 60)
print("  PassGuard — Validation Report")
print("=" * 60)
passed = sum(1 for r in results if r[0])
for ok, name, detail in results:
    mark = OK if ok else FAIL
    print(f"  {mark}  {name}")
    if not ok:
        print(f"         Detail: {detail}")
print("=" * 60)
print(f"  {passed}/{len(results)} tests passed")
print("=" * 60)
print()
if passed < len(results):
    sys.exit(1)
