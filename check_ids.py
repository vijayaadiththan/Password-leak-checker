import re

with open('frontend/index.html', encoding='utf-8') as f:
    html = f.read()
with open('frontend/script.js', encoding='utf-8') as f:
    js = f.read()

# Extract all id= values from HTML
html_ids = set(re.findall(r'id=["\']([^"\']+)["\']', html))

# Extract all $('...') lookups from JS (the helper function)
js_ids = set(re.findall(r'\$\("([^"]+)"\)', js))
js_ids |= set(re.findall(r"\$\('([^']+)'\)", js))

# Include dynamically built seg0..seg5
for i in range(6):
    js_ids.add(f'seg{i}')

print('=== IDs referenced in JS but MISSING from HTML ===')
missing = js_ids - html_ids
if missing:
    for m in sorted(missing):
        print(f'  MISSING: {m}')
else:
    print('  None — all JS element IDs exist in HTML. OK')

print()
print(f'HTML has {len(html_ids)} ids, JS references {len(js_ids)} ids')
