"""
Cleanup script: strip trailing whitespace from blank lines and normal lines,
remove spaces on blank lines, and ensure files end with a single newline.
Run from project root: python netguard-ai/tools/cleanup_whitespace.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXTS = ['.py']

modified = []
for p in ROOT.rglob('*.py'):
    try:
        text = p.read_text(encoding='utf-8')
    except Exception:
        continue
    lines = text.splitlines()
    new_lines = []
    changed = False
    for ln in lines:
        if ln.strip() == '':
            if ln != '':
                changed = True
            new_lines.append('')
        else:
            new_ln = ln.rstrip()
            if new_ln != ln:
                changed = True
            new_lines.append(new_ln)
    new_text = '\n'.join(new_lines) + '\n'
    if new_text != text:
        p.write_text(new_text, encoding='utf-8')
        modified.append(str(p.relative_to(ROOT)))

print(f"Modified {len(modified)} files")
for m in modified:
    print(m)

if modified:
    sys.exit(0)
else:
    sys.exit(0)
