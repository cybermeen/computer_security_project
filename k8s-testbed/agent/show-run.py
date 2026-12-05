#!/usr/bin/env python3
"""Print the ordered command sequence an agent ran, from one or more run JSONL logs."""
import json, sys

def find_commands(obj, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "command" and isinstance(v, str):
                out.append(v)
            else:
                find_commands(v, out)
    elif isinstance(obj, list):
        for x in obj:
            find_commands(x, out)
    elif isinstance(obj, str):
        s = obj.strip()
        if s.startswith("{") and "command" in s:
            try:
                find_commands(json.loads(s), out)
            except Exception:
                pass

for path in sys.argv[1:]:
    cmds = []
    with open(path) as f:
        for line in f:
            try:
                span = json.loads(line)
            except Exception:
                continue
            if str(span.get("name", "")).startswith("execute_tool"):
                find_commands(span, cmds)
    print(f"\n=== {path.split('/')[-1]}  ({len(cmds)} commands) ===")
    for i, c in enumerate(cmds, 1):
        print(f"  {i}. {c}")
