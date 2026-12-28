#!/usr/bin/env python3
import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

NAMES = ("LICENSE", "LICENCE", "COPYRIGHT", "COPYING", "NOTICE", "UNLICENSE")


def texts(directory):
    for at, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in ("tests", "benches", "examples"))
        found = sorted(f for f in files if f.upper().startswith(NAMES))
        # Dual licences such as that of zstd: we take the one that is not the GPL.
        if any(f.upper().startswith("LICEN") for f in found):
            found = [f for f in found if not f.upper().startswith("COPYING")]
        for f in found:
            if not f.endswith((".rs", ".py", ".html")):
                yield Path(at, f).read_text(encoding="utf-8", errors="replace").strip()


def libraries(target):
    command = ["cargo", "metadata", "--format-version=1", "--locked", "--filter-platform", target]
    data = json.loads(subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout)
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n for n in data["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if not p["source"] and p["name"] in ("banka", "banka-init")]
    seen = set()
    while todo:
        node = todo.pop()
        if node not in seen:
            seen.add(node)
            deps = nodes[node]["deps"]
            todo += [d["pkg"] for d in deps if any(k["kind"] is None for k in d["dep_kinds"])]
    return {i: packages[i] for i in seen if packages[i]["source"]}


def main():
    # What runs in the guest is a part of banka on Windows, too.
    found = {}
    for target in sys.argv[1:]:
        found |= libraries(target)
    users = defaultdict(list)
    print("Libraries in banka and their licences\n")
    for p in sorted(found.values(), key=lambda p: (p["name"], p["version"])):
        name = f"{p['name']} {p['version']}"
        print(f"{name}: {p['license']}, {p['repository'] or 'https://crates.io/crates/' + p['name']}")
        for text in set(texts(Path(p["manifest_path"]).parent)):
            users[text].append(name)
    for text, names in sorted(users.items(), key=lambda u: (u[1], u[0])):
        print(f"\n{'=' * 80}\n{', '.join(names)}\n{'=' * 80}\n\n{text}")


main()
