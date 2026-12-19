"""The stack's depth of each share's call in the masked signing, from a Thumb image's disassembly.

    llvm-objdump -d --no-show-raw-insn <image> > image.dis
    python3 stackcheck.py image.dis

Between two shares' calls, voleith's separation wipes the stack below the stack pointer, where the
call before left its values: `separate` 616 bytes after `per_share`'s calls (`masked::pass`) and
`isolated`'s (`masked::once`), `separate_deep` 4,160 bytes after `per_share_deep`'s
(`masked::pass_deep`). A call deeper than its separation lets the next share's call store over the
values of the one before, which the simulation's transition model finds. For each such function,
this sums the frames along its deepest path of direct calls (`push`, `vpush`, `stmdb sp!` and
`sub sp`, `bl` and `blx` to a label), and fails if one goes deeper than its separation wipes.
A frame of variable size (`sub sp, rN`) or a call through a register counts as unknown and fails.
"""
import re
import sys
from functools import lru_cache

LIMITS = {"pass_deep": 4160, "pass": 616, "once": 616}

funcs, order = {}, []
current = None
head = re.compile(r"^([0-9a-f]+) <(.+)>:$")
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = head.match(line.strip())
    if m:
        current = m.group(2)
        funcs[current] = {"frame": 0, "calls": set(), "unknown": False}
        order.append(current)
        continue
    if current is None or ":" not in line:
        continue
    ins = line.split(":", 1)[1].strip()
    f = funcs[current]
    mp = re.match(r"(?:push(?:\.w)?|stmdb(?:\.w)?\s+sp!,)\s*\{([^}]*)\}", ins)
    if mp:
        n = 0
        for part in mp.group(1).split(","):
            r = re.match(r"\s*r(\d+)-r(\d+)", part)
            n += (int(r.group(2)) - int(r.group(1)) + 1) if r else 1
        f["frame"] += 4 * n
    mv = re.match(r"vpush(?:\.\d+)?\s*\{([^}]*)\}", ins)
    if mv:
        n = 0
        for part in mv.group(1).split(","):
            r = re.match(r"\s*([ds])(\d+)-[ds](\d+)", part)
            if r:
                n += (int(r.group(3)) - int(r.group(2)) + 1) * (2 if r.group(1) == "d" else 1)
            else:
                n += 2 if part.strip().startswith("d") else 1
        f["frame"] += 4 * n
    ms = re.match(r"sub(?:\.w|w)?\s+sp,\s*(?:sp,\s*)?#(0x[0-9a-f]+|\d+)", ins)
    if ms:
        f["frame"] += int(ms.group(1), 0)
    if re.match(r"sub(?:\.w)?\s+sp,\s*(?:sp,\s*)?r\d+", ins) or re.match(r"blx\s+r\d+", ins):
        f["unknown"] = True
    mc = re.match(r"blx?(?:\.w)?\s+0x[0-9a-f]+\s+<([^>+]+)", ins)
    if mc:
        f["calls"].add(mc.group(1))


@lru_cache(maxsize=None)
def deepest(name, path=()):
    """The deepest stack of `name` and its calls, the path, and whether a part is unknown."""
    if name not in funcs or name in path:
        return 0, (name,), name not in funcs
    f = funcs[name]
    best, best_path, unknown = 0, (), f["unknown"]
    for callee in f["calls"]:
        d, p, u = deepest(callee, path + (name,))
        unknown |= u
        if d > best:
            best, best_path = d, p
    return f["frame"] + best, (name,) + best_path, unknown


failed = 0
seen = {kind: (0, None) for kind in LIMITS}
for name in order:
    m = re.search(r"7voleith6masked(9pass_deep|4pass|4once)", name)
    if not m:
        continue
    kind = {"9pass_deep": "pass_deep", "4pass": "pass", "4once": "once"}[m.group(1)]
    depth, path, unknown = deepest(name)
    if depth > seen[kind][0]:
        seen[kind] = (depth, name)
    if depth > LIMITS[kind] or unknown:
        failed += 1
        print(f"TOO DEEP: {depth} bytes ({kind}, limit {LIMITS[kind]}){' unknown frames' if unknown else ''}: {name[:160]}")
        print("    via " + " > ".join(f"{q[:70]} ({funcs.get(q, {}).get('frame', '?')})" for q in path[1:6]))
for kind, (depth, name) in seen.items():
    print(f"deepest {kind}: {depth} bytes of {LIMITS[kind]}: {(name or '-')[:150]}")
sys.exit(1 if failed else 0)
