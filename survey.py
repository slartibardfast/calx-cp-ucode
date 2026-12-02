#!/usr/bin/env python3
"""Survey the GCN CP microcode against the card's readback (plan/0011).

calx's first tool: extract a ucode array from a firmware file, extract the card's
RAM dump sections from a reference-boot report, and say how each section relates
to the array: a period-4 window and where it sits in the array, or a sequential
match with the first dword that differs. The decoder that follows (the stalled
instructions at plan/0011#read-the-cp-s-instruction-ram) builds on the arrays
this tool extracts.

The window test encodes the probe launch's finding: a wedged CP's readback
returns one 4-dword ucode window cycling per read, and the window is identified
by words unique to the array (plan/0011, the 2026-12-02 18:41Z launch).

Usage: survey.py <firmware> [<report> ...]

Exit: 0 regardless of the verdicts; this is an analysis tool, not a judge.
"""
import re
import struct
import subprocess
import sys

LINE = re.compile(r"^(\S+) (\d+) 0x([0-9a-fA-F]{8})$")


def load_array(path):
    """(version, ucode dwords) of a firmware file: size at +20, array at +24."""
    if str(path).endswith(".zst"):
        raw = subprocess.run(["zstd", "-dc", str(path)], check=True,
                             stdout=subprocess.PIPE).stdout
    else:
        raw = open(path, "rb").read()
    size, offset = struct.unpack_from("<II", raw, 20)
    version, = struct.unpack_from("<I", raw, 16)
    return version, list(struct.unpack_from("<%dI" % (size // 4), raw, offset))


def load_sections(report):
    """A report's === name === dump sections, as index-ordered dword lists."""
    lines = open(report, errors="replace").read().splitlines()
    out, name = {}, None
    for line in lines:
        m = re.match(r"^=== (\S+) ===$", line)
        if m:
            name = m.group(1)
            out.setdefault(name, {})
            continue
        if name is None:
            continue
        m = LINE.match(line)
        if m and m.group(1) == name:
            out[name][int(m.group(2))] = int(m.group(3), 16)
    return {k: [v[i] for i in sorted(v)] for k, v in out.items()}


def cycle(dump, period=4):
    """The first period-p word group of a dump, or None if the dump is not periodic."""
    if len(dump) < 2 * period:
        return None
    head = dump[:period]
    return head if all(dump[i:i + period] == head
                       for i in range(0, len(dump) - period, period)) else None


def unique_words(arr):
    counts = {}
    for w in arr:
        counts[w] = counts.get(w, 0) + 1
    return {w for w, n in counts.items() if n == 1}


def window_positions(arr, words):
    """Every array index whose 4-dword window is exactly `words`, 1-based count."""
    return [i for i in range(len(arr) - 3) if list(arr[i:i + 4]) == list(words)]


def describe(name, dump, arr):
    """One section's relation to the array, as lines."""
    if not dump:
        return ["%s: empty" % name]
    cyc = cycle(dump)
    if cyc is not None:
        pos = window_positions(arr, cyc)
        uniq = "some" if set(cyc) & unique_words(arr) else "none"
        where = ", ".join(str(i) for i in pos[:8]) or "absent"
        return ["%s: period-4 cycle %s; in the array at %s (unique words: %s)"
                % (name, " ".join("0x%08x" % w for w in cyc), where, uniq)]
    n = min(len(dump), len(arr))
    diffs = [i for i in range(n) if dump[i] != arr[i]]
    if not diffs:
        return ["%s: matches the array's first %d dwords in order" % (name, n)]
    return ["%s: differs from the array at %d of %d compared, first at %d"
            % (name, len(diffs), n, diffs[0])]


def main(argv):
    if len(argv) < 1:
        print("usage: survey.py <firmware> [<report> ...]", file=sys.stderr)
        return 2
    version, arr = load_array(argv[0])
    print("%s: version 0x%x, %d ucode dwords" % (argv[0], version, len(arr)))
    counts = {}
    for w in arr:
        counts[w] = counts.get(w, 0) + 1
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:5]
    print("  most common: %s" % " ".join("0x%08x x%d" % (w, n) for w, n in top))
    print("  words unique to the array: %d" % len(unique_words(arr)))
    for path in argv[1:]:
        for name, dump in load_sections(path).items():
            for line in describe(name, dump, arr):
                print("  " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
