#!/usr/bin/env python3
"""Correlate the CP's wedged instruction windows with the full firmware images.

The second calx tool: verify a firmware container (CRC32, hashes), census the
image's recurring shapes, locate the card's readback windows in the image, and
print the raw words with the facts needed to read them. It decodes nothing into
mnemonics: no GFX7 microcode ISA is public, so every interpretation stays a
labelled candidate (plan/0011/research/cp-microcode).

Usage: window-report.py FIRMWARE [REPORT ...]

Exit: 0 regardless of verdicts; an analysis tool, not a judge.
"""
import re
import struct
import subprocess
import sys
import zlib

LINE = re.compile(r"^(\S+) (\d+) 0x([0-9a-fA-F]{8})$")
IDIOM = (0x7C408001, 0x88000000)


def load_firmware(path):
    """(header dict, ucode dwords) of a container, with the fields named."""
    if str(path).endswith(".zst"):
        raw = subprocess.run(["zstd", "-dc", str(path)], check=True,
                             stdout=subprocess.PIPE).stdout
    else:
        raw = open(path, "rb").read()
    size, hsize, hmaj, hmin, imaj, imin, ver, nbytes, aoff = \
        struct.unpack_from("<IIHHHHIII", raw, 0)
    crc, feature, jt_off, jt_size = struct.unpack_from("<IIII", raw, 28)
    payload = raw[aoff:aoff + nbytes]
    words = list(struct.unpack_from("<%dI" % (nbytes // 4), payload, 0))
    return {
        "header_size": hsize, "header_version": "%d.%d" % (hmaj, hmin),
        "ip_version": "%d.%d" % (imaj, imin), "ucode_version": ver,
        "feature_version": feature,
        "dwords": nbytes // 4, "crc_header": crc,
        "crc_computed": zlib.crc32(payload) & 0xFFFFFFFF,
        "sha256": __import__("hashlib").sha256(payload).hexdigest(),
        "jt": parse_jt(words, jt_off, jt_size),
    }, words


def parse_jt(words, jt_off, jt_size):
    """The trailing jump table as (key, handler) entries, one word each.

    jt_offset 0x800 and jt_size 0x60 in the CIK files put 96 words at the end
    of each array. Every word carries one entry: the key in the high 12 bits
    and the handler address in the low 12 bits (0x000F0724 = key 0xf0, handler
    0x724, the ME's repeated default). The 12-bit handler matches the 12-bit
    UCODE_ADDR field, so addresses are microcode words. The keys carry PM4
    opcodes (0x10 NOP, 0x44 ME_INITIALIZE, 0x69, 0x79), which is what makes
    the reading high-confidence.
    """
    start = jt_off
    end = min(start + jt_size, len(words))
    return {"offset": start, "size": jt_size,
            "entries": [(w >> 12, w & 0xFFF) for w in words[start:end]]}


def jt_handler(jt, key):
    for k, h in jt["entries"]:
        if k == key:
            return h
    return None


def load_sections(report):
    out, name = {}, None
    for line in open(report, errors="replace"):
        m = re.match(r"^=== (\S+) ===$", line.rstrip())
        if m:
            name = m.group(1)
            out.setdefault(name, {})
            continue
        if name is None:
            continue
        m = LINE.match(line.rstrip())
        if m and m.group(1) == name:
            out[name][int(m.group(2))] = int(m.group(3), 16)
    return {k: [v[i] for i in sorted(v)] for k, v in out.items()}


def window_positions(arr, words):
    return [i for i in range(len(arr) - len(words) + 1)
            if list(arr[i:i + len(words)]) == list(words)]


def top_pairs(words, n=4):
    counts = {}
    for i in range(len(words) - 1):
        pair = (words[i], words[i + 1])
        counts[pair] = counts.get(pair, 0) + 1
    return sorted(counts.items(), key=lambda kv: -kv[1])[:n]


def census(words):
    """Facts about recurring shapes, no mnemonics."""
    facts = {}
    facts["unique_words"] = len(set(words))
    facts["d8_family"] = [(i, w) for i, w in enumerate(words)
                          if (w >> 24) == 0xD8]
    facts["idiom_pair_count"] = sum(1 for i in range(len(words) - 1)
                                    if (words[i], words[i + 1]) == IDIOM)
    runs = []
    i = 0
    while i < len(words) - 1:
        j = i
        while j + 1 < len(words) and words[j + 1] - words[j] == 0x00400000:
            j += 1
        if j - i >= 2:
            runs.append((i, j - i + 1))
        i = j + 1
    facts["step_runs_0x400000"] = runs
    return facts


def word_occurrences(arr, w, limit=6):
    pos = [i for i, x in enumerate(arr) if x == w]
    more = "" if len(pos) <= limit else " (+%d more)" % (len(pos) - limit)
    return pos[:limit], more


def describe_window(name, dump, arr, jt):
    lines = []
    pos = window_positions(arr, dump)
    where = ", ".join(str(p) for p in pos[:4]) or "not in the image"
    lines.append("%s: %d words, in the image at %s" % (name, len(dump), where))
    covering = sorted((k, h) for k, h in jt["entries"]
                      if any(h <= p < h + len(dump) for p in pos[:1]))
    if pos and not covering:
        lines.append("  no jump-table handler begins inside this window")
    for k, h in covering:
        lines.append("  window overlaps the handler of key 0x%x (handler %d)" % (k, h))
    for i, w in enumerate(dump):
        occ, more = word_occurrences(arr, w)
        fam = "d8-family imm16=0x%04x" % (w & 0xFFFF) if (w >> 24) == 0xD8 \
            else "no family label"
        lines.append("  [%d] 0x%08x  %s; also at %s%s"
                     % (i, w, fam,
                        ",".join(str(p) for p in occ) or "nowhere", more))
    return lines


def main(argv):
    if len(argv) < 1:
        print("usage: window-report.py FIRMWARE [REPORT ...]", file=sys.stderr)
        return 2
    hdr, arr = load_firmware(argv[0])
    print("firmware %s" % argv[0])
    print("  ip %s ucode_version 0x%x feature 0x%x dwords %d header %s bytes v%s"
          % (hdr["ip_version"], hdr["ucode_version"], hdr["feature_version"],
             hdr["dwords"], hdr["header_size"], hdr["header_version"]))
    ok = "MATCH" if hdr["crc_header"] == hdr["crc_computed"] else "MISMATCH"
    print("  crc32 field 0x%08x; crc32(payload) 0x%08x: %s (field semantics not established)"
          % (hdr["crc_header"], hdr["crc_computed"], ok))
    print("  payload sha256 %s" % hdr["sha256"])
    jt = hdr["jt"]
    entries = jt["entries"]
    handlers = [h for _, h in entries]
    default = max(set(handlers), key=handlers.count) if handlers else None
    if default is None:
        print("  jump table: none in this container")
    else:
        print("  jump table at word %d, %d entries; default handler %d (x%d)"
              % (jt["offset"], len(entries), default, handlers.count(default)))
        for op in (0x10, 0x44, 0x69, 0x79):
            hits = [(k, h) for k, h in entries if k == op or k == (op << 4)]
            for k, h in hits:
                print("  jt[key 0x%x%s] = handler %d"
                      % (k, " (op 0x%x shifted)" % op if k != op else "", h))
        low = sorted(set(h for h in handlers if h < 16))
        print("  handlers below 16: %s" % (low or "none"))
        print("  distinct keys %d" % len(set(k for k, _ in entries)))
    facts = census(arr)
    print("  unique words %d of %d" % (facts["unique_words"], len(arr)))
    print("  idiom pair (0x%08x,0x%08x) occurs %d times (jt entries %d)"
          % (IDIOM[0], IDIOM[1], facts["idiom_pair_count"], len(entries)))
    print("  top adjacent pairs: %s" % "; ".join(
        "0x%08x+0x%08x x%d" % (p[0], p[1], c) for p, c in top_pairs(arr)))
    d8 = facts["d8_family"]
    print("  d8-family words %d at %s" % (len(d8), ", ".join(
        "%d:0x%04x" % (i, w & 0xFFFF) for i, w in d8[:10])
        + (" ..." if len(d8) > 10 else "")))
    runs = facts["step_runs_0x400000"]
    print("  runs of +0x400000 steps (len>=3): %s" % (
        ", ".join("%d+%d" % (i, n) for i, n in runs[:8]) or "none"))
    for path in argv[1:]:
        for name, dump in load_sections(path).items():
            if not dump:
                continue
            for line in describe_window(name, dump, arr, jt):
                print("  " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
