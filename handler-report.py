#!/usr/bin/env python3
"""Decode handler bodies from a CP microcode image through its jump table.

The third calx tool: resolve a dispatch key to its handler, print the body,
and label every word whose shape the wedge campaign has validated. No
mnemonics are asserted; the labels are the structures the evidence supports:

- the jump table is one entry per word, key in the high 12 bits and handler in
  the low 12 (window-report.py);
- keys for opcodes above 0x3f are the opcode shifted by four (0x440 = 0x44);
- words of the 0x9x family are relative branches with a signed 16-bit offset
  applied to the address after the instruction (the SURFACE_SYNC handler's
  final 0x9bc0f958 lands exactly on the dispatch-loop top at word 4);
- words with bits 31:16 == 0x8000 are absolute jumps to the low 16 bits;
- words whose low 12 bits name a register index touch that register (the
  SURFACE_SYNC handler touches 0x07c, 0x07d, 0x07e, 0x079, 0x08c and 0x07f,
  the full CP_COHER_* set);
- the pair (0x7c408001, 0x88000000) is the shared epilogue.

Usage: handler-report.py FIRMWARE KEY [KEY ...]
       keys are jump-table keys (0x790) or PM4 opcodes with --pm4 (0x79)

Exit: 0 regardless of verdicts; an analysis tool, not a judge.
"""
import struct
import subprocess
import sys

IDIOM = (0x7C408001, 0x88000000)


def load_firmware(path):
    """(header dict with the jump table, ucode dwords) of a container."""
    if str(path).endswith(".zst"):
        raw = subprocess.run(["zstd", "-dc", str(path)], check=True,
                             stdout=subprocess.PIPE).stdout
    else:
        raw = open(path, "rb").read()
    crc, feature, jt_off, jt_size = struct.unpack_from("<IIII", raw, 28)
    nbytes, aoff = struct.unpack_from("<II", raw, 20)
    words = list(struct.unpack_from("<%dI" % (nbytes // 4), raw, aoff))
    entries = [(w >> 12, w & 0xFFF) for w in words[jt_off:jt_off + jt_size]]
    return {"jt": dict(entries), "jt_entries": entries}, words


def resolve_key(fw, key):
    """A jump-table key, or a PM4 opcode shifted as the table stores it."""
    jt = fw["jt"]
    if key in jt:
        return key, jt[key]
    if (key << 4) in jt:
        return key << 4, jt[key << 4]
    return None, None


def handler_extent(entries, handler, image_len):
    others = sorted(h for _, h in entries if h > handler)
    return others[0] if others else min(handler + 128, image_len)


def rel_target(i, w):
    """Target of a 0x9x relative branch at word `i`: the signed offset applies
    to the address after the instruction. Validated twice: the SURFACE_SYNC
    handler's final branch lands on the dispatch top under this base, and the
    PFP word 1416 branch lands on word 6, the post of the idle-pair at 2,
    while the alternative (unshifted) base produces no predecessors for that
    release site nor for the ME word 1832 ladder."""
    off = (w & 0xFFFF) - 0x10000 if (w & 0xFFFF) >= 0x8000 else (w & 0xFFFF)
    return i + 1 + off


def predecessors(words, target):
    """Every branch or jump in the image whose target is `target`."""
    out = []
    for i, w in enumerate(words):
        if (w >> 16) == 0x8000 and (w & 0xFFFF) == target:
            out.append((i, "abs"))
        elif 0x90 <= (w >> 24) < 0xA0:
            off = (w & 0xFFFF) - 0x10000 if (w & 0xFFFF) >= 0x8000 else (w & 0xFFFF)
            if off != 0 and rel_target(i, w) == target:
                out.append((i, "rel%+d" % off))
    return out


def label_words(body, handler):
    """One label line per word; targets validated against the image length."""
    lines = []
    for i, w in enumerate(body):
        marks = []
        if i + 1 < len(body) and (w, body[i + 1]) == IDIOM:
            marks.append("epilogue")
        if (w >> 24) == 0xD8:
            marks.append("d8-family imm=0x%04x" % (w & 0xFFFF))
        if (w >> 16) == 0x8000:
            marks.append("abs-jump -> %d" % (w & 0xFFFF))
        elif 0x90 <= (w >> 24) < 0xA0 and (w & 0xFFFF) >= 0x8000:
            off = (w & 0xFFFF) - 0x10000
            marks.append("rel-branch %+d -> %d" % (off, handler + i + 1 + off))
        elif (w >> 24) in (0xCC, 0xCD, 0xCE, 0xD4, 0xC4):
            marks.append("reg-op mm=0x%03x" % (w & 0xFFF))
        lines.append("  [%+03d] 0x%08x %s" % (i, w, "; ".join(marks)))
    return lines


import re

def handler_regs(lines):
    out = set()
    for l in lines:
        m = re.search(r"reg-op mm=0x([0-9a-f]+)", l)
        if m:
            out.add(int(m.group(1), 16))
    return sorted(out)


def label_range(words, start, end):
    """A labelled raw dump of an address range, handler or not."""
    lines = []
    for i in range(start, min(end, len(words))):
        w = words[i]
        marks = []
        if i + 1 < len(words) and (w, words[i + 1]) == IDIOM:
            marks.append("idiom")
        if (w >> 24) == 0xD8:
            marks.append("d8 imm=0x%04x" % (w & 0xFFFF))
        if (w >> 16) == 0x8000:
            marks.append("abs-jump -> %d%s" % (w & 0xFFFF, " (self)" if (w & 0xFFFF) == i else ""))
        elif 0x90 <= (w >> 24) < 0xA0:
            off = (w & 0xFFFF) - 0x10000 if (w & 0xFFFF) >= 0x8000 else (w & 0xFFFF)
            marks.append("rel-branch %+d -> %d" % (off, rel_target(i, w)))
        elif (w >> 24) in (0xCC, 0xCD, 0xCE):
            marks.append("reg-write mm=0x%03x" % (w & 0xFFF))
        elif (w >> 24) in (0xC4, 0xD4):
            marks.append("index-family idx=0x%03x (write unvalidated)" % (w & 0xFFF))
        lines.append("  [%4d] 0x%08x %s" % (i, w, "; ".join(marks)))
    return lines


def wait_gadgets(words):
    """One row per (idiom-pair) wait gadget in the image.

    The campaign-validated shape: an idiom pair, optionally followed within
    three words by a one-word absolute self-jump (the trap), with release
    arriving as branches landing past the trap. The PFP idle-pair at word 2
    traps immediately (self-jump at 4; the release at 1416 lands two past the
    trap, word 6, past the delay word 5); the ME release-area pair at 1826
    has a write run between the pair and its trap at 1831, and its four-site
    ladder lands directly on trap+1, word 1832. Columns: pair address, the
    word before it (the condition-setter candidate), the word after the pair,
    the trap position if any, and the predecessors of the trap, of the word
    after the pair, and of trap+1. Row content is evidence; semantics are
    read in the report, never asserted here."""
    rows = []
    for i in range(len(words) - 1):
        if (words[i], words[i + 1]) != IDIOM:
            continue
        post = words[i + 2] if i + 2 < len(words) else None
        trap = None
        for k in (2, 3, 4, 5):
            if i + k < len(words):
                w = words[i + k]
                if (w >> 16) == 0x8000 and (w & 0xFFFF) == i + k:
                    trap = i + k
                    break
        past = trap + 1 if trap else None
        rows.append({
            "pair": i,
            "pre": words[i - 1] if i > 0 else None,
            "post": post,
            "trap": trap,
            "trap_preds": predecessors(words, trap) if trap is not None else [],
            "past_preds": predecessors(words, past) if past is not None else [],
            "post_preds": predecessors(words, i + 2) if trap is not None else [],
        })
    return rows


def main(argv):
    pm4 = "--pm4" in argv
    args = [a for a in argv if a != "--pm4"]
    rng = None
    if "--range" in args:
        i = args.index("--range")
        rng = (int(args[i + 1], 0), int(args[i + 2], 0))
        args = args[:i] + args[i + 3:]
    pred = None
    if "--predecessors" in args:
        i = args.index("--predecessors")
        pred = int(args[i + 1], 0)
        args = args[:i] + args[i + 2:]
    waits = "--waits" in args
    args = [a for a in args if a != "--waits"]
    if len(args) < 1:
        print("usage: handler-report.py FIRMWARE [KEY ...] [--pm4] "
              "[--range A B] [--predecessors TGT] [--waits]", file=sys.stderr)
        return 2
    fw, words = load_firmware(args[0])
    print("firmware %s: %d words, %d jump-table entries"
          % (args[0], len(words), len(fw["jt_entries"])))
    if waits:
        for g in wait_gadgets(words):
            print("  pair %4d  pre 0x%08x  post 0x%08x  trap %s"
                  "  preds(post) %s  preds(post+1) %s%s"
                  % (g["pair"], g["pre"] or 0, g["post"] or 0,
                     g["trap"] if g["trap"] is not None else "-",
                     [p for p, _ in g["post_preds"]][:8],
                     [p for p, _ in g["past_preds"]][:8],
                     "  preds(trap) %s" % [p for p, _ in g["trap_preds"]][:8]
                     if g["trap_preds"] else ""))
    if rng:
        for line in label_range(words, rng[0], rng[1]):
            print(line)
    if pred is not None:
        print("predecessors of %d: %s"
              % (pred, predecessors(words, pred)[:20] or "none"))
    for arg in args[1:]:
        key = int(arg, 0)
        jkey, handler = resolve_key(fw, key if not pm4 else key)
        if handler is None and pm4:
            jkey, handler = resolve_key(fw, key << 4)
        if handler is None:
            print("key 0x%x: no entry" % key)
            continue
        end = handler_extent(fw["jt_entries"], handler, len(words))
        body = words[handler:end]
        lines = label_words(body, handler)
        print("key 0x%x -> handler %d, extent %d (%d words)"
              % (jkey, handler, end, end - handler))
        for line in lines:
            print(line)
        regs = handler_regs(lines)
        if regs:
            print("  registers touched: %s"
                  % ", ".join("0x%03x" % r for r in regs))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
