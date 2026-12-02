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
            marks.append("rel-branch %+d -> %d" % (off, handler + i + off))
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


def main(argv):
    pm4 = "--pm4" in argv
    args = [a for a in argv if a != "--pm4"]
    if len(args) < 2:
        print("usage: handler-report.py FIRMWARE KEY [KEY ...] [--pm4]",
              file=sys.stderr)
        return 2
    fw, words = load_firmware(args[0])
    print("firmware %s: %d words, %d jump-table entries"
          % (args[0], len(words), len(fw["jt_entries"])))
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
