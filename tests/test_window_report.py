"""The window correlation tool."""
import importlib.util
import struct
import subprocess
import sys
import zlib
from pathlib import Path

CALX = Path(__file__).resolve().parent.parent


def load():
    spec = importlib.util.spec_from_file_location("wr", CALX / "window-report.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_firmware(path, words, version=0xBB, crc=None):
    aoff = 256
    nbytes = 4 * len(words)
    raw = bytearray(aoff + nbytes)
    struct.pack_into("<IIHHHHIII", raw, 0, len(raw), 44, 1, 0, 7, 4,
                     version, nbytes, aoff)
    struct.pack_into("<I", raw, 32, 0x60)
    for i, w in enumerate(words):
        struct.pack_into("<I", raw, aoff + 4 * i, w)
    crc = crc if crc is not None else (zlib.crc32(bytes(raw[aoff:])) & 0xFFFFFFFF)
    struct.pack_into("<I", raw, 28, crc)
    path.write_bytes(raw)


def write_report(path, sections):
    lines = []
    for name, words in sections:
        lines += ["=== %s ===" % name] + \
                 ["%s %d 0x%08x" % (name, i, w) for i, w in enumerate(words)]
    path.write_text("\n".join(lines) + "\n")


def test_crc_is_verified(tmp_path):
    wr = load()
    arr = [0x11111111, 0x22222222, 0x33333333]
    good, bad = tmp_path / "good.bin", tmp_path / "bad.bin"
    write_firmware(good, arr)
    write_firmware(bad, arr, crc=0xDEADBEEF)
    ok = wr.load_firmware(good)[0]
    assert ok["crc_header"] == ok["crc_computed"]
    broken = wr.load_firmware(bad)[0]
    assert broken["crc_header"] != broken["crc_computed"]


def test_step_runs_and_idiom_are_counted():
    wr = load()
    base = 0xDC810000
    arr = [0x7C408001, 0x88000000] * 2 + [base + 0x400000 * i for i in range(4)] + \
          [0xD8400017, 0xD840001F, 0x12345678, 0x9ABCDEF0]
    facts = wr.census(arr)
    assert facts["idiom_pair_count"] == 2
    assert facts["step_runs_0x400000"] == [(4, 4)]
    assert [i for i, _ in facts["d8_family"]] == [8, 9]


def jt_word(key, handler):
    return (key << 12) | handler


def test_jump_table_decodes_key_and_handler():
    wr = load()
    jt = wr.parse_jt([jt_word(0x10, 0x4D8), jt_word(0x44, 0x3A1),
                      jt_word(0xF0, 0x724), jt_word(0xF0, 0x724)], 0, 4)
    assert wr.jt_handler(jt, 0x10) == 0x4D8
    assert wr.jt_handler(jt, 0x44) == 0x3A1
    assert jt["entries"][2] == (0xF0, 0x724)


def test_window_is_located_and_words_labelled(tmp_path):
    wr = load()
    arr = [0x11111111] * 4 + [0xD8400017, 0x7C408001, 0x88000000, 0xDC810000] + \
          [0x22222222] * 4
    r = tmp_path / "report.txt"
    write_report(r, [("meram", arr[4:8]), ("meram-unhalt", arr[4:5])])
    jt = wr.parse_jt([], 0, 0)
    lines = wr.describe_window("meram", arr[4:8], arr, jt)
    assert "in the image at 4" in lines[0]
    assert "d8-family imm16=0x0017" in "\n".join(lines)
    assert "also at 4" in "\n".join(lines)


def test_cli_runs_end_to_end(tmp_path):
    wr = load()
    f, r = tmp_path / "hawaii_me.bin", tmp_path / "report.txt"
    arr = [0xDC810000 + 0x400000 * i for i in range(6)] + \
          [0x7C408001, 0x88000000] * 3 + [0xD8400017]
    write_firmware(f, arr, version=0xBB)
    write_report(r, [("meram", arr[6:10]), ("meram-unhalt", arr[:1])])
    out = subprocess.run([sys.executable, str(CALX / "window-report.py"),
                          str(f), str(r)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "crc32 field" in out.stdout
    assert "meram: 4 words, in the image at 6" in out.stdout
    assert "idiom pair" in out.stdout
