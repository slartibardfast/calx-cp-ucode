"""The handler body decoder."""
import importlib.util
import struct
import subprocess
import sys
import zlib
from pathlib import Path

CALX = Path(__file__).resolve().parent.parent


def load():
    spec = importlib.util.spec_from_file_location("hr", CALX / "handler-report.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_firmware(path, words, jt_words):
    aoff = 256
    full = list(words) + list(jt_words)
    nbytes = 4 * len(full)
    raw = bytearray(aoff + nbytes)
    struct.pack_into("<IIHHHHIII", raw, 0, len(raw), 44, 1, 0, 7, 4,
                     0xBB, nbytes, aoff)
    struct.pack_into("<IIII", raw, 28, 0, 0x1D, len(words), len(jt_words))
    for i, w in enumerate(full):
        struct.pack_into("<I", raw, aoff + 4 * i, w)
    path.write_bytes(raw)


def test_jt_entry_decode_and_pm4_shift():
    hr = load()
    f = Path("/tmp/opencode/hr-test.bin")
    body = [0xCC80000F, 0xD443C000, 0x7C408001, 0x88000000]
    write_firmware(f, body, [(0x10 << 12) | 0x4D8, (0x44 << 12) | 0x000,
                             (0x79 << 12) | 0x000])
    fw, words = hr.load_firmware(f)
    assert len(words) == 7
    key, handler = hr.resolve_key(fw, 0x10)
    assert (key, handler) == (0x10, 0x4D8)
    assert hr.resolve_key(fw, 0x79)[0] == 0x79


def test_labels_branch_jump_register_and_epilogue(tmp_path, capsys):
    hr = load()
    f = tmp_path / "fw.bin"
    body = [0xD8400021,
            0xC43C0022,
            0x97C0FFFE,          # rel-branch -2 -> word 1
            0xCC29C07F,          # reg-op mm=0x07f
            0x80000006,          # abs-jump -> 6
            0x00000000,
            0x7C408001, 0x88000000]
    jt = [(0x430 << 12) | 0x0, (0xF0 << 12) | 0x724] * 8
    write_firmware(f, body, jt)
    out = subprocess.run([sys.executable, str(CALX / "handler-report.py"),
                          str(f), "0x430"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "rel-branch -2 -> 0" in out.stdout
    assert "abs-jump -> 6" in out.stdout
    assert "reg-op mm=0x07f" in out.stdout
    assert "epilogue" in out.stdout
    assert "registers touched: 0x022, 0x07f" in out.stdout


def test_extent_stops_at_next_handler():
    hr = load()
    entries = [(0x43, 0x10), (0x44, 0x12)]
    assert hr.handler_extent(entries, 0x10, 100) == 0x12
    assert hr.handler_extent(entries, 0x12, 100) == min(0x12 + 128, 100)
