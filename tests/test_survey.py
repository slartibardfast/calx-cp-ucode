"""The survey tool (plan/0011#read-the-cp-s-instruction-ram)."""
import importlib.util
import subprocess
import sys
from pathlib import Path

RIG = Path(__file__).resolve().parent.parent


def load():
    spec = importlib.util.spec_from_file_location("survey", RIG / "survey.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_firmware(path, words, version=0xBB):
    raw = bytearray(0x20 + 4 * len(words))
    raw[0:4] = len(raw).to_bytes(4, "little")
    raw[4:8] = (0x20).to_bytes(4, "little")
    raw[16:20] = version.to_bytes(4, "little")
    raw[20:24] = (4 * len(words)).to_bytes(4, "little")
    raw[24:28] = (0x20).to_bytes(4, "little")
    for i, w in enumerate(words):
        raw[0x20 + 4 * i:0x24 + 4 * i] = w.to_bytes(4, "little")
    path.write_bytes(raw)


def write_report(path, sections):
    lines = []
    for name, words in sections:
        lines += ["=== %s ===" % name] + \
                 ["%s %d 0x%08x" % (name, i, w) for i, w in enumerate(words)]
    path.write_text("\n".join(lines) + "\n")


def test_period4_window_is_located_and_named_unique(tmp_path):
    survey = load()
    arr = [0x1000 + i for i in range(64)]
    window = arr[9:13]
    dump = window * 8
    assert survey.cycle(dump) == window
    pos = survey.window_positions(arr, window)
    assert pos == [9]
    assert survey.unique_words(arr) == set(arr)


def test_true_content_reads_as_in_order(tmp_path, capsys):
    survey = load()
    arr = [0x2000 + i for i in range(32)]
    out = survey.describe("meram-halt", arr[:16], arr)
    assert out == ["meram-halt: matches the array's first 16 dwords in order"]


def test_hyphenated_sections_parse(tmp_path):
    survey = load()
    r = tmp_path / "report.txt"
    write_report(r, [("meram-pre", [0x11111111, 0x22222222]),
                     ("ce-halt", [0x33333333])])
    sections = survey.load_sections(r)
    assert list(sections) == ["meram-pre", "ce-halt"]
    assert sections["meram-pre"] == [0x11111111, 0x22222222]


def test_cli_runs_end_to_end(tmp_path):
    survey = load()
    f, r = tmp_path / "hawaii_me.bin", tmp_path / "report.txt"
    arr = [0x4000 + i for i in range(24)]
    write_firmware(f, arr, version=0xBB)
    write_report(r, [("meram", arr[4:8] * 4), ("meram-halt", arr[:10])])
    out = subprocess.run([sys.executable, str(RIG / "survey.py"), str(f), str(r)],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "version 0xbb, 24 ucode dwords" in out.stdout
    assert "in the array at 4" in out.stdout
    assert "matches the array's first 10 dwords in order" in out.stdout
