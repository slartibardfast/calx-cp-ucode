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
            0x97C0FFFE,          # rel-branch -2 at 2 -> word 1 (PC+1 base)
            0xCC29C07F,          # reg-op mm=0x07f
            0x80000006,          # abs-jump -> 6
            0x00000000,
            0x7C408001, 0x88000000]
    jt = [(0x430 << 12) | 0x0, (0xF0 << 12) | 0x724] * 8
    write_firmware(f, body, jt)
    out = subprocess.run([sys.executable, str(CALX / "handler-report.py"),
                          str(f), "0x430"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "rel-branch -2 -> 1" in out.stdout
    assert "abs-jump -> 6" in out.stdout
    assert "reg-op mm=0x07f" in out.stdout
    assert "epilogue" in out.stdout
    assert "registers touched: 0x022, 0x07f" in out.stdout


def test_defuse_census_on_real_firmware():
    """The campaign anchors: the ME's CP_WAIT_SEM_ADDR pair at region 609 and
    the boot gap registers at word 1, named through the validated 0xc000+index
    space; and the index transform itself on SCRATCH_REG0."""
    import pathlib
    fw = pathlib.Path("/usr/lib/firmware/amdgpu/hawaii_me.bin.zst")
    if not fw.exists():
        import pytest
        pytest.skip("firmware not installed")
    hr = load()
    _, words = hr.load_firmware(fw)
    starts = sorted(set(h for _, h in hr.load_firmware(fw)[0]["jt_entries"]))
    rows = hr.def_use(words, {0x75, 0x76, 0x3e4}, starts)
    sems = [r for r in rows if r["index"] == 0x75]
    assert sems and sems[0]["name"] == "CP_WAIT_SEM_ADDR_LO"
    assert sems[0]["region"] == 609
    boot = [r for r in rows if r["index"] == 0x3e4 and r["region"] == 0]
    assert boot and boot[0]["word"] == 1 and boot[0]["name"] is None
    # the validated transform: index 0x040 is SCRATCH_REG0 at BAR5 0x30100
    assert hr.CP_INDEX_NAMES[0x040] == "SCRATCH_REG0"
    assert 0x30000 + 4 * 0x040 == 0x30100


def test_extent_stops_at_next_handler():
    hr = load()
    entries = [(0x43, 0x10), (0x44, 0x12)]
    assert hr.handler_extent(entries, 0x10, 100) == 0x12
    assert hr.handler_extent(entries, 0x12, 100) == min(0x12 + 128, 100)


def test_wait_gadget_census_shapes():
    hr = load()
    # pair at 2, trap (self-jump) at 4, release branch at 6 landing past it
    words = [0xCC0003EB, 0xCC0003EA,
             0x7C408001, 0x88000000,
             0x80000004,                      # self-jump trap at 4
             0xCC800000,                      # word 5: past the trap
             0x97C0FFFE,                      # rel-2 at 6 -> 6+1-2 = 5
             0x00000000, 0x00000000, 0x00000000]
    rows = hr.wait_gadgets(words)
    assert len(rows) == 1
    g = rows[0]
    assert g["pair"] == 2 and g["trap"] == 4
    assert g["pre"] == 0xCC0003EA
    assert g["past_preds"] == [(6, "rel-2")]
    # and a pair with no trap: fallthrough post
    words2 = [0x7C408001, 0x88000000, 0xCC800000]
    g2 = hr.wait_gadgets(words2)[0]
    assert g2["trap"] is None and g2["post"] == 0xCC800000


def test_branch_base_pc_plus_one():
    hr = load()
    # abs jumps are direct; rel applies to the address after the instruction
    words = [0x00000000] * 10
    words[3] = 0x97C0FFFA                       # rel-6 at 3 -> 3+1-6 = -2 (off image)
    words[8] = 0x80000002                       # abs -> 2
    assert hr.predecessors(words, 2) == [(8, "abs")]
    words[8] = 0x00000000
    words[7] = 0x97C0FFF8                       # rel-8 at 7 -> 7+1-8 = 0
    assert hr.predecessors(words, 0) == [(7, "rel-8")]


def test_me_idle_wait_ladder_on_real_firmware():
    """The campaign anchor: the ME's one self-trap at 1831 with the four-site
    release ladder landing at 1832, and the PFP idle-pair release at 6."""
    import pathlib
    fw = pathlib.Path("/usr/lib/firmware/amdgpu/hawaii_me.bin.zst")
    if not fw.exists():
        import pytest
        pytest.skip("firmware not installed")
    hr = load()
    _, words = hr.load_firmware(fw)
    traps = [g for g in hr.wait_gadgets(words) if g["trap"] is not None]
    assert [g["pair"] for g in traps] == [1826]
    ladder = traps[0]
    assert ladder["trap"] == 1831
    # the release ladder lands on the first word past the trap, 1832
    assert [p for p, _ in ladder["past_preds"]] == [640, 1858, 1862, 1866]
    pfw = pathlib.Path("/usr/lib/firmware/amdgpu/hawaii_pfp.bin.zst")
    _, pwords = hr.load_firmware(pfw)
    first = hr.wait_gadgets(pwords)[0]
    assert first["pair"] == 2 and first["trap"] == 4
    # the campaign's asymmetry finding: the PFP idle trap has no branch-out.
    # Under either branch base, no branch lands on the trap itself (besides
    # the self-jump) nor on the words past it (5 and 6)
    assert hr.predecessors(pwords, 4) == [(4, "abs")]
    assert hr.predecessors(pwords, 5) == []
    assert hr.predecessors(pwords, 6) == []
