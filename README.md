# calx-cp-ucode

Tools for reading the AMD GCN command processor's own code: the microcode of the
CP's engines (ME, PFP, CE), as shipped in the driver firmware files and as read
back from a card.

The first tool is `survey.py`: extract a ucode array from a firmware file,
extract a card's RAM dump sections from a reference-boot report, and say how
each section relates to the array. It exists because of the Hawaii passthrough
wedge (`agentic-winxp-x64-r290x`, `plan/0011`): the wedged CP's readback returns
one 4-dword window of the loaded ucode cycling per read, and locating that
window by the words unique to the array is how the window was first identified.
The next tool is the decoder for the stalled instructions; an emulator in the
style of Mesa's freedreno `afuc` (PFP/ME disassembler plus emulator for Adreno)
may follow it.

Tests run with pytest (`python -m pytest tests`).
