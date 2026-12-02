# calx-cp-ucode

Tools for reading the AMD GCN command processor's own code: the microcode of the
CP's engines (ME, PFP, CE), as shipped in the driver firmware files and as read
back from a card.

The first tool is `survey.py`: extract a ucode array from a firmware file,
extract a card's RAM dump sections from a reference-boot report, and say how
each section relates to the array. The second is `window-report.py`: verify the
container, census the image's recurring shapes, parse the trailing jump table
(one entry per word, key in the high 12 bits and handler address in the low
12), and locate the card's readback windows inside the image. Neither tool
decodes a mnemonic: no GFX7 microcode ISA is public, so every interpretation is
a labelled candidate, never asserted.

Both exist because of the Hawaii passthrough
wedge (`agentic-winxp-x64-r290x`, `plan/0011`): the wedged CP's readback returns
one 4-dword window of the loaded ucode cycling per read, and locating that
window by the words unique to the array is how the window was first identified.

Tests run with pytest (`python -m pytest tests`).
