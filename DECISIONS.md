# Decisions

## D1: read, never load (Dec 15)
Scanning a folder you do not trust must not run its code. Pickles are read with `pickletools.genops`, Python with `ast`, configs with `json`. A test uses a pickle that would create a file and checks the file is not created.

## D2: samples are built at run time (Dec 15)
A committed malicious-looking pickle is a live trap for anyone who loads it by mistake, and secret scanners may flag it. `scanner/demo.py` builds it in a temp folder.

## D3: never print secret values (Dec 15)
Findings name the variable, not the value. A test checks the demo secret does not appear in text or JSON output.

## D4: small rule set, each with a fix (Dec 15)
Thirteen rules. Each shows a one-line fix. More rules go in NEXT.md after real projects show what is common.

## D5: pickle imports rated by short hand-made lists (Dec 15)
Dangerous names are critical, unusual names are medium. The lists are not from a threat feed, and the README says so.
