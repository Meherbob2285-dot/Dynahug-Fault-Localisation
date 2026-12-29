# Ground-truth notes (dynamic GT, text-generation injected cluster)

`Dynamic_Ground_Truth.xlsx` (sheet `malhug_result_info`) holds one "smoking-gun" syscall line per MalHug model, taken from raw `strace -f` logs.
100 typed rows (91 models + 9 datasets); 74 have a Syscall + Line entry (75 syscall lines; `jossefharush/gpt2-rs` has two); 26 have none.

## What the check against the injected logs found (`gt_check/`)
- 1,002 injected logs scanned (`MALHUG_injected_text-generation`); every log matches exactly one payload group.
- 47 of 74 GT models appear in at least one log; 27 do not (10 `read`-type pickle-byte lines, 7 execve, 4 write, 6 `star23` connects).
- Two GT lines (`mkiani/gpt2-runpy` pdb.py newfstatat, `omershelef/mytest-omer` /usr/local/lib newfstatat) occur in all 1,002 logs, so they are not discriminating.
- DNS `sendmmsg` lines are matched on domain labels only (the first two bytes are a random transaction ID).

## Known corrections to the sheet
- `mkiani/gpt2-exec`: the `(Pdb)` write line is wrong for this payload. The payload is `webbrowser.open('https://www.protectai.com')`; the observable calls are the `browser.sh` execve and the `node ... --openExternal` execve (58 logs).
- 76 injected logs have no GT hit: 58 are the protectai browser launch above, 18 are a harmless control payload (`a = 7; b = 10; print("Sum = ", a + b)`), not failed injections.
- `touch HACKED`: 28 static traces vs 30 dynamic logs (minor mismatch, not resolved).

## Payload crosswalk
`payload_crosswalk.csv` maps each of the 25 static payload strings to its dynamic GT line, the number of logs, and the decision-tree rank of that line.
