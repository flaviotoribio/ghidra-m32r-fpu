# Regression harness

`tools/harness.sh` imports each ROM of the corpus into a throw-away Ghidra project with a chosen language, runs auto-analysis and dumps the result with `tools/ghidra_scripts/HarnessDump.java`. It uses its own Ghidra settings folder under `local/harness/`, so the user's Ghidra configuration, installed extensions and projects are never touched.

## Files

| File | Contents |
|---|---|
| `local/corpus.tsv` | the ROMs: `name`, `fp` (the fixed bases: the FP base alone, or items like `r12:80c000` joined by commas), `mcu`, `path` (machine-specific, not committed; template `tests/corpus.example.tsv`) |
| `tests/profiles.tsv` | which language and compiler spec a profile uses for a ROM, chosen by `fp` and `mcu` |
| `local/profiles.tsv` | optional extra profiles for this machine, read before `tests/profiles.tsv` |
| `local/harness/modules/<set>/` | the extension folders under test (a "module set") |
| `local/harness/out/<set>/<profile>/<rom>/` | results |

ROM images and everything derived from them stay under `local/` and are not committed.

## Commands

```bash
# 1. make a module set from extension folders (copies them)
tools/harness.sh snapshot candidate .

# 2. analyze the whole corpus with a profile, or one ROM without decompiling
tools/harness.sh run candidate fpu
tools/harness.sh run candidate fpu example-32176 nodecomp

# 3. look at the numbers, compare two results
tools/harness.sh summary candidate/fpu
tools/harness.sh diff reference/fpu candidate/fpu

# 4. decode the exact instructions of a reference result with another module, then compare
#    them one by one
tools/harness.sh replay reference/fpu candidate fpu
java tools/PcodeDiff.java local/harness/out/reference/fpu local/harness/out/candidate/fpu
```

```bash
# 5. run the emulator tests of tests/instructions.tsv
tools/harness.sh test candidate fpu
```

```bash
# 6. analyze the corpus, then assemble the text of its instructions and compare the bytes
tools/harness.sh assemble candidate fpu
```

`JOBS` sets how many ROMs are analyzed in parallel (default 3). `GHIDRA_INSTALL` and `JAVA_HOME` override the Ghidra and JDK locations.

A `run` leaves the fixed bases to the analysis and fails for a ROM when the bases found differ from the `fp` column of the corpus. A `replay` does no analysis, so it sets the bases from that column with `ghidra_scripts/SetFixedBase.java`.

## Two kinds of comparison

| Comparison | What it shows |
|---|---|
| `run` + `diff` | the effect on a whole analysis: functions found, disassembly, decompiled C. Small changes in one instruction can move many lines, because analysis follows the code. |
| `replay` + `PcodeDiff` | the change itself: the same instructions, at the same addresses, decoded by both modules and compared by text and by p-code, grouped by mnemonic. |

A change to the instruction definitions is reviewed with `replay` first. Every group `PcodeDiff` reports must be an intended change.

## Result files per ROM

| File | Contents |
|---|---|
| `summary.txt` | language, fixed bases, function / instruction counts, orphan code bytes (instructions outside any function), undefined bytes, error bookmarks, decompile failures |
| `funcs.txt` | entry address, body size, name of every function |
| `disasm.txt` | address, bytes and text of every instruction |
| `pcode.txt` | address, bytes, text and p-code of every instruction, tab-separated |
| `decomp.c` | decompiled C of every function, in address order |
| `errors.txt` | address, bytes and message of every error bookmark (words that failed to decode) |
| `ghidra.log` | the headless log |

## Opcode survey

```bash
java tools/OpcodeSurvey.java local/harness/out/<set>/<profile>
```

Prints, from the results of a run: how often each instruction occurs per ROM, which instructions of the manual never occur, and the words that failed to decode with the accumulator or FPU instruction their bits would match. A failed word inside a pointer table is data that was reached as code, not a missing instruction.

## Emulator tests

`tests/instructions.tsv` holds one case per line: a short instruction sequence, the state before and the state expected after, computed by hand from the manual. `harness.sh test` runs them in Ghidra's p-code emulator and prints the failures and a count. They need no ROM.

## Assembler round trip

`harness.sh assemble` analyzes each ROM and feeds the text of its instructions back to Ghidra's assembler, up to three samples of every instruction form, with the context the program has at the instruction. It prints the totals and every form that did not give its own bytes:

| Outcome | Meaning |
|---|---|
| `SAME_BYTES` | the text assembles to the original bytes |
| `OTHER_ENCODING_CHOSEN` | the assembler prefers another encoding of the same instruction, and the original one is among those it offers |
| `DIFFERENT_BYTES` | the original bytes are not among the encodings the assembler offers |
| `NOT_ASSEMBLED` | the assembler rejects the text |

The last two are defects of the language.
