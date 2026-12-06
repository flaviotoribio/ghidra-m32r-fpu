# m32r-v2

Ghidra processor module for the Renesas M32R-FPU core (M32R/ECU series: 32176, 32185 / 32186).

## Languages

| ID | Contents |
|---|---|
| `m32r:BE:32:v2` | the core: every instruction of the M32R-FPU Software Manual and the EIT vector entries, no peripherals |
| `m32r:BE:32:v2-32176` | the core + memory map and interrupt sources of the 32176 group |
| `m32r:BE:32:v2-32186` | the core + memory map and interrupt sources of the 32185 / 32186 group |

All share one compiled definition. The compiler spec `mitsu` passes the first four arguments in
R0..R3 and returns in R0.

## Analyzers

| Analyzer | What it does |
|---|---|
| M32R Interrupt Vectors | Runs the external interrupt handler (vector 0x80) in the emulator once per interrupt source and creates the handler function each one leads to, named `isr_<source>`, and the pointer tables on the way. It follows what the handler does, so it works for one table or several. A handler shared by three or more sources is named `isr_unused`. Needs one of the per-MCU languages. |

## What is modelled

- All 100 instructions of the manual, including the accumulator and floating-point groups.
- One condition bit: the register `C`. `PSW` holds the other bits of CR0, and CBR reads as `C`.
- `TRAP` and `RTE` save and restore the mode bits and the condition bit as the manual describes.
- A 16-bit instruction that ends the flow takes the padding `NOP` of its word along
  (`RET | NOP`, `JMP R1 | NOP`, `BRA label | NOP`).
- The jump through a table of branches that some compilers emit for a `switch` (`BL` to the next
  word, `ADD R14,Rn`, `JMP R14`) is decoded as an indirect jump, so Ghidra's switch analysis
  recovers the cases during auto-analysis.

Not modelled: the switch of R15 between SPI and SPU when the stack mode changes, the result of a
division by zero and of out-of-range float conversions, FPSR updates and floating-point exceptions.

## Layout

| Path | Contents |
|---|---|
| `data/languages/` | SLEIGH source, `.ldefs`, per-MCU `.pspec`, `.cspec` |
| `data/manuals/` | instruction to manual page index |
| `src/main/java/` | analyzers |
| `tools/` | Java single-file tools (pspec generator, test harness) |
| `tests/` | regression corpus list and expected outputs |
| `docs/` | notes and change log |

## Build

```bash
./build.sh            # compile the SLEIGH source; any warning fails the build
./build.sh install    # also copy the module into the Ghidra user extensions folder
```

## FP-relative operands

Programs that keep a fixed data base address in FP (R13) can have FP-relative operands shown and
resolved as absolute addresses, for example `LDUH R0,@fp(0x00808630)`. The base is a property of
the program, not of the language: it is stored in the context fields `fp_base` and `fp_base_valid`.
`tools/ghidra_scripts/SetFpBase.java <base in hex>` sets it before disassembly. Without it, the
operands are shown as `@(disp,FP)`.
