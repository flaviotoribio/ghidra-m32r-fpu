# m32r-v2

Ghidra processor module for the Renesas M32R-FPU core (M32R/ECU series: 32176, 32185 / 32186, 32192 / 32195 / 32196).

## Languages

| ID | Contents |
|---|---|
| `m32r:BE:32:v2` | the core: every instruction of the M32R-FPU Software Manual and the EIT vector entries, no peripherals |
| `m32r:BE:32:v2-32176` | the core + memory map, interrupt sources and special function registers of the 32176 group |
| `m32r:BE:32:v2-32192` | the same for the 32192; also the language to use for the 32185, 32186, 32195 and 32196 (see below) |

All share one compiled definition.

### Compiler specs

Every language offers three compiler specs. Each defines the same three calling conventions and differs in which one is the default, so any single function can still be given any of them.

| Compiler spec | Default convention | For |
|---|---|---|
| `mitsu` (the default) | `__stdcall` | code that passes arguments in R0..R3 and keeps a fixed data base address in FP |
| `cc32r` | `__cdecl` | code built with the Renesas CC32R compiler |
| `gcc` | `__gnucall` | code built with GCC |

| Convention | Arguments | Result | Preserved by the callee |
|---|---|---|---|
| `__stdcall` | R0..R3, then the stack | R0 | R8..R13, SP |
| `__cdecl` | R4..R7, then the stack | R0 | R8..R13, SP |
| `__gnucall` | R0..R3, then the stack | R0, or R0:R1 for 64 bits | R8..R13, SP |

All other general registers, R14 and the condition bit do not survive a call. Arguments on the stack start at the stack pointer the callee is entered with, four bytes each; the caller keeps room for them in its own frame. `__stdcall` and `__cdecl` were checked on compiled code; `__gnucall` follows the GCC sources and was not.

### Which language for which microcomputer

| Microcomputer | Language | What differs from the language's own part |
|---|---|---|
| 32176 | `v2-32176` | nothing |
| 32171 | `v2-32176` | a subset: fewer registers and interrupt sources (no CAN1), all at the same addresses; 16 KB of RAM instead of 24 KB |
| 32192 | `v2-32192` | nothing |
| 32186, 32196 | `v2-32192` | 64 KB of RAM instead of 176 KB |
| 32185, 32195 | `v2-32192` | 32 KB of RAM; 512 KB of flash, so the lock registers of the upper flash blocks (`FELBANK`) are not there |
| 32180, 32182 | none | their interrupt vector table and several register addresses match neither language |

Where a microcomputer uses the language of another, the registers and interrupt sources it has are at the same addresses; the language only names more than it has. The RAM block is that of the language's own part, so addresses above the RAM of the actual part do not exist on it:

| Part | RAM | RAM range |
|---|---|---|
| M32171F2, F3, F4 | 16 KB | 0x804000..0x807FFF |
| M32176F2, F3, F4 | 24 KB | 0x804000..0x809FFF |
| M32185F4, M32195F4 | 32 KB | 0x804000..0x80BFFF |
| M32186F8, M32196F8 | 64 KB | 0x804000..0x813FFF |
| M32192F8 | 176 KB | 0x804000..0x82FFFF |

## Analyzers

| Analyzer | What it does |
|---|---|
| M32R FP Base | Runs the start-up code from the reset vector in the emulator, up to the first call made after FP (R13) was loaded with an address in RAM, and takes that as the data base of the program. FP-relative operands are then shown and resolved as absolute addresses, and the decompiler knows the value of FP. The option "Base address" sets the base by hand. Runs before anything is disassembled. |
| M32R Interrupt Vectors | Runs the external interrupt handler (vector 0x80) in the emulator once per interrupt source and creates the handler function each one leads to, named `isr_<source>`, and the pointer tables on the way. It follows what the handler does, so it works for one table or several. A handler shared by three or more sources is named `isr_unused`. Needs one of the per-MCU languages. |
| M32R Peripheral Registers | Defines the special function registers the language names as byte, word and double word data. |
| M32R Branch Veneers | Creates the uncalled entries of tables of branches to functions. A word is taken as a veneer only if it is a 32-bit `BRA` to the start of a known function and stands next to another veneer or 32-bit `BRA`. Runs late, when the functions are known. |
| M32R Literal Pools | Removes a function that analysis made out of constants placed after a function, floating-point values for instance, that happen to decode as instructions. It is recognised by its use: nothing calls or jumps to it, and the function before it reads memory at its first address. Functions with a name given by the user or an import are never removed. |
| M32R Function Alignment | Sets a warning bookmark on every function that starts at a half-word address. Compilers align functions to a word, so such a start is most often one instruction off. Nothing is changed. |

## What is modelled

- All 100 instructions of the manual, including the accumulator and floating-point groups.
- One condition bit: the register `C`. `PSW` holds the other bits of CR0, and CBR reads as `C`.
- `TRAP` and `RTE` save and restore the mode bits and the condition bit as the manual describes.
- A 16-bit instruction that ends the flow takes the padding `NOP` of its word along (`RET | NOP`, `JMP R1 | NOP`, `BRA label | NOP`).
- The two halves of a word: a 32-bit instruction is decoded only at a word boundary, and `F000` is `NOP` only as the second half of a word (`7000` is `NOP` anywhere). At a word boundary `F000` is the start of a 32-bit instruction, as on the processor, so it is left undecoded.
- The jump through a table of branches that some compilers emit for a `switch` (`BL` to the next word, `ADD R14,Rn`, `JMP R14`) is decoded as an indirect jump, so Ghidra's switch analysis recovers the cases during auto-analysis.

Not modelled: the switch of R15 between SPI and SPU when the stack mode changes, the result of a division by zero and of out-of-range float conversions, FPSR updates and floating-point exceptions.

Ghidra's own "Function Start Search" analyzer also runs, with the patterns in `data/patterns/`. It finds the functions nothing refers to directly, such as those reached only through tables of pointers or not called at all. A function is taken to start at a word boundary after the return of the function before it: at once when it begins by saving registers or making room on the stack, and otherwise only if the code is valid up to its own returns and no other function has claimed it by the end of the analysis. Two instructions that only begin a function (`PUSH R14` followed by `ADDI SP,#-n`, another `PUSH` or `NOP`) are also taken at any word boundary, whatever comes before them, under the same two conditions.

## Layout

| Path | Contents |
|---|---|
| `data/languages/` | SLEIGH source, `.ldefs`, per-MCU `.pspec`, `.cspec` |
| `data/patterns/` | function start patterns |
| `data/manuals/` | instruction to manual page index |
| `src/main/java/` | analyzers |
| `tools/` | the processor spec generator, the test harness and its helpers |
| `tests/` | regression corpus list and expected outputs |
| `docs/` | notes and change log |

## Build

```bash
./build.sh            # compile the SLEIGH source; any warning fails the build
./build.sh install    # also copy the module into the Ghidra user extensions folder
```

## FP-relative operands

Programs that keep a fixed data base address in FP (R13) can have FP-relative operands shown and resolved as absolute addresses, for example `LDUH R0,@fp(0x00808630)`. The base is a property of the program, not of the language: it is stored in the context fields `fp_base` and `fp_base_valid`. The "M32R FP Base" analyzer finds it during auto-analysis. Without a base, the operands are shown as `@(disp,FP)`.

The base is part of how an instruction is decoded, so it has to be known before the program is disassembled. To set it in a program that auto-analysis will not run on, use `tools/ghidra_scripts/SetFpBase.java <base in hex>` first.

## Moving a program from another M32R language

A program disassembled with another M32R language can be moved to one of these without losing its annotations.

1. Ghidra needs a translator between the two languages, because the old one has no context register. Put a file like this, with the ID and version of the old language, in the `data/languages` folder of any installed module and restart Ghidra:

   ```xml
   <language_translation>
       <from_language version="1">OLD:LANGUAGE:ID</from_language>
       <to_language version="1">m32r:BE:32:v2-32192</to_language>
       <clear_all_context/>
       <map_compiler_spec from="OLD_COMPILER_ID" to="mitsu"/>
   </language_translation>
   ```

2. Open the program with exclusive access and run `tools/ghidra_scripts/ChangeLanguage.java <language id> <compiler spec id> [FP base in hex]`. It changes the language, sets the FP base and disassembles every instruction again at the same address. Give the FP base when the old language resolved FP-relative operands with a fixed one.

The change cannot be undone, so work on a copy first. Symbols, comments, data, functions and their signatures, flow overrides and user references are kept. What changes:

- the registers and vectors named by the new language are added as labels, as secondary ones where the program already has a label;
- operands that are now addresses get their default references;
- a call to a function marked as not returning gets the flow override Ghidra gives such calls when it disassembles them.

## Assembler

Ghidra generates its assembler ("Patch Instruction") from the language, and every instruction form assembles back to its own bytes. Where an instruction has two encodings the assembler picks the shorter one: a `BL` or `BRA` that fits in 8 bits, an `LDI` whose value fits in 8 bits.

The FP-relative forms depend on the FP base of the program, so they assemble only where that base is set. The form `@(disp,FP)` assembles anywhere and gives the same bytes.

## Register names

R13, R14 and R15 are named `FP`, `R14` and `SP`; Ghidra also accepts `R13`, `LR` and `R15` for them. The condition bit is the register `C`. The bits of `PSW` and `FPSR` have no names of their own: a register in a Ghidra language is at least a byte wide.

## Special function registers

The per-MCU processor specs name every special function register with its size and a one-line description, so a fresh import has them labelled, typed and commented (the description shows as the end-of-line comment of the register). The register block is volatile: the decompiler keeps every read and write.

The names come from the Renesas SFR header of each group and are written into the processor spec by a generator. To regenerate after a change to the generator, or to add a group:

```bash
java tools/GenPspec.java <path to>/sfr32176_pragma.h data/languages/m32176.pspec
java tools/GenPspec.java <path to>/sfr32192_pragma.h data/languages/m32192.pspec
```

| Group | Renesas application note with the header |
|---|---|
| 32176 | REJ05B0672, `sfr32176_pragma.h` |
| 32192 (and 32185 / 32186 / 32195 / 32196) | REJ05B0692, `sfr32192_pragma.h` |

Where the header names a location twice, as a wide register and as its halves, the wide one is the data item and the others are labels on or inside it; the description is that of the first name at each address. The headers themselves are not part of this repository.
