# m32r-fpu

Ghidra processor module for the Renesas M32R-FPU core (M32R/ECU series: 32176, 32185 / 32186, 32192 / 32195 / 32196).

## Requirements

Ghidra 12.2 or later. It is developed and tested on 12.2; older versions have not been tried.

## Install

1. Download the archive of the latest release that matches your Ghidra version (`ghidra_<Ghidra version>_PUBLIC_m32r-fpu-<version>.zip`). Do not unpack it.
2. In the Ghidra project window choose File → Install Extensions, press the green plus and select the archive.
3. Restart Ghidra.

If there is no archive for your Ghidra version, take the closest one; Ghidra then reports an extension version mismatch and offers "Install Anyway". To replace an installed version, remove it in the same dialog, restart Ghidra and install the new archive.

Without the dialog: unpack the archive into the `Extensions` folder of the Ghidra user settings folder, so that it holds `m32r-fpu/extension.properties`.

## Languages

| ID | Contents |
|---|---|
| `m32r:BE:32:fpu` | the core: every instruction of the M32R-FPU Software Manual and the EIT vector entries, no peripherals |
| `m32r:BE:32:fpu-32176` | the core + memory map, interrupt sources and special function registers of the 32176 group |
| `m32r:BE:32:fpu-32192` | the same for the 32192; also the language to use for the 32185, 32186, 32195 and 32196 (see below) |

All share one compiled definition.

### Compiler specs

Every language offers three compiler specs. Each defines the same four calling conventions and differs in which one is the default, so any single function can still be given any of them.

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
| `__wide` | as `__stdcall`, and 64-bit arguments in R0:R1 and R2:R3 | R0, or R0:R1 for 64 bits | R8..R13, SP |

All other general registers, R14 and the condition bit do not survive a call. Arguments on the stack start at the stack pointer the callee is entered with, four bytes each; the caller keeps room for them in its own frame. `__stdcall` and `__cdecl` were checked on compiled code; `__gnucall` follows the GCC sources and was not.

`__wide` is never a default and the analysis never chooses it: set it on a function yourself. It is for functions that pass 64-bit values in register pairs, such as the routines a compiler calls for `double` arithmetic on a microcomputer whose FPU has single precision only. With it, a `double` or `long long` result or argument gets its two registers, and the callers show one value where they would otherwise show a leftover `extraout_R1`. It is not part of a default because a result in R0:R1 there makes the decompiler invent 64-bit results for functions that only leave something in R1.

A jump or call through a register ignores the two lowest bits of the address. The compiler specs tell the decompiler so (`funcptr align`), and it shows such a call as `(*pointer)(...)` without the mask. A null check of a function pointer can then show the name of the reset vector, the function at address 0.

### Which language for which microcomputer

| Microcomputer | Language | What differs from the language's own part |
|---|---|---|
| 32176 | `fpu-32176` | nothing |
| 32171 | `fpu-32176` | a subset: fewer registers and interrupt sources (no CAN1), all at the same addresses; 16 KB of RAM instead of 24 KB |
| 32192 | `fpu-32192` | nothing |
| 32186, 32196 | `fpu-32192` | 64 KB of RAM instead of 176 KB |
| 32185, 32195 | `fpu-32192` | 32 KB of RAM; 512 KB of flash, so the lock registers of the upper flash blocks (`FELBANK`) are not there |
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
| M32R Fixed Base Registers | Finds the registers that hold one data base address for the whole run of the program: FP (R13), R12 or R11. Operands relative to such a register are then shown and resolved as absolute addresses, and the decompiler knows the value of the register. A register is taken as a base only when three things hold: functions do not save it, a large share of the memory accesses with a displacement go through it, and it holds one known address in RAM. That address is what the start-up code, run in the emulator from the reset vector up to its first call, leaves in the register; in an image without start-up code it is the only RAM address the code loads into the register. Each register has an option: "auto" (the default), "disabled", or the address in hexadecimal. Runs before anything is disassembled; in a program that already has instructions it changes nothing, and a base is changed with the `SetFixedBase` script. What it found and why is written to the application log. |
| M32R Fixed Base Register Writes | Marks every instruction that gives a fixed base register another value, with a warning bookmark of the category "Fixed Base Register". A load of the base itself and the restore of the register from the stack are not marked. Around a marked instruction the addresses shown for operands relative to that register may be wrong: the base is wrong, or it does not hold for that part of the program. |
| M32R Interrupt Vectors | Runs the external interrupt handler (vector 0x80) in the emulator once per interrupt source and creates the handler function each one leads to, named `isr_<source>`, and the pointer tables on the way. An entry that leads to no handler is typed as a plain double word, so that it is not disassembled. It follows what the handler does, so it works for one table or several. A handler shared by three or more sources is named `isr_unused`, or `restart` where it is the start-up code or a jump to it. Needs one of the per-MCU languages. |
| M32R Erased Vectors | Types an exception vector that holds erased flash (`FFFFFFFF`) as data. The vectors are entry points, and an erased one would only give a bad instruction (see "Erased flash"). |
| M32R Peripheral Registers | Defines the special function registers the language names as byte, word and double word data. |
| M32R Branch Veneers | Creates the uncalled entries of tables of branches to functions. A word is taken as a veneer only if it is a 32-bit `BRA` to the start of a known function and stands next to another veneer or 32-bit `BRA`. Runs late, when the functions are known. |
| M32R Literal Pools | Removes a function that analysis made out of constants placed after a function, floating-point values for instance, that happen to decode as instructions. It is recognised by its use: nothing calls or jumps to it, and the function before it reads memory at its first address. Functions with a name given by the user or an import are never removed. A removal leaves an analysis bookmark, "Literal Pool"; a function created again at a bookmarked address is kept. |
| M32R Function Alignment | Sets a warning bookmark on every function that starts at a half-word address. Compilers align functions to a word, so such a start is most often one instruction off. Nothing is changed. |

The analyzers run only on programs that use a language of this module, not on programs of other M32R modules.

## What is modelled

- All 100 instructions of the manual, including the accumulator and floating-point groups.
- One condition bit: the register `C`. `PSW` holds the other bits of CR0, and `C` is the lowest byte of `CBR`.
- The control registers `PSW`, `SPI`, `SPU`, `BPC` and `FPSR` are global to the decompiler, so a write to one of them shows as an assignment (`PSW = PSW | 0x40` where interrupts are enabled).
- `TRAP` and `RTE` save and restore the mode bits and the condition bit as the manual describes. `TRAP` saves the address four bytes after itself, which is not word-aligned when it stands in the second half of a word.
- A 16-bit instruction that ends the flow takes the padding `NOP` of its word along (`RET | NOP`, `JMP R1 | NOP`, `BRA label | NOP`).
- The two halves of a word: a 32-bit instruction is decoded only at a word boundary, and `F000` is `NOP` only as the second half of a word (`7000` is `NOP` anywhere). At a word boundary `F000` is the start of a 32-bit instruction, as on the processor, so it is left undecoded.
- The jump through a table of branches that some compilers emit for a `switch` (`BL` to the next word, `ADD R14,Rn`, `JMP R14`) is decoded as an indirect jump, so Ghidra's switch analysis recovers the cases during auto-analysis.

Not modelled: the switch of R15 between SPI and SPU when the stack mode changes, the result of a division by zero and of out-of-range float conversions, FPSR updates and floating-point exceptions, and the loss of the accumulator in `MUL`. A `BL`, `JL` or `TRAP` in the first half of a word returns to the next word, but the listing shows the instruction in the second half as what follows the call; compilers put a `NOP` there.

Ghidra's own "Function Start Search" analyzer also runs, with the patterns in `data/patterns/`. It finds the functions nothing refers to directly, such as those reached only through tables of pointers or not called at all. A function is taken to start at a word boundary after the return of the function before it: at once when it begins by saving registers or making room on the stack, and otherwise only if the code is valid up to its own returns and no other function has claimed it by the end of the analysis. Two instructions that only begin a function (`PUSH R14` followed by `ADDI SP,#-n`, another `PUSH` or the padding `NOP`) are also taken at any word boundary, whatever comes before them, under the same two conditions.

## Layout

| Path | Contents |
|---|---|
| `data/languages/` | SLEIGH source, `.ldefs`, per-MCU `.pspec`, `.cspec` |
| `data/patterns/` | function start patterns |
| `data/manuals/` | index of the instruction pages of the software manual |
| `ghidra_scripts/` | scripts for the Script Manager |
| `src/main/java/` | analyzers and what the scripts share with them |
| `tools/` | the processor spec generator, the test harness and its helpers |
| `tests/` | regression corpus list and expected outputs |
| `docs/` | guides |

## Build

```bash
./build.sh            # compile the SLEIGH source; any warning fails the build
./build.sh install    # also copy the module into the Ghidra user extensions folder
./build.sh package    # also write the extension archive to dist/
```

The build needs a Ghidra installation and a JDK that Ghidra supports, `rsync` and `zip`. Set `GHIDRA_INSTALL` to the Ghidra folder and `JAVA_HOME` to the JDK if they are not where the script looks; for `install` on a system other than macOS, set `GHIDRA_USER_EXTENSIONS` to the absolute path of the `Extensions` folder in the Ghidra user settings.

Versions and the release steps: [docs/releasing.md](docs/releasing.md).

## Fixed base registers

A compiler can be told to keep the address of a data area in a register for the whole run of the program and to reach the variables there with a displacement. CC32R allows R11, R12 and R13 for this; R13 has the alias FP. A program that does so can have the operands relative to such a register shown and resolved as absolute addresses, for example `LDUH R0,@fp(0x00808630)` or `STB R4,@r12(0x00805017)`. Without a base, the operands are shown as `@(disp,FP)` and `@(disp,R12)`.

The bases are a property of the program, not of the language. Each of the three registers has two context fields: `fp_base` and `fp_base_valid`, `r12_base` and `r12_base_valid`, `r11_base` and `r11_base_valid`. The "M32R Fixed Base Registers" analyzer finds the bases during auto-analysis. FP keeps its name in a program where another register is the base and FP is an ordinary register.

A base is part of how an instruction is decoded. To set, change or remove one by hand, run the script `SetFixedBase.java` (see "Scripts" below): it asks for the bases, and in a program that already has instructions it decodes them again.

A fixed base is a claim about the whole program. A function that uses the register for something else, as a pointer of its own for instance, shows wrong addresses; the "M32R Fixed Base Register Writes" analyzer marks such places.

When Ghidra upgrades a program to a new version of the language, it decodes every instruction again and discards the context of the program, the bases with it. Run `SetFixedBase.java` once afterwards: it suggests the bases the program had.

## Erased flash

The word `FFFFFFFF` is not decoded as an instruction. The processor would run it as a branch to the word before it, but it is what erased flash holds, and a run of erased flash decoded this way is a chain of branches as long as the run, each one a function that only jumps to the one before. Where code jumps or calls into erased flash, as into a part of the memory that is missing from the image, the listing shows a bad instruction bookmark at the target.

## Scripts

The module adds two scripts to Ghidra's Script Manager (Window → Script Manager, category "M32R"). Run one with a double click; it asks for what it needs in dialogs. Ticking a script's "In Tool" box in the Script Manager also puts it in the menu Tools → M32R.

| Script | What it does |
|---|---|
| `SetFixedBase.java` | Sets, changes or removes the addresses the fixed base registers hold (FP, R12, R11). Asks for them as items like `fp:80c000` or `r12:none`, separated by spaces; an address alone belongs to FP. Suggests the current ones. |
| `ChangeLanguage.java` | Moves the program to another language of the processor: asks for the language, the compiler and the fixed base registers, then shows what it will do and asks to confirm. |

Both decode the instructions of the program again, at the same addresses. For that the program must be open with exclusive access (not shared with another user or tool), and the change cannot be undone, so have a backup.

Without a user interface the same scripts take their answers as arguments: `SetFixedBase.java [register:]<base in hex>...` and `ChangeLanguage.java <language id> <compiler spec id> [[register:]<base in hex>...]`.

## Moving a program from another M32R language

A program disassembled with another M32R language can be moved to one of these without losing its annotations. The module brings the translators Ghidra needs for the M32R languages published before it (`data/languages/translators/`), and the script `ChangeLanguage.java` does the move (see "Scripts" above). The steps, the languages covered and what changes in the program are in [docs/moving-a-program.md](docs/moving-a-program.md).

## Processor manual

"Processor Manual..." on an instruction opens the M32R-FPU Software Manual (REJ09B0112-0101Z, Rev. 1.01) at the page of that instruction. The manual is not part of the module: download it from Renesas and save it as `data/manuals/m32r_fpu_software_manual.pdf` in the installed module. Ghidra shows this path when the file is missing. `PUSH`, `POP` and `RET` open the pages of `ST`, `LD` and `JMP`, which they are forms of.

## Assembler

Ghidra generates its assembler ("Patch Instruction") from the language, and every instruction form assembles back to its own bytes. Where an instruction has two encodings the assembler picks the shorter one: a `BL` or `BRA` that fits in 8 bits, an `LDI` whose value fits in 8 bits.

The forms relative to a fixed base register depend on the base of the program, so they assemble only where that base is set. The form `@(disp,FP)` assembles anywhere and gives the same bytes. `BRA` to the word before it assembles in its 8-bit form only (see "Erased flash").

## Register names

R13, R14 and R15 are named `FP`, `R14` and `SP`; Ghidra also accepts `R13`, `LR` and `R15` for them. The condition bit is the register `C`. The bits of `PSW` and `FPSR` have no names of their own: a register in a Ghidra language is at least a byte wide.

## Special function registers

The per-MCU processor specs name every special function register with its size and a one-line description, so a fresh import has them labelled, typed and commented (the description shows as the end-of-line comment of the register). The register block is volatile: the decompiler keeps every read and write.

The 32192 language also has the three non-break debug (NBD) control registers at 0xE0000000 (`NBDENB`, `NBDCNT`, `NEVNTGEN`), in a memory block of their own. They are not in the SFR header, so they are written in the processor spec by hand, outside the generated part. The 32176 has no NBD.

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

## License

Apache License 2.0, the license of Ghidra itself: see [LICENSE](LICENSE) and [NOTICE](NOTICE). The register names and descriptions in the per-microcomputer processor specs come from material published by Renesas, as the notice says.
