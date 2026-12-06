# m32r-v2

Ghidra processor module for the Renesas M32R-FPU core (M32R/ECU series: 32176, 32185 / 32186).

## Language IDs

| ID | Contents |
|---|---|
| `m32r:BE:32:v2` | core only, no SFR symbols |
| `m32r:BE:32:v2-32176` | core + 32176 map (512 KB class, e.g. Mitsubishi marking MH8104F) |
| `m32r:BE:32:v2-32186` | core + 32185 / 32186 map (1 MB class) |

Compiler specs: `mitsu` (default; the convention seen in Mitsubishi ROMs, arguments R0..R3),
`cc32r` (Renesas CC32R, arguments R4..R7), `gcc`.

## Layout

| Path | Contents |
|---|---|
| `data/languages/` | SLEIGH source, `.ldefs`, per-MCU `.pspec`, `.cspec` |
| `data/manuals/` | instruction to manual page index |
| `src/main/java/` | analyzers (fp base, interrupt vectors) |
| `tools/` | Java single-file tools (pspec generator, test harness) |
| `tests/` | regression corpus list and expected outputs |
| `docs/` | notes and change log |
