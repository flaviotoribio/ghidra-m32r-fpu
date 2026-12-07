# Moving a program from another M32R language

A program disassembled with another M32R language can be moved to one of the languages of this module without losing its annotations.

1. Ghidra needs a translator between the two languages, because the old one has no context register. The module brings translators (`data/languages/translators/`) from the M32R languages that were published before it, to each of its own languages:

   | Old language ID | Old compiler spec | Becomes |
   |---|---|---|
   | `m32r:BE:32:cc32r` | `cc32r` | `mitsu` |
   | `m32r:2:default` | `default` | `mitsu` |
   | `m32r:2:fp8000` | `default` | `mitsu` |

   With these, nothing has to be set up: Ghidra's "Set Language" offers the new languages for such a program, and the script below works. Keep the module of the old language installed until the program is moved; Ghidra needs it to open the program. For any other old language, put a file like this, with its ID and version, in the `data/languages` folder of any installed module and restart Ghidra:

   ```xml
   <language_translation>
       <from_language version="1">OLD:LANGUAGE:ID</from_language>
       <to_language version="1">m32r:BE:32:fpu-32192</to_language>
       <clear_all_context/>
       <map_compiler_spec from="OLD_COMPILER_ID" to="mitsu"/>
   </language_translation>
   ```

2. Use the script and not "Set Language" alone: the menu changes the language but cannot set the fixed base registers, which have to be known when the instructions are decoded again. Open the program with exclusive access, open the Script Manager (Window → Script Manager), pick the category "M32R" and double-click `ChangeLanguage.java`. It asks for the new language, the compiler and the fixed base registers, shows what it will do and asks to confirm. For the bases it suggests what the "M32R Fixed Base Registers" analyzer would find, for example `fp:80c000`; check it, or answer "none". Then it changes the language, sets the bases and decodes every instruction again at the same address. At the end it closes the program and opens it again, because the decompiler keeps using the language a program was opened with; Ghidra asks whether to save, and without saving the change is lost. Give a base when the old language resolved operands relative to that register with a fixed one, and answer "none" otherwise. Without a user interface the answers are script arguments: `ChangeLanguage.java <language id> <compiler spec id> [[register:]<base in hex>...]`.

The change cannot be undone, so work on a copy first. Symbols, comments, data, functions and their signatures, flow overrides and user references are kept. What changes:

- the registers and vectors named by the new language are added as labels, as secondary ones where the program already has a label;
- operands that are now addresses get their default references;
- a call to a function marked as not returning gets the flow override Ghidra gives such calls when it disassembles them.
- the decompiler output changes with the new language, and some of what was stored against the old output no longer attaches to it: a local variable name or an equate on a constant may stop showing, and a function whose signature was never committed may show other parameters. The stored items are still in the program; give the name again, or commit the signature before the move.

After the move, run the analyzers "M32R Peripheral Registers" and "M32R Interrupt Vectors" once (Analysis → One Shot) to type the registers and the vector table the new language names.
