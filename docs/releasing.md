# Versions and releases

## The three version numbers

| Number | Where | Who reads it |
|---|---|---|
| Module version | `moduleVersion` in `extension.properties` | people; the build puts it in the archive name and in the description Ghidra shows |
| Ghidra version | `version` in `extension.properties` | Ghidra, when it installs an extension |
| Language version | `version` of each language in `data/languages/m32r.ldefs` | Ghidra, when it opens a program |

**Module version.** `MAJOR.MINOR.PATCH`. Raise PATCH for a fix, MINOR for a new feature (an instruction, an analyzer, a language, a script) and MAJOR for a change that makes existing programs or scripts need attention, such as a removed language or a renamed register.

**Ghidra version.** Ghidra expects `version` to be its own version, not the version of the extension. On install it compares the two as text; if they differ it shows an "Extension Version Mismatch" dialog and installs only when the user chooses "Install Anyway". It does not check again when it loads an installed extension. The build writes the version of the Ghidra it compiled against, so an archive is made per Ghidra version and its name carries both numbers: `ghidra_<Ghidra version>_PUBLIC_m32r-fpu-<module version>.zip`.

**Language version.** `major.minor`, stored in every program. What Ghidra does when the module has a different one:

| Module compared with the program | Result |
|---|---|
| same | the program opens |
| higher minor | Ghidra offers to upgrade the program and disassembles it again. This discards the fixed base registers of the program; the user sets them again with `SetFixedBase.java`, which suggests the ones the program had |
| higher major | Ghidra needs the old language (an `.lang` file) and a translator; without them the program does not open |
| lower | the program does not open |

Raise the minor number whenever a change alters how existing bytes decode: instruction lengths, operands, the context register layout or flow. A change of the size of the context register always needs it: Ghidra stores the context of each instruction form as a number, which a longer register reads in other fields. Because the upgrade costs every user a step, collect such changes and say so in the release notes. Do not raise it for changes to p-code only, to register descriptions, patterns, analyzers or scripts. Avoid a major change; add a new language ID with a translator instead.

## Making a release

1. Set `moduleVersion` in `extension.properties`; raise the language version in `m32r.ldefs` if the rule above asks for it.
2. Run the tests (`tests/README.md`).
3. Commit, then tag the commit:

   ```bash
   git tag -a v1.0.0 -m "m32r-fpu 1.0.0"
   ```

4. Build the archive from the tagged commit, with `GHIDRA_INSTALL` pointing at the Ghidra version the archive is for:

   ```bash
   ./build.sh package
   ```

   The archive is written to `dist/`. For another Ghidra version, run the build again with that installation.

5. Push the tag and create the release with the archive attached:

   ```bash
   git push origin main v1.0.0
   gh release create v1.0.0 dist/ghidra_*_m32r-fpu-1.0.0.zip --title "m32r-fpu 1.0.0" --notes "What changed."
   ```

   An archive for another Ghidra version can be added to the same release later with `gh release upload v1.0.0 <archive>`.

## What the archive holds

One folder, `m32r-fpu`, with what Ghidra needs at run time: `extension.properties`, `Module.manifest`, `data/` including the compiled `m32r.sla`, `lib/m32r-fpu.jar` with its sources beside it, `ghidra_scripts/`, the guides, `README.md`, `LICENSE` and `NOTICE`. The tests, the harness and the software manual are not in it.

Ghidra looks for analyzers only in a jar whose name starts with the name of the folder the extension is installed in. The folder in the archive and the jar are both named after the module, and they have to stay that way.
