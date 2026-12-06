// Moves the current program to another language of the same processor and decodes its
// instructions again at the same addresses. With an FP base, FP-relative operands are shown and
// resolved as absolute addresses afterwards.
//
// The program must be open with exclusive access. The change cannot be undone, so work on a copy
// or have a backup.
//
// Asks for the language, the compiler and the FP base in dialogs. Without a user interface the
// script arguments are: <language id> <compiler spec id> [FP base in hexadecimal]
//@category M32R
//@menupath Tools.M32R.Change Language...
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;

import ghidra.app.script.GhidraScript;
import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.lang.CompilerSpecDescription;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.LanguageService;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Swing;
import m32r.analysis.FpBaseFinder;
import m32r.program.FpBase;

public class ChangeLanguage extends GhidraScript {

	private static final String TITLE = "Change Language";
	private static final String NO_BASE = "none";
	private static final String STILL_OPEN_MESSAGE =
		"The program was not closed. Close it and open it again: until then the decompiler " +
			"uses the previous language.";
	private static final int HEXADECIMAL = 16;
	private static final int ARGUMENTS_WITHOUT_BASE = 2;

	@Override
	public void run() throws Exception {
		Language language = askLanguage();
		CompilerSpecID compiler = askCompiler(language);
		OptionalLong base = askBase(language);
		if (!isRunningHeadless() && !askYesNo(TITLE, confirmation(language, compiler, base))) {
			return;
		}

		List<Reference> primaryUserReferences = findPrimaryUserReferences();
		currentProgram.setLanguage(language, compiler, true, monitor);
		if (base.isPresent() && FpBase.isSupported(currentProgram)) {
			FpBase.change(currentProgram, base.getAsLong(), monitor);
		}
		makePrimaryAgain(primaryUserReferences);
		println("Language changed to " + language.getLanguageID() + ", compiler " + compiler);
		if (!isRunningHeadless()) {
			openAgainInTool();
		}
	}

	/**
	 * The views of the tool, the decompiler above all, took the language when the program was
	 * opened and keep using it. Closing the program and opening it again gives them the new one.
	 */
	private void openAgainInTool() {
		ProgramManager programs = state.getTool().getService(ProgramManager.class);
		if (programs == null) {
			return;
		}
		end(true); // a program with an open transaction cannot be closed
		Program changedProgram = currentProgram;
		DomainFile file = changedProgram.getDomainFile();
		Program openedAgain = Swing.runNow(() -> programs.closeProgram(changedProgram, false)
				? programs.openProgram(file, DomainFile.DEFAULT_VERSION, ProgramManager.OPEN_CURRENT)
				: null);
		if (openedAgain == null) {
			popup(STILL_OPEN_MESSAGE);
			return;
		}
		currentProgram = openedAgain;
	}

	/** Offers the other languages of the processor of the program. */
	private Language askLanguage() throws Exception {
		LanguageService languages = DefaultLanguageService.getLanguageService();
		List<String> choices = new ArrayList<>();
		for (LanguageDescription description : languages.getLanguageDescriptions(false)) {
			if (isSameProcessor(description) && !isCurrentLanguage(description)) {
				choices.add(description.getLanguageID().getIdAsString());
			}
		}
		if (choices.isEmpty()) {
			throw new IllegalStateException("no other language is installed for this processor");
		}
		String chosen = askChoice(TITLE, "New language:", choices, choices.get(0));
		return languages.getLanguage(new LanguageID(chosen));
	}

	private boolean isSameProcessor(LanguageDescription description) {
		String current = currentProgram.getLanguage().getProcessor().toString();
		return description.getProcessor().toString().equalsIgnoreCase(current);
	}

	private boolean isCurrentLanguage(LanguageDescription description) {
		return description.getLanguageID().equals(currentProgram.getLanguageID());
	}

	private CompilerSpecID askCompiler(Language language) throws Exception {
		List<String> choices = new ArrayList<>();
		for (CompilerSpecDescription description : language.getCompatibleCompilerSpecDescriptions()) {
			choices.add(description.getCompilerSpecID().getIdAsString());
		}
		String chosen = askChoice(TITLE, "Compiler (calling convention):", choices, choices.get(0));
		return new CompilerSpecID(chosen);
	}

	/** In a dialog "none" means no base; without a user interface, a missing argument does. */
	private OptionalLong askBase(Language language) throws Exception {
		if (isRunningHeadless() && getScriptArgs().length <= ARGUMENTS_WITHOUT_BASE) {
			return OptionalLong.empty();
		}
		String answer = askString(TITLE,
			"Address FP holds (hexadecimal), or \"" + NO_BASE + "\":", suggestedBase(language)).trim();
		if (answer.startsWith("0x") || answer.startsWith("0X")) {
			answer = answer.substring(2);
		}
		return answer.isEmpty() || answer.equalsIgnoreCase(NO_BASE) ? OptionalLong.empty()
				: OptionalLong.of(Long.parseLong(answer, HEXADECIMAL));
	}

	/**
	 * The base the program has, or else the one its start-up code loads, found by running that
	 * code with the new language.
	 */
	private String suggestedBase(Language language) throws Exception {
		OptionalLong current = FpBase.get(currentProgram);
		if (current.isPresent()) {
			return Long.toHexString(current.getAsLong());
		}
		Long found = FpBaseFinder.find(currentProgram, language, monitor);
		return found != null ? Long.toHexString(found) : NO_BASE;
	}

	private String confirmation(Language language, CompilerSpecID compiler, OptionalLong base) {
		String baseText = base.isPresent() ? String.format("0x%08X", base.getAsLong()) : "none";
		return "Change " + currentProgram.getName() + " to " + language.getLanguageID() +
			", compiler " + compiler + ", FP base " + baseText + "?\n\n" +
			"Every instruction is decoded again. This cannot be undone.\n\n" +
			"The program is then closed and opened again, so that the decompiler uses the " +
			"new language. Ghidra asks whether to save it; without saving, the change is lost.";
	}

	/** The references a user chose as the primary one of an operand. */
	private List<Reference> findPrimaryUserReferences() {
		List<Reference> references = new ArrayList<>();
		ReferenceManager manager = currentProgram.getReferenceManager();
		AddressIterator sources =
			manager.getReferenceSourceIterator(currentProgram.getMemory(), true);
		while (sources.hasNext()) {
			for (Reference reference : manager.getReferencesFrom(sources.next())) {
				if (reference.isPrimary() && reference.getSource() == SourceType.USER_DEFINED) {
					references.add(reference);
				}
			}
		}
		return references;
	}

	// Disassembling again adds the default reference of an operand and makes it the primary one.
	private void makePrimaryAgain(List<Reference> references) {
		ReferenceManager manager = currentProgram.getReferenceManager();
		for (Reference before : references) {
			Reference now = manager.getReference(before.getFromAddress(), before.getToAddress(),
				before.getOperandIndex());
			if (now != null && !now.isPrimary()) {
				manager.setPrimary(now, true);
			}
		}
	}
}
