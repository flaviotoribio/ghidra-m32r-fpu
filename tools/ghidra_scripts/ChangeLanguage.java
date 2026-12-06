// Moves the current program to another language of the same processor and disassembles its
// instructions again, keeping their addresses. With an FP base, FP-relative operands are shown
// and resolved as absolute addresses afterwards.
// Script arguments: <language id> <compiler spec id> [FP base in hex]
// The program must be open with exclusive access. The change cannot be undone.
//@category M32R
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;

public class ChangeLanguage extends GhidraScript {

	private static final String BASE_FIELD = "fp_base";
	private static final String VALID_FIELD = "fp_base_valid";
	private static final String FP_REGISTER = "FP";
	private static final int HEXADECIMAL = 16;

	@Override
	public void run() throws Exception {
		String[] arguments = getScriptArgs();
		if (arguments.length < 2 || arguments.length > 3) {
			throw new IllegalArgumentException(
				"usage: ChangeLanguage.java <language id> <compiler spec id> [FP base in hex]");
		}
		Language language =
			DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(arguments[0]));
		CompilerSpecID compiler = new CompilerSpecID(arguments[1]);

		List<Reference> primaryUserReferences = findPrimaryUserReferences();
		currentProgram.setLanguage(language, compiler, true, monitor);
		if (arguments.length == 3) {
			setFpBase(new BigInteger(arguments[2], HEXADECIMAL));
			disassembleAgain(language, compiler);
		}
		makePrimaryAgain(primaryUserReferences);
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

	// The base goes into the default disassembly context of the program, because a context value
	// cannot be set where instructions exist.
	private void setFpBase(BigInteger base) throws Exception {
		ProgramContext context = currentProgram.getProgramContext();
		RegisterValue disassemblyContext = context.getDefaultDisassemblyContext()
			.assign(requireRegister(BASE_FIELD), base)
			.assign(requireRegister(VALID_FIELD), BigInteger.ONE);
		context.setDefaultDisassemblyContext(disassemblyContext);

		Register fp = requireRegister(FP_REGISTER);
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			context.setRegisterValue(block.getStart(), block.getEnd(), new RegisterValue(fp, base));
		}
	}

	private Register requireRegister(String name) {
		Register register = currentProgram.getRegister(name);
		if (register == null) {
			throw new IllegalStateException("the language has no register or setting named " + name);
		}
		return register;
	}

	/** Setting the language a program already has disassembles every instruction again. */
	private void disassembleAgain(Language language, CompilerSpecID compiler) throws Exception {
		currentProgram.setLanguage(language, compiler, true, monitor);
	}
}
