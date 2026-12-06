// Tells the language which address the FP register holds, before the program is disassembled.
// Script argument: <base address in hex>. Does nothing for languages without that setting.
//@category M32R
import java.math.BigInteger;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.MemoryBlock;

public class SetFpBase extends GhidraScript {

	private static final String BASE_FIELD = "fp_base";
	private static final String VALID_FIELD = "fp_base_valid";

	@Override
	public void run() throws Exception {
		String[] arguments = getScriptArgs();
		if (arguments.length != 1) {
			throw new IllegalArgumentException("usage: SetFpBase.java <base address in hex>");
		}
		Register baseField = currentProgram.getRegister(BASE_FIELD);
		Register validField = currentProgram.getRegister(VALID_FIELD);
		if (baseField == null || validField == null) {
			println("SetFpBase: language has no " + BASE_FIELD + " setting, nothing to do");
			return;
		}
		setEverywhere(new RegisterValue(baseField, new BigInteger(arguments[0], 16)));
		setEverywhere(new RegisterValue(validField, BigInteger.ONE));
	}

	private void setEverywhere(RegisterValue value) throws Exception {
		ProgramContext context = currentProgram.getProgramContext();
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			context.setRegisterValue(block.getStart(), block.getEnd(), value);
		}
	}
}
