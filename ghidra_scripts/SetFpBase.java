// Sets the address the FP register holds, so that FP-relative operands are shown and resolved as
// absolute addresses. Instructions the program already has are decoded again with the new base,
// which needs the program open with exclusive access and cannot be undone.
//
// Asks for the base in a dialog. Without a user interface the script argument is the base, in
// hexadecimal.
//@category M32R
//@menupath Tools.M32R.Set FP Base...
import java.util.OptionalLong;

import ghidra.app.script.GhidraScript;
import m32r.program.FpBase;

public class SetFpBase extends GhidraScript {

	private static final String TITLE = "Set FP Base";
	private static final int HEXADECIMAL = 16;

	@Override
	public void run() throws Exception {
		if (!FpBase.isSupported(currentProgram)) {
			popup("The language of this program cannot show FP-relative operands as addresses.");
			return;
		}
		long base = askBase();
		if (currentProgram.getListing().getNumInstructions() == 0) {
			FpBase.setBeforeDisassembly(currentProgram, base);
		}
		else {
			FpBase.change(currentProgram, base, monitor);
		}
		println(String.format("FP base set to 0x%08X", base));
	}

	private long askBase() throws Exception {
		OptionalLong current = FpBase.get(currentProgram);
		String suggestion = current.isPresent() ? Long.toHexString(current.getAsLong()) : "";
		String answer = askString(TITLE, "Address FP holds (hexadecimal):", suggestion);
		return Long.parseLong(withoutHexPrefix(answer), HEXADECIMAL);
	}

	private static String withoutHexPrefix(String text) {
		String trimmed = text.trim();
		return trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.substring(2) : trimmed;
	}
}
