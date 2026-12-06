// Renders an instruction as one comparable text line: address, bytes, disassembly and p-code.
import java.util.HashMap;
import java.util.Map;

import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

public final class PcodeText {

	public static final String COLUMN_SEPARATOR = "\t";
	private static final String OPERATION_SEPARATOR = "; ";

	private PcodeText() {
	}

	public static String describe(Instruction instruction) throws MemoryAccessException {
		return String.join(COLUMN_SEPARATOR, instruction.getAddress().toString(),
			toHex(instruction.getBytes()), instruction.toString(), describePcode(instruction));
	}

	public static String toHex(byte[] bytes) {
		StringBuilder hex = new StringBuilder();
		for (byte value : bytes) {
			hex.append(String.format("%02x", value & 0xff));
		}
		return hex.toString();
	}

	// Temporaries get names by order of first use, because their raw offsets depend on the build
	private static String describePcode(Instruction instruction) {
		Map<Long, String> temporaryNames = new HashMap<>();
		StringBuilder text = new StringBuilder();
		for (PcodeOp operation : instruction.getPcode()) {
			if (text.length() > 0) {
				text.append(OPERATION_SEPARATOR);
			}
			if (operation.getOutput() != null) {
				text.append(describeVarnode(operation.getOutput(), temporaryNames)).append(" = ");
			}
			text.append(operation.getMnemonic());
			for (Varnode input : operation.getInputs()) {
				text.append(' ').append(describeVarnode(input, temporaryNames));
			}
		}
		return text.toString();
	}

	private static String describeVarnode(Varnode varnode, Map<Long, String> temporaryNames) {
		if (varnode.isUnique()) {
			String name = temporaryNames.computeIfAbsent(varnode.getOffset(),
				offset -> "tmp" + temporaryNames.size());
			return name + ":" + varnode.getSize();
		}
		String space = varnode.getAddress().getAddressSpace().getName();
		return String.format("%s[%x]:%d", space, varnode.getOffset(), varnode.getSize());
	}
}
