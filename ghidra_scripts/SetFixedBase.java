// Sets the addresses the fixed base registers hold (FP, R12, R11), so that operands relative to
// them are shown and resolved as absolute addresses. Instructions the program already has are
// decoded again with the new bases, which needs the program open with exclusive access and
// cannot be undone.
//
// Asks for the bases in a dialog, as items like "fp:80c000" or "r12:none" separated by spaces;
// "none" removes the base of a register, and an address alone belongs to FP. Without a user
// interface the script arguments are those items.
//
// When Ghidra upgrades a program to a new version of the language, the program loses its bases.
// The script then suggests the ones it had; without a user interface and without arguments it
// sets them.
//@category M32R
//@menupath Tools.M32R.Set Fixed Base Registers...
import java.util.EnumMap;
import java.util.Map;
import java.util.OptionalLong;

import ghidra.app.script.GhidraScript;
import m32r.program.BaseAssignments;
import m32r.program.BaseRegister;
import m32r.program.FixedBase;

public class SetFixedBase extends GhidraScript {

	private static final String TITLE = "Set Fixed Base Registers";
	private static final String PROMPT =
		"Bases, like \"fp:80c000 r12:" + BaseAssignments.NO_BASE + "\" (hexadecimal):";

	@Override
	public void run() throws Exception {
		if (!FixedBase.isSupported(currentProgram)) {
			popup("The language of this program cannot show base-relative operands as addresses.");
			return;
		}
		Map<BaseRegister, OptionalLong> changes = askChanges();
		if (currentProgram.getListing().getNumInstructions() == 0 && !removesAny(changes)) {
			FixedBase.setBeforeDisassembly(currentProgram, basesOf(changes));
		}
		else {
			FixedBase.change(currentProgram, changes, monitor);
		}
		println("Fixed base registers: " + BaseAssignments.format(FixedBase.get(currentProgram)));
	}

	private Map<BaseRegister, OptionalLong> askChanges() throws Exception {
		String suggestion = BaseAssignments.format(currentOrKeptBases());
		String answer = isRunningHeadless() ? argumentsOr(suggestion)
				: askString(TITLE, PROMPT, suggestion);
		return answer.trim().equalsIgnoreCase(BaseAssignments.NO_BASE)
				? new EnumMap<>(BaseRegister.class)
				: BaseAssignments.parse(answer);
	}

	/**
	 * The bases the program has. After Ghidra has decoded the program again for a new version
	 * of the language it has none, and the ones it had before are suggested.
	 */
	private Map<BaseRegister, Long> currentOrKeptBases() {
		Map<BaseRegister, Long> current = FixedBase.get(currentProgram);
		return current.isEmpty() ? FixedBase.getKeptAsRegisterValues(currentProgram) : current;
	}

	private String argumentsOr(String suggestion) {
		String[] arguments = getScriptArgs();
		return arguments.length > 0 ? String.join(" ", arguments) : suggestion;
	}

	private static boolean removesAny(Map<BaseRegister, OptionalLong> changes) {
		return changes.values().stream().anyMatch(OptionalLong::isEmpty);
	}

	private static Map<BaseRegister, Long> basesOf(Map<BaseRegister, OptionalLong> changes) {
		Map<BaseRegister, Long> bases = new EnumMap<>(BaseRegister.class);
		changes.forEach((register, base) -> bases.put(register, base.getAsLong()));
		return bases;
	}
}
