package m32r.program;

import java.util.Optional;

/**
 * The registers a program can keep a fixed data base address in, with the names of the context
 * fields of the language that hold the base of each.
 */
public enum BaseRegister {

	R13("FP", "fp_base", "fp_base_valid", 13, "R13 / FP"),
	R12("R12", "r12_base", "r12_base_valid", 12, "R12"),
	R11("R11", "r11_base", "r11_base_valid", 11, "R11");

	private final String registerName;
	private final String baseField;
	private final String validField;
	private final int number;
	private final String displayName;

	BaseRegister(String registerName, String baseField, String validField, int number,
			String displayName) {
		this.registerName = registerName;
		this.baseField = baseField;
		this.validField = validField;
		this.number = number;
		this.displayName = displayName;
	}

	/** The name the language gives the register. */
	public String registerName() {
		return registerName;
	}

	/** The context field that holds the address the register has. */
	public String baseField() {
		return baseField;
	}

	/** The context field that tells whether the register is a fixed base. */
	public String validField() {
		return validField;
	}

	/** The number of the register in an instruction. */
	public int number() {
		return number;
	}

	/** The name shown to the user. */
	public String displayName() {
		return displayName;
	}

	/** Finds a register by one of its names: FP, R13, R12 or R11, in any case. */
	public static Optional<BaseRegister> named(String name) {
		for (BaseRegister register : values()) {
			if (register.name().equalsIgnoreCase(name) ||
				register.registerName.equalsIgnoreCase(name)) {
				return Optional.of(register);
			}
		}
		return Optional.empty();
	}
}
