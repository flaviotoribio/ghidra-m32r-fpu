package m32r.program;

import java.util.EnumMap;
import java.util.Map;
import java.util.OptionalLong;
import java.util.StringJoiner;

/**
 * The text form of fixed base registers and their addresses, as scripts take and show it:
 * items like {@code fp:80c000} or {@code r12:none}, separated by spaces. An address alone
 * belongs to FP.
 */
public final class BaseAssignments {

	public static final String NO_BASE = "none";

	private static final String ITEM_SEPARATOR = "\\s+";
	private static final char REGISTER_SEPARATOR = ':';
	private static final String HEXADECIMAL_PREFIX = "0x";
	private static final int HEXADECIMAL = 16;

	private BaseAssignments() {
	}

	/**
	 * Reads the text form. A register with "none" maps to an empty value.
	 *
	 * @throws IllegalArgumentException if an item names no base register or holds no address
	 */
	public static Map<BaseRegister, OptionalLong> parse(String text) {
		Map<BaseRegister, OptionalLong> assignments = new EnumMap<>(BaseRegister.class);
		for (String item : text.trim().split(ITEM_SEPARATOR)) {
			if (!item.isEmpty()) {
				assignments.put(registerOf(item), parseAddress(addressOf(item)));
			}
		}
		return assignments;
	}

	/** Writes the text form of the registers that have a base, or "none" if no register has. */
	public static String format(Map<BaseRegister, Long> bases) {
		if (bases.isEmpty()) {
			return NO_BASE;
		}
		StringJoiner items = new StringJoiner(" ");
		bases.forEach((register, base) -> items.add(
			register.registerName().toLowerCase() + REGISTER_SEPARATOR + Long.toHexString(base)));
		return items.toString();
	}

	/**
	 * Reads one address in hexadecimal, with or without the 0x prefix. "none" gives an empty
	 * value.
	 */
	public static OptionalLong parseAddress(String text) {
		String digits = text.trim();
		if (digits.equalsIgnoreCase(NO_BASE)) {
			return OptionalLong.empty();
		}
		if (digits.regionMatches(true, 0, HEXADECIMAL_PREFIX, 0, HEXADECIMAL_PREFIX.length())) {
			digits = digits.substring(HEXADECIMAL_PREFIX.length());
		}
		try {
			return OptionalLong.of(Long.parseUnsignedLong(digits, HEXADECIMAL));
		}
		catch (NumberFormatException notHexadecimal) {
			throw new IllegalArgumentException("not a hexadecimal address: " + text);
		}
	}

	private static BaseRegister registerOf(String item) {
		int separator = item.indexOf(REGISTER_SEPARATOR);
		if (separator < 0) {
			return BaseRegister.R13;
		}
		String name = item.substring(0, separator);
		return BaseRegister.named(name)
				.orElseThrow(() -> new IllegalArgumentException("not a base register: " + name));
	}

	private static String addressOf(String item) {
		return item.substring(item.indexOf(REGISTER_SEPARATOR) + 1);
	}
}
