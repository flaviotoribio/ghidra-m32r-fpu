package m32r.program;

import ghidra.program.model.listing.Program;

/** Tells the languages of this module from other languages of the same processor. */
public final class ModuleLanguage {

	private static final String MARKER_PROPERTY = "m32rModuleLanguage";

	private ModuleLanguage() {
	}

	/**
	 * True if the program uses a language of this module. The analyzers rely on how these
	 * languages decode instructions, so they leave programs of other M32R modules alone.
	 */
	public static boolean isUsedBy(Program program) {
		return program.getLanguage().hasProperty(MARKER_PROPERTY);
	}
}
