// Decodes, with the language of the current program, every instruction listed in a reference
// pcode.txt and writes the result in the same format. The program itself is not changed.
// Script arguments: <reference pcode.txt> <output directory>
//@category M32R
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;

public class ReplayInstructions extends GhidraScript {

	private static final String UNDECODED_MARKER = "<not decoded>";

	@Override
	public void run() throws Exception {
		String[] arguments = getScriptArgs();
		if (arguments.length != 2) {
			throw new IllegalArgumentException(
				"usage: ReplayInstructions.java <reference pcode.txt> <output directory>");
		}
		File outputDirectory = new File(arguments[1]);
		outputDirectory.mkdirs();

		PseudoDisassembler disassembler = new PseudoDisassembler(currentProgram);
		File outputFile = new File(outputDirectory, "pcode.txt");
		try (PrintWriter out = new PrintWriter(outputFile, StandardCharsets.UTF_8)) {
			for (String referenceLine : Files.readAllLines(Path.of(arguments[0]))) {
				String address = referenceLine.split(PcodeText.COLUMN_SEPARATOR, 2)[0];
				out.println(decode(disassembler, toAddr(address), address));
			}
		}
	}

	private String decode(PseudoDisassembler disassembler, Address address, String addressText) {
		try {
			PseudoInstruction instruction = disassembler.disassemble(address);
			if (instruction != null) {
				return PcodeText.describe(instruction);
			}
		}
		catch (Exception undecodable) {
			// Reported as a marker line so the comparison shows it
		}
		return addressText + PcodeText.COLUMN_SEPARATOR + UNDECODED_MARKER;
	}
}
