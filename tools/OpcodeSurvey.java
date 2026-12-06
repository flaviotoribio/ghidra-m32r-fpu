// Counts which instructions occur in harness results and classifies the words that failed to decode.
// Run: java tools/OpcodeSurvey.java local/harness/out/<set>/<profile>

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

public class OpcodeSurvey {

	/** Every mnemonic of the M32R-FPU Software Manual, chapter 3. */
	private static final List<String> MANUAL_MNEMONICS = List.of(
		"ADD", "ADD3", "ADDI", "ADDV", "ADDV3", "ADDX", "AND", "AND3", "BC", "BCLR", "BEQ", "BEQZ",
		"BGEZ", "BGTZ", "BL", "BLEZ", "BLTZ", "BNC", "BNE", "BNEZ", "BRA", "BSET", "BTST", "CLRPSW",
		"CMP", "CMPI", "CMPU", "CMPUI", "DIV", "DIVU", "FADD", "FCMP", "FCMPE", "FDIV", "FMADD",
		"FMSUB", "FMUL", "FSUB", "FTOI", "FTOS", "ITOF", "JL", "JMP", "LD", "LD24", "LDB", "LDH",
		"LDI", "LDUB", "LDUH", "LOCK", "MACHI", "MACLO", "MACWHI", "MACWLO", "MUL", "MULHI", "MULLO",
		"MULWHI", "MULWLO", "MV", "MVFACHI", "MVFACLO", "MVFACMI", "MVFC", "MVTACHI", "MVTACLO",
		"MVTC", "NEG", "NOP", "NOT", "OR", "OR3", "RAC", "RACH", "REM", "REMU", "RTE", "SETH",
		"SETPSW", "SLL", "SLL3", "SLLI", "SRA", "SRA3", "SRAI", "SRL", "SRL3", "SRLI", "ST", "STB",
		"STH", "SUB", "SUBV", "SUBX", "TRAP", "UNLOCK", "UTOF", "XOR", "XOR3");

	/** Display aliases a disassembler may print for a manual instruction. */
	private static final Map<String, String> ALIASES = Map.of("PUSH", "ST", "POP", "LD", "RET", "JMP");

	/** An instruction encoding as a mask and value over the first 16 or 32 bits. */
	private record Encoding(String mnemonic, int bits, long mask, long value) {

		boolean matches(long word32) {
			long candidate = bits == 16 ? word32 >>> 16 : word32;
			return (candidate & mask) == value;
		}
	}

	/** Encodings of the accumulator and FPU instructions, from the manual's encoding fields. */
	private static final List<Encoding> ACCUMULATOR_AND_FPU_ENCODINGS = List.of(
		new Encoding("MULHI", 16, 0xF0F0, 0x3000),
		new Encoding("MULLO", 16, 0xF0F0, 0x3010),
		new Encoding("MULWHI", 16, 0xF0F0, 0x3020),
		new Encoding("MULWLO", 16, 0xF0F0, 0x3030),
		new Encoding("MACHI", 16, 0xF0F0, 0x3040),
		new Encoding("MACLO", 16, 0xF0F0, 0x3050),
		new Encoding("MACWHI", 16, 0xF0F0, 0x3060),
		new Encoding("MACWLO", 16, 0xF0F0, 0x3070),
		new Encoding("MVTACHI", 16, 0xF0FF, 0x5070),
		new Encoding("MVTACLO", 16, 0xF0FF, 0x5071),
		new Encoding("MVFACHI", 16, 0xF0FF, 0x50F0),
		new Encoding("MVFACLO", 16, 0xF0FF, 0x50F1),
		new Encoding("MVFACMI", 16, 0xF0FF, 0x50F2),
		new Encoding("RACH", 16, 0xFFFF, 0x5080),
		new Encoding("RAC", 16, 0xFFFF, 0x5090),
		new Encoding("FMADD", 32, 0xF0F0F0FFL, 0xD0003000L),
		new Encoding("FMSUB", 32, 0xF0F0F0FFL, 0xD0003040L),
		new Encoding("FCMPE", 32, 0xF0F0F0FFL, 0xD00000D0L),
		new Encoding("FTOS", 32, 0xF0FFF0FFL, 0xD00040C0L));

	private record DecodeError(String rom, String address, long word, String reason) {
	}

	private final List<String> roms = new ArrayList<>();
	private final Map<String, Map<String, Integer>> countsByMnemonic = new TreeMap<>();
	private final List<DecodeError> decodeErrors = new ArrayList<>();

	public static void main(String[] arguments) throws IOException {
		if (arguments.length != 1) {
			System.err.println("usage: java tools/OpcodeSurvey.java <results directory>");
			System.exit(1);
		}
		OpcodeSurvey survey = new OpcodeSurvey();
		survey.readResults(Path.of(arguments[0]));
		survey.printMnemonicCounts();
		survey.printUnseenManualMnemonics();
		survey.printDecodeErrors();
	}

	private void readResults(Path resultsDirectory) throws IOException {
		try (Stream<Path> romDirectories = Files.list(resultsDirectory)) {
			for (Path romDirectory : romDirectories.filter(Files::isDirectory).sorted().toList()) {
				String rom = romDirectory.getFileName().toString();
				roms.add(rom);
				readDisassembly(rom, romDirectory.resolve("disasm.txt"));
				readDecodeErrors(rom, romDirectory.resolve("errors.txt"));
			}
		}
	}

	private void readDisassembly(String rom, Path disassemblyFile) throws IOException {
		for (String line : Files.readAllLines(disassemblyFile)) {
			String[] columns = line.trim().split("\\s+", 4);
			if (columns.length < 3) {
				continue;
			}
			String mnemonic = ALIASES.getOrDefault(columns[2], columns[2]);
			countsByMnemonic.computeIfAbsent(mnemonic, key -> new TreeMap<>()).merge(rom, 1, Integer::sum);
		}
	}

	private void readDecodeErrors(String rom, Path errorsFile) throws IOException {
		if (!Files.exists(errorsFile)) {
			return;
		}
		for (String line : Files.readAllLines(errorsFile)) {
			String[] columns = line.trim().split("\\s+", 3);
			if (columns.length < 3 || columns[1].contains("?")) {
				continue;
			}
			decodeErrors.add(new DecodeError(rom, columns[0], Long.parseLong(columns[1], 16), columns[2]));
		}
	}

	private void printMnemonicCounts() {
		System.out.println("## Instruction counts");
		System.out.printf("%-10s", "mnemonic");
		roms.forEach(rom -> System.out.printf(" %22s", rom));
		System.out.println();
		countsByMnemonic.forEach((mnemonic, counts) -> {
			String marker = MANUAL_MNEMONICS.contains(mnemonic) ? "" : " (not a manual mnemonic)";
			System.out.printf("%-10s", mnemonic);
			roms.forEach(rom -> System.out.printf(" %22d", counts.getOrDefault(rom, 0)));
			System.out.println(marker);
		});
	}

	private void printUnseenManualMnemonics() {
		TreeSet<String> unseen = new TreeSet<>(MANUAL_MNEMONICS);
		unseen.removeAll(countsByMnemonic.keySet());
		System.out.println();
		System.out.println("## Manual instructions that never occur (" + unseen.size() + ")");
		System.out.println(String.join(" ", unseen));
	}

	private void printDecodeErrors() {
		System.out.println();
		System.out.println("## Words that failed to decode (" + decodeErrors.size() + ")");
		for (DecodeError error : decodeErrors) {
			System.out.printf("%-22s %s  %08x  %-8s %s%n", error.rom(), error.address(), error.word(),
				candidateMnemonic(error.word()), error.reason());
		}
	}

	private static String candidateMnemonic(long word) {
		return ACCUMULATOR_AND_FPU_ENCODINGS.stream()
			.filter(encoding -> encoding.matches(word))
			.map(Encoding::mnemonic)
			.findFirst()
			.orElse("-");
	}
}
