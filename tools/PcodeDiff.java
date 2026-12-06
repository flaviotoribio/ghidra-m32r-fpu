// Compares two instruction dumps (pcode.txt) of the same ROMs, instruction by instruction, and
// groups the differences by mnemonic and by kind.
// Run: java tools/PcodeDiff.java <reference results directory> <candidate results directory>

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

public class PcodeDiff {

	private static final String COLUMN_SEPARATOR = "\t";
	private static final String INSTRUCTION_FILE = "pcode.txt";
	private static final int EXAMPLES_PER_GROUP = 1;

	private enum Kind {
		NOT_DECODED, LENGTH, TEXT, PCODE
	}

	private record InstructionLine(String address, String bytes, String text, String pcode) {

		static InstructionLine parse(String line) {
			String[] columns = line.split(COLUMN_SEPARATOR, -1);
			if (columns.length < 4) {
				return new InstructionLine(columns[0], "", "", "");
			}
			return new InstructionLine(columns[0], columns[1], columns[2], columns[3]);
		}

		boolean decoded() {
			return !bytes.isEmpty();
		}

		String mnemonic() {
			return text.split(" ", 2)[0];
		}
	}

	private record Group(String mnemonic, Kind kind) implements Comparable<Group> {

		@Override
		public int compareTo(Group other) {
			int byKind = kind.compareTo(other.kind);
			return byKind != 0 ? byKind : mnemonic.compareTo(other.mnemonic);
		}
	}

	private static final class GroupStatistics {
		int count;
		String example;
	}

	private final Map<Group, GroupStatistics> differences = new TreeMap<>();
	private long comparedCount;
	private long identicalCount;

	public static void main(String[] arguments) throws IOException {
		if (arguments.length != 2) {
			System.err.println(
				"usage: java tools/PcodeDiff.java <reference results directory> <candidate results directory>");
			System.exit(1);
		}
		PcodeDiff diff = new PcodeDiff();
		diff.compareResults(Path.of(arguments[0]), Path.of(arguments[1]));
		diff.printReport();
	}

	private void compareResults(Path referenceResults, Path candidateResults) throws IOException {
		try (Stream<Path> romDirectories = Files.list(referenceResults)) {
			for (Path referenceRom : romDirectories.filter(Files::isDirectory).sorted().toList()) {
				String rom = referenceRom.getFileName().toString();
				Path referenceFile = referenceRom.resolve(INSTRUCTION_FILE);
				Path candidateFile = candidateResults.resolve(rom).resolve(INSTRUCTION_FILE);
				if (Files.exists(referenceFile) && Files.exists(candidateFile)) {
					compareRom(rom, referenceFile, candidateFile);
				}
			}
		}
	}

	private void compareRom(String rom, Path referenceFile, Path candidateFile) throws IOException {
		List<String> referenceLines = Files.readAllLines(referenceFile);
		List<String> candidateLines = Files.readAllLines(candidateFile);
		if (referenceLines.size() != candidateLines.size()) {
			throw new IOException(rom + ": the two files list different instructions");
		}
		for (int index = 0; index < referenceLines.size(); index++) {
			compareInstruction(rom, InstructionLine.parse(referenceLines.get(index)),
				InstructionLine.parse(candidateLines.get(index)));
		}
	}

	private void compareInstruction(String rom, InstructionLine reference, InstructionLine candidate) {
		comparedCount++;
		Kind kind = classify(reference, candidate);
		if (kind == null) {
			identicalCount++;
			return;
		}
		GroupStatistics statistics = differences.computeIfAbsent(
			new Group(reference.mnemonic(), kind), group -> new GroupStatistics());
		statistics.count++;
		if (statistics.count <= EXAMPLES_PER_GROUP) {
			statistics.example = describeExample(rom, kind, reference, candidate);
		}
	}

	private static Kind classify(InstructionLine reference, InstructionLine candidate) {
		if (!candidate.decoded()) {
			return Kind.NOT_DECODED;
		}
		if (!reference.bytes().equals(candidate.bytes())) {
			return Kind.LENGTH;
		}
		if (!reference.text().equals(candidate.text())) {
			return Kind.TEXT;
		}
		if (!reference.pcode().equals(candidate.pcode())) {
			return Kind.PCODE;
		}
		return null;
	}

	private static String describeExample(String rom, Kind kind, InstructionLine reference,
			InstructionLine candidate) {
		String location = rom + " " + reference.address() + " " + reference.bytes();
		return switch (kind) {
			case NOT_DECODED -> location + "  " + reference.text();
			case LENGTH -> location + "  " + reference.text() + "  ->  " + candidate.bytes() + " " + candidate.text();
			case TEXT -> location + "  " + reference.text() + "  ->  " + candidate.text();
			case PCODE -> location + "  " + reference.text() + "\n      reference: " + reference.pcode() +
				"\n      candidate: " + candidate.pcode();
		};
	}

	private void printReport() {
		System.out.printf("compared %d instructions, %d identical, %d different%n", comparedCount,
			identicalCount, comparedCount - identicalCount);
		Kind currentKind = null;
		for (Map.Entry<Group, GroupStatistics> entry : differences.entrySet()) {
			Group group = entry.getKey();
			if (group.kind() != currentKind) {
				currentKind = group.kind();
				System.out.println();
				System.out.println("## " + currentKind);
			}
			System.out.printf("%-10s %7d   %s%n", group.mnemonic(), entry.getValue().count,
				entry.getValue().example);
		}
	}
}
