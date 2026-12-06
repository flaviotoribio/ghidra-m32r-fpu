// Writes the special function register symbols of a processor spec from a Renesas SFR header
// (the "#pragma ADDRESS" files of the application notes REJ05B0672 and REJ05B0692).
// Only the part of the processor spec between the two marker comments is replaced.
// Run: java tools/GenPspec.java <SFR header> <processor spec>

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class GenPspec {

	private static final String BEGIN_MARKER = "<!-- BEGIN GENERATED SFR SYMBOLS -->";
	private static final String END_MARKER = "<!-- END GENERATED SFR SYMBOLS -->";
	private static final String SYMBOL_INDENT = "\t\t";

	/** "#pragma ADDRESS IVECT 0x00800000  /* (H) Interrupt Vector register" */
	private static final Pattern HEADER_LINE = Pattern.compile(
		"^#pragma\\s+ADDRESS\\s+(\\w+)\\s+0x([0-9A-Fa-f]+)\\s*/\\*\\s*\\(([BHW])\\)\\s*(.*?)\\s*\\*/");
	private static final Map<String, Integer> BYTES_BY_WIDTH_LETTER = Map.of("B", 1, "H", 2, "W", 4);

	private static final Pattern MEMORY_BLOCK = Pattern.compile(
		"<memory_block[^>]*start_address=\"0x([0-9A-Fa-f]+)\"[^>]*length=\"0x([0-9A-Fa-f]+)\"");

	private record Register(String name, long address, int size, String description) {

		long end() {
			return address + size;
		}

		boolean overlaps(Register other) {
			return address < other.end() && other.address < end();
		}
	}

	private record AddressRange(long start, long end) {

		boolean contains(Register register) {
			return register.address() >= start && register.end() <= end;
		}
	}

	public static void main(String[] arguments) throws IOException {
		if (arguments.length != 2) {
			System.err.println("usage: java tools/GenPspec.java <SFR header> <processor spec>");
			System.exit(1);
		}
		Path specFile = Path.of(arguments[1]);
		String spec = Files.readString(specFile, StandardCharsets.UTF_8);

		List<Register> registers = readHeader(Path.of(arguments[0]));
		List<Register> mapped = keepRegistersInMemoryBlocks(registers, readMemoryBlocks(spec));
		Files.writeString(specFile, replaceGeneratedPart(spec, formatSymbols(mapped)),
			StandardCharsets.UTF_8);
		System.out.printf("%s: %d registers written, %d outside the memory blocks left out%n",
			specFile.getFileName(), mapped.size(), registers.size() - mapped.size());
	}

	private static List<Register> readHeader(Path headerFile) throws IOException {
		List<Register> registers = new ArrayList<>();
		for (String line : Files.readAllLines(headerFile, StandardCharsets.ISO_8859_1)) {
			Matcher match = HEADER_LINE.matcher(line);
			if (match.find()) {
				registers.add(new Register(match.group(1), Long.parseLong(match.group(2), 16),
					BYTES_BY_WIDTH_LETTER.get(match.group(3)), match.group(4)));
			}
		}
		if (registers.isEmpty()) {
			throw new IOException("no \"#pragma ADDRESS\" line in " + headerFile);
		}
		return registers;
	}

	private static List<AddressRange> readMemoryBlocks(String spec) {
		List<AddressRange> blocks = new ArrayList<>();
		Matcher match = MEMORY_BLOCK.matcher(spec);
		while (match.find()) {
			long start = Long.parseLong(match.group(1), 16);
			blocks.add(new AddressRange(start, start + Long.parseLong(match.group(2), 16)));
		}
		return blocks;
	}

	private static List<Register> keepRegistersInMemoryBlocks(List<Register> registers,
			List<AddressRange> blocks) {
		return registers.stream()
			.filter(register -> blocks.stream().anyMatch(block -> block.contains(register)))
			.sorted(Comparator.comparingLong(Register::address)
				.thenComparing(Comparator.comparingInt(Register::size).reversed())
				.thenComparing(Register::name))
			.toList();
	}

	/**
	 * A header names some locations twice, as a wide register and as its parts. Only the first
	 * register that covers a location gets a size, so that one data item is defined there and
	 * the other names become labels on or inside it. Only the first name at an address gets a
	 * description, because Ghidra keeps one description per address.
	 */
	private static String formatSymbols(List<Register> registers) {
		List<Register> sized = new ArrayList<>();
		long lastDescribedAddress = -1;
		StringBuilder symbols = new StringBuilder();
		for (Register register : registers) {
			symbols.append(SYMBOL_INDENT)
				.append(String.format("<symbol name=\"%s\" address=\"0x%06X\"", register.name(),
					register.address()));
			if (sized.stream().noneMatch(register::overlaps)) {
				sized.add(register);
				symbols.append(String.format(" size=\"%d\"", register.size()));
			}
			if (register.address() != lastDescribedAddress) {
				lastDescribedAddress = register.address();
				symbols.append(String.format(" description=\"%s\"", escapeXml(register.description())));
			}
			symbols.append("/>\n");
		}
		return symbols.toString();
	}

	private static String escapeXml(String text) {
		return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
	}

	private static String replaceGeneratedPart(String spec, String symbols) throws IOException {
		int begin = spec.indexOf(BEGIN_MARKER);
		int end = spec.indexOf(END_MARKER);
		if (begin < 0 || end < begin) {
			throw new IOException("the processor spec lacks the markers " + BEGIN_MARKER + " and " + END_MARKER);
		}
		return spec.substring(0, begin + BEGIN_MARKER.length()) + "\n" + symbols + SYMBOL_INDENT +
			spec.substring(end);
	}
}
