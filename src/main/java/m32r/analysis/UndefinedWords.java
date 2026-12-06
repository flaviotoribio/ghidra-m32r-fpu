package m32r.analysis;

import java.util.LinkedHashMap;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The 32-bit words of the program image that are neither code nor data yet. */
final class UndefinedWords {

	static final int WORD_SIZE = 4;

	private UndefinedWords() {
	}

	/** Returns the value of every undefined word that lies at a word boundary, by address. */
	static Map<Address, Integer> read(Program program, TaskMonitor monitor)
			throws CancelledException {
		Memory memory = program.getMemory();
		AddressSetView undefined =
			program.getListing().getUndefinedRanges(programImage(memory), true, monitor);

		Map<Address, Integer> valueByAddress = new LinkedHashMap<>();
		for (AddressRange range : undefined) {
			monitor.checkCancelled();
			long first = roundUpToWord(range.getMinAddress().getOffset());
			long last = range.getMaxAddress().getOffset() - (WORD_SIZE - 1);
			for (long offset = first; offset <= last; offset += WORD_SIZE) {
				Address address = range.getMinAddress().getNewAddress(offset);
				try {
					valueByAddress.put(address, memory.getInt(address));
				}
				catch (MemoryAccessException unreadable) {
					// Not part of the image after all.
				}
			}
		}
		return valueByAddress;
	}

	private static AddressSet programImage(Memory memory) {
		AddressSet image = new AddressSet();
		for (MemoryBlock block : memory.getBlocks()) {
			if (block.isInitialized() && !block.isVolatile() && !block.isOverlay()) {
				image.add(block.getStart(), block.getEnd());
			}
		}
		return image;
	}

	private static long roundUpToWord(long offset) {
		return (offset + WORD_SIZE - 1) & -WORD_SIZE;
	}
}
