package rebirth.core;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Scans memory blocks for virtual method tables (vtables).
 * Finds contiguous sequences of pointers pointing to executable code,
 * taking pointer size and memory permissions into account.
 */
public class VtableFinder {

    public static class VtableCandidate {
        private final Address address;
        private final List<Address> methods;
        private final Address rttiPointer;
        private final long offsetToTop;

        public VtableCandidate(Address address, List<Address> methods, Address rttiPointer, long offsetToTop) {
            this.address = address;
            this.methods = methods;
            this.rttiPointer = rttiPointer;
            this.offsetToTop = offsetToTop;
        }

        public Address getAddress() {
            return address;
        }

        public List<Address> getMethods() {
            return Collections.unmodifiableList(methods);
        }

        public int getMethodCount() {
            return methods.size();
        }

        public Address getRttiPointer() {
            return rttiPointer;
        }

        public long getOffsetToTop() {
            return offsetToTop;
        }

        public boolean isPrimary() {
            return offsetToTop == 0;
        }

        @Override
        public String toString() {
            return String.format("VtableCandidate@%s [methods=%d, rtti=%s, offsetToTop=%d]",
                    address, methods.size(), rttiPointer, offsetToTop);
        }
    }

    private final int minMethods;

    public VtableFinder() {
        this(2);
    }

    public VtableFinder(int minMethods) {
        this.minMethods = Math.max(1, minMethods);
    }

    public List<VtableCandidate> findVtables(Program program) {
        List<VtableCandidate> candidates = new ArrayList<>();
        if (program == null) {
            return candidates;
        }

        Memory memory = program.getMemory();
        int ptrSize = program.getDefaultPointerSize();
        FunctionManager fnManager = program.getFunctionManager();

        for (MemoryBlock block : memory.getBlocks()) {
            // Focus on initialized, read-only or non-executable data blocks (.rdata, .rodata, etc.)
            if (!block.isInitialized() || block.isExecute()) {
                continue;
            }

            Address start = block.getStart();
            Address end = block.getEnd();
            Address current = start;

            // Ensure initial pointer alignment
            long offset = current.getOffset();
            if (offset % ptrSize != 0) {
                try {
                    current = current.add(ptrSize - (offset % ptrSize));
                } catch (AddressOutOfBoundsException e) {
                    continue;
                }
            }

            while (current.compareTo(end) < 0) {
                // Check if current slot is the start of a consecutive run of function pointers
                List<Address> run = readFunctionPointerRun(program, current, end, ptrSize, fnManager);
                if (run.size() >= minMethods) {
                    Address slot0 = current;
                    Address rttiPtr = null;
                    long offsetToTop = 0;

                    // Check metadata before slot0
                    try {
                        Address preSlot = slot0.subtract(ptrSize);
                        if (block.contains(preSlot)) {
                            rttiPtr = readPointer(memory, preSlot, ptrSize);
                        }
                    } catch (Exception ignored) {
                    }

                    // Check offset-to-top (Itanium ABI: 2 pointers before slot0)
                    try {
                        Address prePreSlot = slot0.subtract(2L * ptrSize);
                        if (block.contains(prePreSlot)) {
                            offsetToTop = readSignedOffset(memory, prePreSlot, ptrSize);
                        }
                    } catch (Exception ignored) {
                    }

                    candidates.add(new VtableCandidate(slot0, run, rttiPtr, offsetToTop));

                    // Advance pointer past the detected run
                    try {
                        current = slot0.add((long) run.size() * ptrSize);
                    } catch (AddressOutOfBoundsException e) {
                        break;
                    }
                } else {
                    try {
                        current = current.add(ptrSize);
                    } catch (AddressOutOfBoundsException e) {
                        break;
                    }
                }
            }
        }

        return candidates;
    }

    private List<Address> readFunctionPointerRun(Program program, Address start, Address blockEnd, int ptrSize, FunctionManager fnManager) {
        List<Address> methods = new ArrayList<>();
        Memory memory = program.getMemory();
        Address curr = start;

        while (curr.compareTo(blockEnd) <= 0) {
            Address target = readPointer(memory, curr, ptrSize);
            if (target == null || !isValidFunctionPointer(program, target, fnManager)) {
                break;
            }
            methods.add(target);
            try {
                curr = curr.add(ptrSize);
            } catch (AddressOutOfBoundsException e) {
                break;
            }
        }

        return methods;
    }

    private boolean isValidFunctionPointer(Program program, Address target, FunctionManager fnManager) {
        if (target == null) {
            return false;
        }

        // Target must reside in an executable, initialized memory block
        MemoryBlock targetBlock = program.getMemory().getBlock(target);
        if (targetBlock == null || !targetBlock.isExecute() || !targetBlock.isInitialized()) {
            return false;
        }

        // If target is an existing defined function, it's valid
        Function fn = fnManager.getFunctionAt(target);
        if (fn != null) {
            return true;
        }

        // If not already marked as a function, check if it's within instructions or valid code segment
        return program.getListing().getInstructionAt(target) != null
                || targetBlock.isExecute();
    }

    public static Address readPointer(Memory memory, Address addr, int ptrSize) {
        try {
            if (ptrSize == 8) {
                long val = memory.getLong(addr);
                if (val == 0) return null;
                return addr.getNewAddress(val);
            } else {
                int val = memory.getInt(addr);
                if (val == 0) return null;
                return addr.getNewAddress(val & 0xFFFFFFFFL);
            }
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return null;
        }
    }

    public static long readSignedOffset(Memory memory, Address addr, int ptrSize) {
        try {
            if (ptrSize == 8) {
                return memory.getLong(addr);
            } else {
                return memory.getInt(addr);
            }
        } catch (MemoryAccessException e) {
            return 0;
        }
    }
}
