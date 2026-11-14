package rebirth.analysis;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import rebirth.core.ClassModel;

import java.util.*;

/**
 * Infers struct fields from access patterns on the `this` pointer across class methods,
 * utilizing Ghidra's high-level P-code representation from the decompiler.
 */
public class FieldInferencer {

    public static class RawAccess {
        public final int offset;
        public final int size;
        public final String kind; // "int", "float", "double", "pointer", "bytes"

        public RawAccess(int offset, int size, String kind) {
            this.offset = offset;
            this.size = size;
            this.kind = kind;
        }
    }

    private final int timeoutSeconds;

    public FieldInferencer() {
        this(15);
    }

    public FieldInferencer(int timeoutSeconds) {
        this.timeoutSeconds = timeoutSeconds;
    }

    /**
     * Infers fields for the given class by decompiling its methods and inspecting P-code.
     */
    public List<ClassModel.FieldInfo> inferFields(Program program, ClassModel model, TaskMonitor monitor) {
        List<ClassModel.FieldInfo> inferred = new ArrayList<>();
        if (program == null || model == null) {
            return inferred;
        }

        int ptrSize = program.getDefaultPointerSize();
        FunctionManager fnManager = program.getFunctionManager();

        Set<Address> methodsToAnalyze = new LinkedHashSet<>();
        methodsToAnalyze.addAll(model.getVirtualMethods());
        methodsToAnalyze.addAll(model.getConstructors());
        methodsToAnalyze.addAll(model.getDestructors());

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(program);

        Map<Integer, List<RawAccess>> accessesByOffset = new TreeMap<>();

        try {
            for (Address methodAddr : methodsToAnalyze) {
                if (monitor != null && monitor.isCancelled()) {
                    break;
                }

                Function fn = fnManager.getFunctionAt(methodAddr);
                if (fn == null) {
                    continue;
                }

                DecompileResults results = decompiler.decompileFunction(fn, timeoutSeconds, monitor);
                if (results == null || !results.decompileCompleted()) {
                    continue;
                }

                HighFunction highFn = results.getHighFunction();
                if (highFn == null) {
                    continue;
                }

                collectThisAccesses(highFn, ptrSize, accessesByOffset);
            }
        } finally {
            decompiler.dispose();
        }

        // Merge raw accesses and build resolved FieldInfo list
        inferred = resolveFieldLayout(accessesByOffset, ptrSize);
        for (ClassModel.FieldInfo field : inferred) {
            model.addField(field);
        }

        return inferred;
    }

    private void collectThisAccesses(HighFunction highFn, int ptrSize, Map<Integer, List<RawAccess>> accesses) {
        Iterator<PcodeOpAST> ops = highFn.getPcodeOps();
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            int opcode = op.getOpcode();

            // Check PTRSUB (base + offset) and INT_ADD
            if (opcode == PcodeOp.PTRSUB || opcode == PcodeOp.INT_ADD) {
                Varnode base = op.getInput(0);
                Varnode offsetVn = op.getInput(1);

                if (offsetVn != null && offsetVn.isConstant()) {
                    int offset = (int) offsetVn.getOffset();
                    if (offset >= ptrSize && offset < 0x10000) { // Reasonable struct bounds
                        Varnode output = op.getOutput();
                        if (output != null) {
                            inspectDerivedUsages(output, offset, accesses);
                        }
                    }
                }
            } else if (opcode == PcodeOp.LOAD) {
                // Direct load from base
                Varnode addrVn = op.getInput(1);
                Varnode outVn = op.getOutput();
                if (outVn != null && addrVn != null && isThisPointer(addrVn)) {
                    int size = outVn.getSize();
                    recordAccess(accesses, 0, size, guessType(op, size));
                }
            } else if (opcode == PcodeOp.STORE) {
                // Direct store to base
                Varnode addrVn = op.getInput(1);
                Varnode valVn = op.getInput(2);
                if (valVn != null && addrVn != null && isThisPointer(addrVn)) {
                    int size = valVn.getSize();
                    recordAccess(accesses, 0, size, guessType(op, size));
                }
            }
        }
    }

    private void inspectDerivedUsages(Varnode ptrVn, int offset, Map<Integer, List<RawAccess>> accesses) {
        Iterator<PcodeOp> descendants = ptrVn.getDescendants();
        while (descendants.hasNext()) {
            PcodeOp desc = descendants.next();
            int opc = desc.getOpcode();

            if (opc == PcodeOp.LOAD) {
                Varnode out = desc.getOutput();
                int size = out != null ? out.getSize() : 4;
                recordAccess(accesses, offset, size, guessType(desc, size));
            } else if (opc == PcodeOp.STORE) {
                Varnode val = desc.getInput(2);
                int size = val != null ? val.getSize() : 4;
                recordAccess(accesses, offset, size, guessType(desc, size));
            }
        }
    }

    private boolean isThisPointer(Varnode vn) {
        if (vn == null) return false;
        // Parameter 0 in thiscall / System V AMD64 ABI
        return vn.isInput();
    }

    private String guessType(PcodeOp op, int size) {
        int opcode = op.getOpcode();
        if (opcode == PcodeOp.FLOAT_ADD || opcode == PcodeOp.FLOAT_MULT || opcode == PcodeOp.FLOAT_DIV) {
            return size == 4 ? "float" : "double";
        }
        if (size == 8) {
            return "pointer";
        }
        if (size == 4) {
            return "int";
        }
        if (size == 2) {
            return "short";
        }
        if (size == 1) {
            return "byte";
        }
        return "bytes";
    }

    private void recordAccess(Map<Integer, List<RawAccess>> accesses, int offset, int size, String kind) {
        accesses.computeIfAbsent(offset, k -> new ArrayList<>()).add(new RawAccess(offset, size, kind));
    }

    private List<ClassModel.FieldInfo> resolveFieldLayout(Map<Integer, List<RawAccess>> accessesByOffset, int ptrSize) {
        List<ClassModel.FieldInfo> fields = new ArrayList<>();
        int currentOccupiedEnd = ptrSize; // offset 0..ptrSize reserved for primary vptr

        for (Map.Entry<Integer, List<RawAccess>> entry : accessesByOffset.entrySet()) {
            int offset = entry.getKey();
            if (offset < currentOccupiedEnd) {
                continue; // Skip overlapping with existing fields or vtable pointer
            }

            List<RawAccess> rawList = entry.getValue();
            // Determine representative size and type
            int chosenSize = rawList.stream().mapToInt(a -> a.size).max().orElse(4);
            String chosenType = rawList.stream()
                    .map(a -> a.kind)
                    .filter(k -> !"bytes".equals(k))
                    .findFirst()
                    .orElse("undefined" + chosenSize);

            String fieldName = String.format("field_0x%04X", offset);
            double confidence = Math.min(1.0, 0.6 + 0.1 * rawList.size());

            fields.add(new ClassModel.FieldInfo(offset, chosenSize, chosenType, fieldName, confidence));
            currentOccupiedEnd = offset + chosenSize;
        }

        return fields;
    }
}
