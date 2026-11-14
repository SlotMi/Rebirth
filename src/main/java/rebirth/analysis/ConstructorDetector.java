package rebirth.analysis;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import rebirth.core.ClassModel;

import java.util.*;

/**
 * Detects constructors and destructors by identifying functions that store
 * a class's vtable address into an object's memory (typically [this + 0]).
 * Distinguishes constructors vs destructors using call sequence patterns,
 * presence in vtables (virtual destructors), and deallocation calls.
 */
public class ConstructorDetector {

    public enum FunctionRole {
        CONSTRUCTOR,
        DESTRUCTOR,
        OTHER
    }

    public static class DetectionResult {
        public final Address functionAddress;
        public final FunctionRole role;
        public final double confidence;
        public final String rationale;

        public DetectionResult(Address functionAddress, FunctionRole role, double confidence, String rationale) {
            this.functionAddress = functionAddress;
            this.role = role;
            this.confidence = confidence;
            this.rationale = rationale;
        }
    }

    public ConstructorDetector() {
    }

    /**
     * Analyzes candidate functions that reference the class's vtables and classifies them.
     */
    public List<DetectionResult> analyzeClass(Program program, ClassModel model) {
        List<DetectionResult> results = new ArrayList<>();
        if (program == null || model == null || model.getPrimaryVtableAddress() == null) {
            return results;
        }

        Address vtableAddr = model.getPrimaryVtableAddress();
        Set<Function> candidateFunctions = findReferencingFunctions(program, vtableAddr);

        for (Function fn : candidateFunctions) {
            DetectionResult res = classifyFunction(program, fn, model);
            if (res.role == FunctionRole.CONSTRUCTOR) {
                model.addConstructor(fn.getEntryPoint());
                results.add(res);
            } else if (res.role == FunctionRole.DESTRUCTOR) {
                model.addDestructor(fn.getEntryPoint());
                results.add(res);
            }
        }

        return results;
    }

    private Set<Function> findReferencingFunctions(Program program, Address vtableAddr) {
        Set<Function> functions = new HashSet<>();
        ReferenceIterator refIter = program.getReferenceManager().getReferencesTo(vtableAddr);
        FunctionManager fnManager = program.getFunctionManager();

        while (refIter.hasNext()) {
            Reference ref = refIter.next();
            Address fromAddr = ref.getFromAddress();
            Function fn = fnManager.getFunctionContaining(fromAddr);
            if (fn != null) {
                functions.add(fn);
            }
        }

        return functions;
    }

    private DetectionResult classifyFunction(Program program, Function fn, ClassModel model) {
        Address entry = fn.getEntryPoint();
        boolean isVirtualMethod = model.getVirtualMethods().contains(entry);

        // Rule 1: Constructors cannot be virtual in C++
        if (isVirtualMethod) {
            return new DetectionResult(
                    entry,
                    FunctionRole.DESTRUCTOR,
                    0.95,
                    "Virtual method referencing class vtable -> virtual destructor"
            );
        }

        // Rule 2: Check instruction flow for stores and sub-calls
        Listing listing = program.getListing();
        InstructionIterator instructions = listing.getInstructions(fn.getBody(), true);

        boolean hasVtableStore = false;
        boolean callsOtherFunctionsBeforeStore = false;
        boolean callsOtherFunctionsAfterStore = false;
        boolean hasDeleteOrFreeCall = false;

        while (instructions.hasNext()) {
            Instruction instr = instructions.next();
            String mnemonic = instr.getMnemonicString().toLowerCase();

            // Check if instruction loads/stores the vtable
            for (Reference ref : instr.getReferencesFrom()) {
                if (ref.getToAddress().equals(model.getPrimaryVtableAddress())) {
                    hasVtableStore = true;
                }
            }

            if (mnemonic.startsWith("call")) {
                Reference[] refs = instr.getReferencesFrom();
                for (Reference r : refs) {
                    if (r.getReferenceType().isCall()) {
                        String targetName = getTargetName(program, r.getToAddress());
                        if (targetName.contains("delete") || targetName.contains("free")) {
                            hasDeleteOrFreeCall = true;
                        }
                    }
                }
                if (!hasVtableStore) {
                    callsOtherFunctionsBeforeStore = true;
                } else {
                    callsOtherFunctionsAfterStore = true;
                }
            }
        }

        if (hasDeleteOrFreeCall) {
            return new DetectionResult(
                    entry,
                    FunctionRole.DESTRUCTOR,
                    0.90,
                    "Stores vtable and calls memory deallocation (delete/free) -> deleting destructor"
            );
        }

        if (callsOtherFunctionsBeforeStore && !callsOtherFunctionsAfterStore) {
            // Base constructor invoked before derived vtable is installed
            return new DetectionResult(
                    entry,
                    FunctionRole.CONSTRUCTOR,
                    0.85,
                    "Calls base constructor prior to writing derived vtable"
            );
        }

        if (callsOtherFunctionsAfterStore && !callsOtherFunctionsBeforeStore) {
            // Destructor writes vtable, executes cleanup, then calls base destructors
            return new DetectionResult(
                    entry,
                    FunctionRole.DESTRUCTOR,
                    0.80,
                    "Writes vtable and then calls base destructors"
            );
        }

        // Default heuristic: non-virtual function initializing vtable is most commonly a constructor
        return new DetectionResult(
                entry,
                FunctionRole.CONSTRUCTOR,
                0.70,
                "Non-virtual function storing class vtable"
        );
    }

    private String getTargetName(Program program, Address target) {
        if (target == null) return "";
        Function fn = program.getFunctionManager().getFunctionAt(target);
        if (fn != null) {
            return fn.getName().toLowerCase();
        }
        var sym = program.getSymbolTable().getPrimarySymbol(target);
        return sym != null ? sym.getName().toLowerCase() : "";
    }
}
