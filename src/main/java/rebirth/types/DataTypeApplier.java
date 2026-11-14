package rebirth.types;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.Msg;
import rebirth.core.ClassModel;

import java.util.ArrayList;
import java.util.List;

/**
 * Applies recovered class data types to functions and renames virtual methods.
 * Ensures non-destructive behavior: never overwrites user-renamed symbols or user-defined types.
 */
public class DataTypeApplier {

    public static class ApplyResult {
        public int methodsRenamed = 0;
        public int methodsSkipped = 0;
        public int signaturesUpdated = 0;
        public int signaturesSkipped = 0;
        public final List<String> logs = new ArrayList<>();
    }

    public DataTypeApplier() {
    }

    /**
     * Applies the class structure to virtual methods, constructors, and destructors,
     * renaming methods and applying `this` pointers.
     */
    public ApplyResult applyToClass(Program program, ClassModel model, Structure classStruct) {
        ApplyResult result = new ApplyResult();
        if (program == null || model == null || classStruct == null) {
            return result;
        }

        SymbolTable symbolTable = program.getSymbolTable();
        FunctionManager fnManager = program.getFunctionManager();
        PointerDataType thisPtrType = new PointerDataType(classStruct, program.getDefaultPointerSize());

        // Get or create class namespace in symbol table
        Namespace classNamespace = resolveClassNamespace(program, model);

        // 1. Rename virtual methods and set 'this' parameter
        List<Address> vmethods = model.getVirtualMethods();
        for (int i = 0; i < vmethods.size(); i++) {
            Address methodAddr = vmethods.get(i);
            String suggestedName = "vmethod_" + i;

            renameMethod(program, methodAddr, suggestedName, classNamespace, result);
            applyThisParameter(program, methodAddr, thisPtrType, result);
        }

        // 2. Apply 'this' parameter to constructors
        for (int i = 0; i < model.getConstructors().size(); i++) {
            Address ctorAddr = model.getConstructors().get(i);
            String ctorName = model.getSimpleName(); // C++ ctor has same name as class
            if (model.getConstructors().size() > 1) {
                ctorName += "_" + i;
            }
            renameMethod(program, ctorAddr, ctorName, classNamespace, result);
            applyThisParameter(program, ctorAddr, thisPtrType, result);
        }

        // 3. Apply 'this' parameter to destructors
        for (int i = 0; i < model.getDestructors().size(); i++) {
            Address dtorAddr = model.getDestructors().get(i);
            String dtorName = "~" + model.getSimpleName();
            if (model.getDestructors().size() > 1) {
                dtorName += "_" + i;
            }
            renameMethod(program, dtorAddr, dtorName, classNamespace, result);
            applyThisParameter(program, dtorAddr, thisPtrType, result);
        }

        return result;
    }

    private Namespace resolveClassNamespace(Program program, ClassModel model) {
        SymbolTable st = program.getSymbolTable();
        String fullClassName = model.getDemangledName();
        try {
            Namespace parent = program.getGlobalNamespace();
            String[] segments = fullClassName.split("::");
            for (String seg : segments) {
                Namespace next = st.getNamespace(seg, parent);
                if (next == null) {
                    next = st.createNameSpace(parent, seg, SourceType.ANALYSIS);
                }
                parent = next;
            }
            return parent;
        } catch (Exception e) {
            return program.getGlobalNamespace();
        }
    }

    private void renameMethod(Program program, Address addr, String name, Namespace ns, ApplyResult result) {
        SymbolTable st = program.getSymbolTable();
        Symbol primary = st.getPrimarySymbol(addr);

        if (primary != null) {
            // Respect user-defined symbols
            if (primary.getSource() == SourceType.USER_DEFINED) {
                result.methodsSkipped++;
                result.logs.add("Skipped renaming user-defined symbol at " + addr + " (" + primary.getName() + ")");
                return;
            }
            try {
                primary.setNameAndNamespace(name, ns, SourceType.ANALYSIS);
                result.methodsRenamed++;
            } catch (Exception e) {
                result.methodsSkipped++;
            }
        } else {
            try {
                st.createLabel(addr, name, ns, SourceType.ANALYSIS);
                result.methodsRenamed++;
            } catch (Exception e) {
                result.methodsSkipped++;
            }
        }
    }

    private void applyThisParameter(Program program, Address addr, PointerDataType thisPtrType, ApplyResult result) {
        FunctionManager fnManager = program.getFunctionManager();
        Function fn = fnManager.getFunctionAt(addr);

        if (fn == null) {
            try {
                fn = program.getListing().createFunction(
                        null, addr, program.getAddressFactory().getAddressSet(addr, addr), SourceType.ANALYSIS);
            } catch (Exception e) {
                result.signaturesSkipped++;
                return;
            }
        }

        try {
            // Check if existing parameters are user-defined
            if (fn.getParameterCount() > 0) {
                var firstParam = fn.getParameter(0);
                if (firstParam.getSource() == SourceType.USER_DEFINED) {
                    result.signaturesSkipped++;
                    result.logs.add("Skipped modifying user-defined signature at " + addr);
                    return;
                }
            }

            ParameterImpl thisParam = new ParameterImpl("this", thisPtrType, program);
            List<ParameterImpl> params = new ArrayList<>();
            params.add(thisParam);

            // Retain any existing subsequent parameters
            for (int i = 1; i < fn.getParameterCount(); i++) {
                var p = fn.getParameter(i);
                params.add(new ParameterImpl(p.getName(), p.getDataType(), program));
            }

            fn.updateFunction(
                    "__thiscall",
                    fn.getReturn(),
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.ANALYSIS,
                    params.toArray(new ParameterImpl[0])
            );
            result.signaturesUpdated++;
        } catch (Exception e) {
            result.signaturesSkipped++;
        }
    }
}
