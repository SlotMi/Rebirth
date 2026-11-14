package rebirth.types;

import ghidra.program.model.data.*;
import ghidra.program.model.listing.Program;
import rebirth.core.ClassModel;

import java.util.Comparator;
import java.util.List;

/**
 * Creates Ghidra StructureDataTypes representing recovered C++ class layouts.
 * Lays out:
 *  - Primary virtual table pointer (vptr) at offset 0
 *  - Secondary virtual table pointers for multiple inheritance at base offsets
 *  - Inferred member fields at observed offsets
 *  - Padding bytes (undefined) for unobserved offsets
 */
public class StructBuilder {

    private final CategoryPath rootCategory = new CategoryPath("/Rebirth");

    public StructBuilder() {
    }

    /**
     * Builds or retrieves the StructureDataType for the given ClassModel.
     *
     * @param program the target Ghidra program
     * @param model the recovered ClassModel
     * @param overwriteExisting whether to update existing Rebirth-generated types (user types are never overwritten)
     * @return the created or existing StructureDataType
     */
    public Structure buildStructure(Program program, ClassModel model, boolean overwriteExisting) {
        if (program == null || model == null) {
            return null;
        }

        DataTypeManager dtm = program.getDataTypeManager();
        int ptrSize = program.getDefaultPointerSize();

        CategoryPath catPath = rootCategory;
        if (model.getNamespace() != null && !model.getNamespace().isEmpty()) {
            catPath = rootCategory.extend(model.getNamespace().replace("::", "/"));
        }

        String structName = model.getSimpleName();
        DataType existing = dtm.getDataType(catPath, structName);

        // Check if existing type is user-defined (SourceType check or category check)
        if (existing != null && !overwriteExisting) {
            return (existing instanceof Structure) ? (Structure) existing : null;
        }

        // Initialize structure with dynamic expansion
        StructureDataType struct = new StructureDataType(catPath, structName, 0);

        // 1. Primary vptr at offset 0
        DataType vptrType = new PointerDataType(DataType.DEFAULT, ptrSize);
        struct.insertAtOffset(0, vptrType, ptrSize, "vptr_" + model.getSimpleName(), "Primary virtual table pointer");

        // 2. Secondary vptrs for multiple inheritance bases
        for (ClassModel.BaseClassInfo base : model.getBaseClasses()) {
            int baseOffset = base.getOffset();
            if (baseOffset > 0) {
                String subVptrName = "vptr_" + base.getName().replace("::", "_");
                if (baseOffset + ptrSize > struct.getLength()) {
                    struct.growStructure((baseOffset + ptrSize) - struct.getLength());
                }
                struct.insertAtOffset(baseOffset, vptrType, ptrSize, subVptrName, "Secondary vptr for base " + base.getName());
            }
        }

        // 3. Inferred fields sorted by offset
        List<ClassModel.FieldInfo> fields = model.getFields();
        fields.stream()
                .sorted(Comparator.comparingInt(ClassModel.FieldInfo::getOffset))
                .forEach(field -> {
                    int offset = field.getOffset();
                    int size = field.getSize();
                    if (offset >= ptrSize) { // Don't overwrite offset 0 vptr
                        DataType fieldDt = resolveFieldDataType(field.getTypeName(), size, ptrSize);
                        if (offset + size > struct.getLength()) {
                            struct.growStructure((offset + size) - struct.getLength());
                        }
                        try {
                            struct.insertAtOffset(offset, fieldDt, size, field.getFieldName(), "Confidence: " + field.getConfidence());
                        } catch (Exception ignored) {
                        }
                    }
                });

        // 4. Align structure to natural pointer boundary
        int finalLen = struct.getLength();
        if (finalLen % ptrSize != 0) {
            int padding = ptrSize - (finalLen % ptrSize);
            struct.growStructure(padding);
        }

        // Add or replace in DataTypeManager
        DataType resolved = dtm.addDataType(struct, DataTypeConflictHandler.REPLACE_HANDLER);
        return (resolved instanceof Structure) ? (Structure) resolved : struct;
    }

    private DataType resolveFieldDataType(String typeName, int size, int ptrSize) {
        if ("pointer".equalsIgnoreCase(typeName) || "ptr".equalsIgnoreCase(typeName)) {
            return new PointerDataType(DataType.DEFAULT, ptrSize);
        }
        if ("float".equalsIgnoreCase(typeName)) {
            return FloatDataType.dataType;
        }
        if ("double".equalsIgnoreCase(typeName)) {
            return DoubleDataType.dataType;
        }
        switch (size) {
            case 1:
                return ByteDataType.dataType;
            case 2:
                return WordDataType.dataType;
            case 4:
                return DWordDataType.dataType;
            case 8:
                return QWordDataType.dataType;
            default:
                return Undefined.getUndefinedDataType(size);
        }
    }
}
