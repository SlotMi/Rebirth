package rebirth.core;

import ghidra.program.model.address.Address;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Represents a recovered C++ class, containing its recovered name,
 * virtual method tables, inheritance hierarchy, constructors, destructors,
 * and inferred struct fields.
 */
public class ClassModel {

    public static class BaseClassInfo {
        private final String name;
        private final int offset;
        private final boolean isVirtual;
        private final boolean isAmbiguous;

        public BaseClassInfo(String name, int offset, boolean isVirtual, boolean isAmbiguous) {
            this.name = name;
            this.offset = offset;
            this.isVirtual = isVirtual;
            this.isAmbiguous = isAmbiguous;
        }

        public String getName() {
            return name;
        }

        public int getOffset() {
            return offset;
        }

        public boolean isVirtual() {
            return isVirtual;
        }

        public boolean isAmbiguous() {
            return isAmbiguous;
        }

        @Override
        public String toString() {
            return String.format("%s (offset: 0x%X%s)", name, offset, isVirtual ? ", virtual" : "");
        }
    }

    public static class FieldInfo {
        private final int offset;
        private final int size;
        private final String typeName;
        private final String fieldName;
        private final double confidence;

        public FieldInfo(int offset, int size, String typeName, String fieldName, double confidence) {
            this.offset = offset;
            this.size = size;
            this.typeName = typeName;
            this.fieldName = fieldName;
            this.confidence = confidence;
        }

        public int getOffset() {
            return offset;
        }

        public int getSize() {
            return size;
        }

        public String getTypeName() {
            return typeName;
        }

        public String getFieldName() {
            return fieldName;
        }

        public double getConfidence() {
            return confidence;
        }

        @Override
        public String toString() {
            return String.format("+0x%04X: %s %s [%d bytes]", offset, typeName, fieldName, size);
        }
    }

    private String mangledName;
    private String demangledName;
    private String namespace = "";
    private String simpleName = "";
    private Address primaryVtableAddress;
    private final List<Address> vtableAddresses = new ArrayList<>();
    private final List<Address> virtualMethods = new ArrayList<>();
    private final List<BaseClassInfo> baseClasses = new ArrayList<>();
    private final List<FieldInfo> fields = new ArrayList<>();
    private final List<Address> constructors = new ArrayList<>();
    private final List<Address> destructors = new ArrayList<>();
    private String abi = "Unknown";
    private int estimatedSize = 0;
    private double confidence = 1.0;

    public ClassModel(String demangledName) {
        setDemangledName(demangledName);
    }

    public ClassModel(String mangledName, String demangledName) {
        this.mangledName = mangledName;
        setDemangledName(demangledName);
    }

    public String getMangledName() {
        return mangledName;
    }

    public void setMangledName(String mangledName) {
        this.mangledName = mangledName;
    }

    public String getDemangledName() {
        return demangledName;
    }

    public void setDemangledName(String demangledName) {
        this.demangledName = demangledName;
        if (demangledName != null) {
            int lastColon = demangledName.lastIndexOf("::");
            if (lastColon != -1) {
                this.namespace = demangledName.substring(0, lastColon);
                this.simpleName = demangledName.substring(lastColon + 2);
            } else {
                this.namespace = "";
                this.simpleName = demangledName;
            }
        }
    }

    public String getNamespace() {
        return namespace;
    }

    public String getSimpleName() {
        return simpleName;
    }

    public Address getPrimaryVtableAddress() {
        return primaryVtableAddress;
    }

    public void setPrimaryVtableAddress(Address primaryVtableAddress) {
        this.primaryVtableAddress = primaryVtableAddress;
        if (primaryVtableAddress != null && !vtableAddresses.contains(primaryVtableAddress)) {
            vtableAddresses.add(primaryVtableAddress);
        }
    }

    public List<Address> getVtableAddresses() {
        return Collections.unmodifiableList(vtableAddresses);
    }

    public void addVtableAddress(Address vtableAddr) {
        if (vtableAddr != null && !vtableAddresses.contains(vtableAddr)) {
            vtableAddresses.add(vtableAddr);
        }
    }

    public List<Address> getVirtualMethods() {
        return Collections.unmodifiableList(virtualMethods);
    }

    public void addVirtualMethod(Address methodAddr) {
        if (methodAddr != null && !virtualMethods.contains(methodAddr)) {
            virtualMethods.add(methodAddr);
        }
    }

    public void addVirtualMethods(List<Address> methods) {
        for (Address m : methods) {
            addVirtualMethod(m);
        }
    }

    public List<BaseClassInfo> getBaseClasses() {
        return Collections.unmodifiableList(baseClasses);
    }

    public void addBaseClass(BaseClassInfo baseClass) {
        if (baseClass != null) {
            baseClasses.add(baseClass);
        }
    }

    public List<FieldInfo> getFields() {
        return Collections.unmodifiableList(fields);
    }

    public void addField(FieldInfo field) {
        if (field != null) {
            fields.add(field);
            int fieldEnd = field.getOffset() + field.getSize();
            if (fieldEnd > estimatedSize) {
                estimatedSize = fieldEnd;
            }
        }
    }

    public List<Address> getConstructors() {
        return Collections.unmodifiableList(constructors);
    }

    public void addConstructor(Address ctorAddr) {
        if (ctorAddr != null && !constructors.contains(ctorAddr)) {
            constructors.add(ctorAddr);
        }
    }

    public List<Address> getDestructors() {
        return Collections.unmodifiableList(destructors);
    }

    public void addDestructor(Address dtorAddr) {
        if (dtorAddr != null && !destructors.contains(dtorAddr)) {
            destructors.add(dtorAddr);
        }
    }

    public String getAbi() {
        return abi;
    }

    public void setAbi(String abi) {
        this.abi = abi;
    }

    public int getEstimatedSize() {
        return estimatedSize;
    }

    public void setEstimatedSize(int estimatedSize) {
        this.estimatedSize = estimatedSize;
    }

    public double getConfidence() {
        return confidence;
    }

    public void setConfidence(double confidence) {
        this.confidence = confidence;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ClassModel that = (ClassModel) o;
        return Objects.equals(demangledName, that.demangledName);
    }

    @Override
    public int hashCode() {
        return Objects.hash(demangledName);
    }

    @Override
    public String toString() {
        return String.format("ClassModel[%s, ABI=%s, vtables=%d, bases=%d, methods=%d, fields=%d]",
                demangledName, abi, vtableAddresses.size(), baseClasses.size(), virtualMethods.size(), fields.size());
    }
}
