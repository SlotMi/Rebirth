package rebirth.core;

import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemanglerUtil;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Parser for Microsoft Visual C++ (MSVC) RTTI structures.
 * Supports x86-64 (RVA-based) and x86 (absolute pointer-based) binaries.
 * Parses:
 *  - RTTICompleteObjectLocator (COL)
 *  - TypeDescriptor (type_info)
 *  - RTTIClassHierarchyDescriptor (CHD)
 *  - RTTIBaseClassArray (BCA)
 *  - RTTIBaseClassDescriptor (BCD)
 */
public class MsvcRttiParser implements RttiParser {

    @Override
    public String getAbiName() {
        return "MSVC";
    }

    @Override
    public boolean canParse(Program program, Address vtableAddr) {
        if (program == null || vtableAddr == null) {
            return false;
        }

        int ptrSize = program.getDefaultPointerSize();
        try {
            Address colPtrAddr = vtableAddr.subtract(ptrSize);
            Address colAddr = VtableFinder.readPointer(program.getMemory(), colPtrAddr, ptrSize);
            if (colAddr == null) {
                return false;
            }
            return isValidCompleteObjectLocator(program, colAddr);
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public ClassModel parse(Program program, Address vtableAddr, List<Address> methods) {
        if (program == null || vtableAddr == null) {
            return null;
        }

        int ptrSize = program.getDefaultPointerSize();
        Memory memory = program.getMemory();
        Address imageBase = program.getImageBase();

        try {
            Address colPtrAddr = vtableAddr.subtract(ptrSize);
            Address colAddr = VtableFinder.readPointer(memory, colPtrAddr, ptrSize);
            if (colAddr == null || !isValidCompleteObjectLocator(program, colAddr)) {
                return null;
            }

            int signature = memory.getInt(colAddr);
            boolean isRelative = (signature == 1 && ptrSize == 8);
            int vtableOffsetInCompleteClass = memory.getInt(colAddr.add(4));
            int cdOffset = memory.getInt(colAddr.add(8));

            Address typeDescAddr;
            Address classHierDescAddr;

            if (isRelative) {
                long typeDescRva = memory.getInt(colAddr.add(12)) & 0xFFFFFFFFL;
                long classHierDescRva = memory.getInt(colAddr.add(16)) & 0xFFFFFFFFL;
                typeDescAddr = imageBase.add(typeDescRva);
                classHierDescAddr = imageBase.add(classHierDescRva);
            } else {
                long typeDescPtr = readPtrValue(memory, colAddr.add(12), ptrSize);
                long classHierDescPtr = readPtrValue(memory, colAddr.add(12 + ptrSize), ptrSize);
                typeDescAddr = colAddr.getNewAddress(typeDescPtr);
                classHierDescAddr = colAddr.getNewAddress(classHierDescPtr);
            }

            // Parse TypeDescriptor for primary class name
            TypeDescriptorInfo typeInfo = parseTypeDescriptor(program, typeDescAddr);
            if (typeInfo == null || typeInfo.mangledName == null) {
                return null;
            }

            String demangledName = demangleMsvcName(program, typeInfo.mangledName);
            ClassModel model = new ClassModel(typeInfo.mangledName, demangledName);
            model.setAbi("MSVC");
            model.setPrimaryVtableAddress(vtableAddr);
            if (methods != null) {
                model.addVirtualMethods(methods);
            }

            // Parse ClassHierarchyDescriptor & BaseClassArray
            parseClassHierarchy(program, classHierDescAddr, isRelative, imageBase, model);

            return model;
        } catch (Exception e) {
            return null;
        }
    }

    private boolean isValidCompleteObjectLocator(Program program, Address colAddr) {
        Memory memory = program.getMemory();
        int ptrSize = program.getDefaultPointerSize();
        Address imageBase = program.getImageBase();

        try {
            int signature = memory.getInt(colAddr);
            if (signature == 1 && ptrSize == 8) {
                // In 64-bit MSVC RTTI, pSelf is at offset 20 (or 0x14)
                long pSelfRva = memory.getInt(colAddr.add(20)) & 0xFFFFFFFFL;
                Address selfAddr = imageBase.add(pSelfRva);
                return colAddr.equals(selfAddr);
            } else if (signature == 0) {
                // In 32-bit MSVC RTTI, signature is 0
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static class TypeDescriptorInfo {
        final String mangledName;

        TypeDescriptorInfo(String mangledName) {
            this.mangledName = mangledName;
        }
    }

    private TypeDescriptorInfo parseTypeDescriptor(Program program, Address typeDescAddr) {
        Memory memory = program.getMemory();
        int ptrSize = program.getDefaultPointerSize();

        try {
            // TypeDescriptor layout:
            // +0: pVFTable (pointer)
            // +ptrSize: spare (pointer)
            // +2*ptrSize: char name[] null-terminated
            Address nameAddr = typeDescAddr.add(2L * ptrSize);
            String mangledName = readNullTerminatedAscii(memory, nameAddr, 512);
            if (mangledName != null && mangledName.startsWith(".?A")) {
                return new TypeDescriptorInfo(mangledName);
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private void parseClassHierarchy(Program program, Address classHierAddr, boolean isRelative, Address imageBase, ClassModel model) {
        Memory memory = program.getMemory();
        int ptrSize = program.getDefaultPointerSize();

        try {
            int signature = memory.getInt(classHierAddr);
            int attributes = memory.getInt(classHierAddr.add(4));
            int numBaseClasses = memory.getInt(classHierAddr.add(8));

            if (numBaseClasses <= 0 || numBaseClasses > 256) {
                return;
            }

            Address baseClassArrayAddr;
            if (isRelative) {
                long bcaRva = memory.getInt(classHierAddr.add(12)) & 0xFFFFFFFFL;
                baseClassArrayAddr = imageBase.add(bcaRva);
            } else {
                long bcaPtr = readPtrValue(memory, classHierAddr.add(12), ptrSize);
                baseClassArrayAddr = classHierAddr.getNewAddress(bcaPtr);
            }

            // Iterate over BaseClassArray
            // Note: index 0 is always the class itself. Base classes start from index 1.
            for (int i = 1; i < numBaseClasses; i++) {
                Address bcdAddr;
                if (isRelative) {
                    long bcdRva = memory.getInt(baseClassArrayAddr.add((long) i * 4)) & 0xFFFFFFFFL;
                    bcdAddr = imageBase.add(bcdRva);
                } else {
                    long bcdPtr = readPtrValue(memory, baseClassArrayAddr.add((long) i * ptrSize), ptrSize);
                    bcdAddr = baseClassArrayAddr.getNewAddress(bcdPtr);
                }

                // Parse BaseClassDescriptor
                Address baseTypeDescAddr;
                if (isRelative) {
                    long baseTdRva = memory.getInt(bcdAddr) & 0xFFFFFFFFL;
                    baseTypeDescAddr = imageBase.add(baseTdRva);
                } else {
                    long baseTdPtr = readPtrValue(memory, bcdAddr, ptrSize);
                    baseTypeDescAddr = bcdAddr.getNewAddress(baseTdPtr);
                }

                TypeDescriptorInfo baseTd = parseTypeDescriptor(program, baseTypeDescAddr);
                if (baseTd != null && baseTd.mangledName != null) {
                    String baseDemangled = demangleMsvcName(program, baseTd.mangledName);

                    // PMD structure inside BCD:
                    // offset 8: mdisp (int32)
                    // offset 12: pdisp (int32)
                    // offset 16: vdisp (int32)
                    // offset 20: attributes (int32) - bit 1 is virtual base
                    int mdisp = memory.getInt(bcdAddr.add(8));
                    int bcdAttrs = memory.getInt(bcdAddr.add(20));
                    boolean isVirtual = (bcdAttrs & 0x01) != 0 || (attributes & 0x02) != 0;
                    boolean isAmbiguous = (bcdAttrs & 0x02) != 0;

                    model.addBaseClass(new ClassModel.BaseClassInfo(baseDemangled, mdisp, isVirtual, isAmbiguous));
                }
            }
        } catch (Exception ignored) {
        }
    }

    public static String demangleMsvcName(Program program, String mangled) {
        if (mangled == null) return "Unknown";

        // Attempt Ghidra's native demangler first
        try {
            if (program != null) {
                // If mangled name starts with ".?AV", convert to "?AV..."
                String toDemangle = mangled;
                if (toDemangle.startsWith(".")) {
                    toDemangle = toDemangle.substring(1);
                }
                DemangledObject obj = DemanglerUtil.demangle(toDemangle);
                if (obj != null && obj.getName() != null) {
                    String demangled = obj.getName();
                    String ns = obj.getNamespace() != null ? obj.getNamespace().getName() : null;
                    if (ns != null && !ns.isEmpty()) {
                        return ns + "::" + demangled;
                    }
                    return demangled;
                }
            }
        } catch (Exception ignored) {
        }

        // Clean custom demangler fallback for MSVC type descriptors
        // e.g. ".?AVMyClass@MyNamespace@@" -> "MyNamespace::MyClass"
        return parseMsvcMangledFallback(mangled);
    }

    public static String parseMsvcMangledFallback(String mangled) {
        if (mangled == null) return "Unknown";

        String s = mangled;
        if (s.startsWith(".")) {
            s = s.substring(1);
        }
        if (s.startsWith("?AV") || s.startsWith("?AU")) {
            s = s.substring(3);
        }

        if (s.endsWith("@@")) {
            s = s.substring(0, s.length() - 2);
        } else if (s.endsWith("@")) {
            s = s.substring(0, s.length() - 1);
        }

        // Handle template marker ?$Name@Args@Namespace
        if (s.startsWith("?$")) {
            int firstAt = s.indexOf('@');
            if (firstAt != -1) {
                String templateName = s.substring(2, firstAt);
                int lastAt = s.lastIndexOf('@');
                if (lastAt > firstAt && lastAt + 1 < s.length()) {
                    String ns = s.substring(lastAt + 1);
                    if (!ns.isEmpty()) {
                        return ns + "::" + templateName;
                    }
                }
                return templateName;
            }
        }

        // Split by @ to obtain hierarchy (innermost name is first, enclosing namespaces follow)
        String[] parts = s.split("@");
        List<String> validParts = new ArrayList<>();
        for (String p : parts) {
            if (!p.isEmpty()) {
                // Clean template markers if present
                if (p.startsWith("?$")) {
                    p = p.substring(2);
                }
                validParts.add(p);
            }
        }

        if (validParts.isEmpty()) {
            return mangled;
        }

        // Reverse parts: MSVC orders from inner to outer namespace
        Collections.reverse(validParts);
        return String.join("::", validParts);
    }

    private static String readNullTerminatedAscii(Memory memory, Address addr, int maxLen) {
        try {
            byte[] buf = new byte[maxLen];
            int read = memory.getBytes(addr, buf);
            int len = 0;
            while (len < read && buf[len] != 0) {
                len++;
            }
            if (len == 0) return null;
            return new String(buf, 0, len, StandardCharsets.US_ASCII);
        } catch (MemoryAccessException e) {
            return null;
        }
    }

    private static long readPtrValue(Memory memory, Address addr, int ptrSize) throws MemoryAccessException {
        return ptrSize == 8 ? memory.getLong(addr) : (memory.getInt(addr) & 0xFFFFFFFFL);
    }
}
