package rebirth.core;

import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemanglerUtil;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Symbol;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Parser for Itanium C++ ABI RTTI structures (used by GCC and Clang on Linux/ELF, macOS, etc.).
 * Inspects:
 *  - vtable[-1]: pointer to type_info
 *  - vtable[-2]: offset_to_top
 *  - abi::__class_type_info
 *  - abi::__si_class_type_info (single inheritance)
 *  - abi::__vmi_class_type_info (virtual and multiple inheritance)
 */
public class ItaniumRttiParser implements RttiParser {

    @Override
    public String getAbiName() {
        return "Itanium";
    }

    @Override
    public boolean canParse(Program program, Address vtableAddr) {
        if (program == null || vtableAddr == null) {
            return false;
        }

        int ptrSize = program.getDefaultPointerSize();
        Memory memory = program.getMemory();

        try {
            Address typeInfoPtrAddr = vtableAddr.subtract(ptrSize);
            Address typeInfoAddr = VtableFinder.readPointer(memory, typeInfoPtrAddr, ptrSize);
            if (typeInfoAddr == null) {
                return false;
            }

            // In Itanium ABI, type_info layout:
            // +0: vptr to __class_type_info vtable
            // +ptrSize: pointer to __name string
            Address namePtrAddr = typeInfoAddr.add(ptrSize);
            Address nameAddr = VtableFinder.readPointer(memory, namePtrAddr, ptrSize);
            if (nameAddr == null) {
                return false;
            }

            String mangledName = readNullTerminatedAscii(memory, nameAddr, 512);
            return isValidItaniumMangledName(mangledName);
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

        try {
            Address typeInfoPtrAddr = vtableAddr.subtract(ptrSize);
            Address typeInfoAddr = VtableFinder.readPointer(memory, typeInfoPtrAddr, ptrSize);
            if (typeInfoAddr == null) {
                return null;
            }

            // Read offset_to_top at vtable[-2]
            long offsetToTop = 0;
            try {
                Address offsetToTopAddr = vtableAddr.subtract(2L * ptrSize);
                offsetToTop = VtableFinder.readSignedOffset(memory, offsetToTopAddr, ptrSize);
            } catch (Exception ignored) {
            }

            // Read type_info vptr to determine typeinfo class type
            Address typeInfoVptr = VtableFinder.readPointer(memory, typeInfoAddr, ptrSize);
            Address namePtrAddr = typeInfoAddr.add(ptrSize);
            Address nameAddr = VtableFinder.readPointer(memory, namePtrAddr, ptrSize);
            if (nameAddr == null) {
                return null;
            }

            String mangledName = readNullTerminatedAscii(memory, nameAddr, 512);
            if (!isValidItaniumMangledName(mangledName)) {
                return null;
            }

            String demangledName = demangleItaniumName(program, mangledName);
            ClassModel model = new ClassModel(mangledName, demangledName);
            model.setAbi("Itanium");
            model.setPrimaryVtableAddress(vtableAddr);
            if (methods != null) {
                model.addVirtualMethods(methods);
            }

            // Identify typeinfo variant: __class_type_info, __si_class_type_info, or __vmi_class_type_info
            TypeInfoKind kind = detectTypeInfoKind(program, typeInfoVptr);

            if (kind == TypeInfoKind.SI_CLASS_TYPE_INFO) {
                // abi::__si_class_type_info
                // +2*ptrSize: __base_type pointer
                Address baseTypePtrAddr = typeInfoAddr.add(2L * ptrSize);
                Address baseTypeAddr = VtableFinder.readPointer(memory, baseTypePtrAddr, ptrSize);
                if (baseTypeAddr != null) {
                    BaseClassParsed base = parseBaseTypeInfo(program, baseTypeAddr, 0, false);
                    if (base != null) {
                        model.addBaseClass(new ClassModel.BaseClassInfo(base.demangledName, base.offset, false, false));
                    }
                }
            } else if (kind == TypeInfoKind.VMI_CLASS_TYPE_INFO) {
                // abi::__vmi_class_type_info
                // +2*ptrSize: unsigned int __flags
                // +2*ptrSize + 4: unsigned int __base_count
                // +3*ptrSize (or aligned): array of __base_class_type_info
                Address flagsAddr = typeInfoAddr.add(2L * ptrSize);
                int flags = memory.getInt(flagsAddr);
                int baseCount = memory.getInt(flagsAddr.add(4));

                if (baseCount > 0 && baseCount < 64) {
                    // In 64-bit, each __base_class_type_info is 16 bytes:
                    // pointer __base_type (8 bytes)
                    // long __offset_flags (8 bytes)
                    int baseInfoSize = 2 * ptrSize;
                    Address baseInfoStart = typeInfoAddr.add(ptrSize == 8 ? 24 : 12);

                    for (int i = 0; i < baseCount; i++) {
                        Address currBaseInfo = baseInfoStart.add((long) i * baseInfoSize);
                        Address baseTypeAddr = VtableFinder.readPointer(memory, currBaseInfo, ptrSize);
                        long offsetFlags = VtableFinder.readSignedOffset(memory, currBaseInfo.add(ptrSize), ptrSize);

                        boolean isVirtual = (offsetFlags & 0x1) != 0;
                        int offset = (int) (offsetFlags >> 8);

                        if (baseTypeAddr != null) {
                            BaseClassParsed base = parseBaseTypeInfo(program, baseTypeAddr, offset, isVirtual);
                            if (base != null) {
                                model.addBaseClass(new ClassModel.BaseClassInfo(base.demangledName, offset, isVirtual, false));
                            }
                        }
                    }
                }
            }

            return model;
        } catch (Exception e) {
            return null;
        }
    }

    private enum TypeInfoKind {
        CLASS_TYPE_INFO,
        SI_CLASS_TYPE_INFO,
        VMI_CLASS_TYPE_INFO,
        UNKNOWN
    }

    private TypeInfoKind detectTypeInfoKind(Program program, Address typeInfoVptr) {
        if (typeInfoVptr == null || program == null) {
            return TypeInfoKind.UNKNOWN;
        }

        // Try resolving symbol at typeInfoVptr
        Symbol sym = program.getSymbolTable().getPrimarySymbol(typeInfoVptr);
        if (sym != null) {
            String name = sym.getName();
            if (name.contains("si_class_type_info") || name.contains("20__si_class_type_info")) {
                return TypeInfoKind.SI_CLASS_TYPE_INFO;
            }
            if (name.contains("vmi_class_type_info") || name.contains("21__vmi_class_type_info")) {
                return TypeInfoKind.VMI_CLASS_TYPE_INFO;
            }
            if (name.contains("class_type_info") || name.contains("17__class_type_info")) {
                return TypeInfoKind.CLASS_TYPE_INFO;
            }
        }

        // If stripped and symbol table doesn't have names, heuristic by memory content or fallback
        return TypeInfoKind.UNKNOWN;
    }

    private static class BaseClassParsed {
        final String mangledName;
        final String demangledName;
        final int offset;
        final boolean isVirtual;

        BaseClassParsed(String mangledName, String demangledName, int offset, boolean isVirtual) {
            this.mangledName = mangledName;
            this.demangledName = demangledName;
            this.offset = offset;
            this.isVirtual = isVirtual;
        }
    }

    private BaseClassParsed parseBaseTypeInfo(Program program, Address baseTypeInfoAddr, int offset, boolean isVirtual) {
        Memory memory = program.getMemory();
        int ptrSize = program.getDefaultPointerSize();

        try {
            Address namePtrAddr = baseTypeInfoAddr.add(ptrSize);
            Address nameAddr = VtableFinder.readPointer(memory, namePtrAddr, ptrSize);
            if (nameAddr != null) {
                String mangled = readNullTerminatedAscii(memory, nameAddr, 512);
                if (mangled != null) {
                    String demangled = demangleItaniumName(program, mangled);
                    return new BaseClassParsed(mangled, demangled, offset, isVirtual);
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    public static boolean isValidItaniumMangledName(String name) {
        if (name == null || name.isEmpty()) return false;
        char first = name.charAt(0);
        // Itanium mangled types start with a length digit (e.g. '7' for '7Derived') or 'N' for nested (e.g. 'N3Foo3BarE')
        return Character.isDigit(first) || first == 'N' || first == 'S';
    }

    public static String demangleItaniumName(Program program, String mangled) {
        if (mangled == null || mangled.isEmpty()) return "Unknown";

        // Try Ghidra demangler first with prefix "_ZTI" or "_Z"
        try {
            if (program != null) {
                DemangledObject obj = DemanglerUtil.demangle(program, "_ZTI" + mangled);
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

        // Custom Itanium demangler fallback
        return parseItaniumMangledFallback(mangled);
    }

    public static String parseItaniumMangledFallback(String s) {
        if (s == null || s.isEmpty()) return "Unknown";

        if (s.startsWith("N") && s.endsWith("E")) {
            // Nested name: N<len><name><len><name>...E
            List<String> tokens = new ArrayList<>();
            int idx = 1;
            int end = s.length() - 1;
            while (idx < end) {
                if (s.startsWith("St", idx)) {
                    tokens.add("std");
                    idx += 2;
                    continue;
                }
                if (!Character.isDigit(s.charAt(idx))) {
                    break;
                }
                int lenStart = idx;
                while (idx < end && Character.isDigit(s.charAt(idx))) {
                    idx++;
                }
                int len = Integer.parseInt(s.substring(lenStart, idx));
                if (idx + len <= end) {
                    tokens.add(s.substring(idx, idx + len));
                    idx += len;
                } else {
                    break;
                }
            }
            if (!tokens.isEmpty()) {
                return String.join("::", tokens);
            }
        } else if (Character.isDigit(s.charAt(0))) {
            // Simple name: <len><name>
            int idx = 0;
            while (idx < s.length() && Character.isDigit(s.charAt(idx))) {
                idx++;
            }
            int len = Integer.parseInt(s.substring(0, idx));
            if (idx + len <= s.length()) {
                return s.substring(idx, idx + len);
            }
        }

        return s;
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
}
