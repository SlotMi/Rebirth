# Architecture of Rebirth

## 1. Overview and High-Level Pipeline

Rebirth is an automated analysis extension for Ghidra designed to reconstruct C++ object-oriented structures from stripped binaries. When binaries are compiled without debugging information (DWARF/PDB), virtual function calls, object memory layouts, and class relationships are flattened into untyped pointer offsets and indirect calls.

Rebirth traverses initialized binary data to locate virtual method tables and runtime type metadata, reconstructing class abstractions and applying them directly into Ghidra's DataTypeManager and SymbolTable.

```
+-------------------------------------------------------------+
|                     Stripped Binary                         |
+-------------------------------------------------------------+
                               |
                               v
                     [ 1. VtableFinder ]
         Scans read-only sections for runs of code pointers
                               |
                               v
                     [ 2. RTTI Parsing ]
           MSVC (COL, TypeDesc) / Itanium (__class_type_info)
                               |
                               v
                  [ 3. HierarchyBuilder ]
       Resolves inheritance DAGs, topological ordering & offsets
                               |
           +-------------------+-------------------+
           |                                       |
           v                                       v
[ 4. ConstructorDetector ]               [ 5. FieldInferencer ]
  Identifies stores to [this+0]            Analyzes high P-code
           |                                       |
           +-------------------+-------------------+
                               |
                               v
                    [ 6. StructBuilder ]
           Builds StructureDataType in DataTypeManager
                               |
                               v
                   [ 7. DataTypeApplier ]
          Renames virtual methods & sets `this` pointer
                               |
                               v
                 [ 8. Exporters (DOT/JSON) ]
```

---

## 2. Component Design

### 2.1 Vtable Discovery (`rebirth.core.VtableFinder`)
Virtual function tables are stored as contiguous arrays of function pointers in initialized non-executable data sections (such as `.rdata` on Windows PE or `.rodata` on Linux ELF).
The finder evaluates candidate addresses under the following constraints:
- **Alignment:** Aligned to the architecture pointer size (8 bytes for 64-bit, 4 bytes for 32-bit).
- **Run Length:** Contains at least $N$ consecutive pointers (configurable, default 2) pointing into initialized executable segments.
- **Metadata Slot:** Reads the pointer preceding the table (`vtable[-1]`) to check for runtime type identification records.

### 2.2 MSVC RTTI Parser (`rebirth.core.MsvcRttiParser`)
Microsoft Visual C++ generates RTTI data structures referenced at `vtable[-1]`:
1. **RTTICompleteObjectLocator:** In 64-bit PE binaries, pointers within this structure are 32-bit Relative Virtual Addresses (RVAs) relative to the image base. Validation checks whether `image_base + pSelf == locator_address`.
2. **TypeDescriptor:** Contains the mangled name string beginning with `.?AV` (classes) or `.?AU` (structs).
3. **ClassHierarchyDescriptor & BaseClassArray:** Describes base classes, including virtual bases and memory displacement offsets (`mdisp`).

### 2.3 Itanium C++ ABI Parser (`rebirth.core.ItaniumRttiParser`)
Compilers following the Itanium ABI (GCC, Clang) structure tables as follows:
- `vtable[-2]`: `offset_to_top` representing the displacement from the current sub-vtable to the complete object.
- `vtable[-1]`: Pointer to `type_info`.
- Type metadata subclasses:
  - `abi::__class_type_info`: Standalone class without base classes.
  - `abi::__si_class_type_info`: Single public non-virtual base class.
  - `abi::__vmi_class_type_info`: Multiple or virtual inheritance with an array of `__base_class_type_info` entries.

### 2.4 Class Modeling & Hierarchy (`rebirth.core.HierarchyBuilder`)
Maintains a directed graph of all discovered classes. Secondary vtables from multiple inheritance are consolidated under their primary class model. The builder computes topological sort order so that base classes are processed prior to derived classes.

### 2.5 Constructor and Destructor Identification (`rebirth.analysis.ConstructorDetector`)
Functions referencing the primary vtable are analyzed:
- A store of the vtable address to `[this + 0]` indicates object initialization or destruction.
- Functions residing in virtual method tables are flagged as virtual destructors.
- Functions invoking heap release primitives (such as `free` or `operator delete`) are identified as deleting destructors.
- Functions calling base initialization prior to installing the derived vtable are classified as constructors.

### 2.6 Field Inference via High P-Code (`rebirth.analysis.FieldInferencer`)
Utilizes Ghidra's decompiler engine to recover member variable accesses:
- Tracks the primary object reference (`this` parameter).
- Extracts pointer offsets from `PTRSUB` and `INT_ADD` operations.
- Inspects memory read and write operations (`LOAD` and `STORE`) to deduce field sizes and primitive data categories (pointer, integer, floating point).
- Merges observed accesses to build consistent struct member definitions without overwriting existing symbols.

### 2.7 Structure Generation & Application (`rebirth.types`)
- `StructBuilder`: Assembles a `StructureDataType` with `vptr` at offset 0, secondary vtable pointers at base displacements, and member variables.
- `DataTypeApplier`: Renames virtual methods to `ClassName::vmethod_N` and updates function parameter signatures to `ClassName* this`.
