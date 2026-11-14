# Rebirth

> Exhume C++ classes from stripped binaries

Rebirth is an open-source Ghidra extension that recovers C++ classes, inheritance hierarchies, virtual method tables, and struct layouts from stripped x86-64 binaries.

---

## Why This Exists

When C++ binaries are compiled in release mode with symbols stripped, the decompiler output becomes challenging to read. Member functions revert to generic names like `FUN_140001020(longlong param_1)`, and member variables appear as raw pointer offsets like `*(int *)(param_1 + 0x18)`.

Compilers retain Runtime Type Information (RTTI) and virtual method tables to support `dynamic_cast`, `typeid`, and virtual dispatch. Rebirth traverses these binary structures to reconstruct classes, base relationships, and struct layouts, automatically updating Ghidra's DataTypeManager and SymbolTable so the decompiler emits readable `this->field` syntax.

---

## Decompiler Comparison

### Before Analysis (Default Ghidra Decompiler)
```c
undefined8 FUN_1400015a0(longlong param_1, int param_2) {
    int iVar1;
    undefined4 *puVar2;
    
    iVar1 = (*(code **)(*(longlong *)param_1 + 0x10))(param_1);
    puVar2 = (undefined4 *)(param_1 + 0x18);
    *puVar2 = (float)iVar1 * *(float *)(param_1 + 0x20);
    return 0;
}
```

### After Rebirth Analysis
```c
undefined8 Sample::Derived::computeExtra(Sample::Derived *this, int param_2) {
    int iVar1;
    
    iVar1 = (this->vptr_Derived)->calculate((Sample::Base *)this);
    this->field_0x0018 = (float)iVar1 * this->m_ratio;
    return 0;
}
```

---

## Key Features

- **Automated Vtable Discovery:** Scans initialized read-only data blocks (`.rdata`, `.rodata`) for sequences of executable function pointers.
- **Dual ABI Support:**
  - **MSVC (Windows):** Decodes `RTTICompleteObjectLocator`, `TypeDescriptor`, `RTTIClassHierarchyDescriptor`, and `RTTIBaseClassArray` using 64-bit relative offsets (RVAs) and self-relative validation.
  - **Itanium (Linux/macOS):** Resolves `type_info`, `__class_type_info`, `__si_class_type_info`, and `__vmi_class_type_info` with base class displacement flags.
- **Inheritance Hierarchy Reconstruction:** Builds full inheritance DAGs handling single, multiple, and virtual inheritance.
- **Constructor & Destructor Detection:** Detects stores of vtable pointers into `[this + 0]` and distinguishes constructors from destructors based on deallocation calls and call sequencing.
- **High P-Code Field Inference:** Inspects decompiler P-code operations (`PTRSUB`, `LOAD`, `STORE`) on `this` pointers to infer field offsets, sizes, and primitive types.
- **Non-Destructive:** Preserves existing user-renamed symbols and user-defined struct types.
- **Single Transaction Safety:** All updates occur inside a single Ghidra transaction for full undo capability.
- **Export Capabilities:** Exports recovered hierarchies to Graphviz DOT and structured JSON.

---

## Benchmark Results

Evaluated on the Rebirth C++ test corpus comparing stripped binaries against unstripped ground truth:

| Test Binary              | GT Classes | Recovered  | Class Prec. | Class Recall | Hier. Recall | F1-Score |
|--------------------------|------------|------------|-------------|--------------|--------------|----------|
| single_inheritance       | 2          | 2          |      100.0% |       100.0% |       100.0% |    1.000 |
| multiple_inheritance     | 3          | 3          |      100.0% |       100.0% |       100.0% |    1.000 |
| diamond_inheritance      | 4          | 4          |      100.0% |       100.0% |       100.0% |    1.000 |

Run the benchmark locally:
```bash
python ghidra_scripts/RebirthBenchmark.py
```

---

## Installation

### GUI Installation
1. Build the extension zip package:
   ```bash
   ./gradlew buildExtensionZip
   ```
2. In Ghidra, select **File -> Install Extensions...**.
3. Click the **+** (Add) icon and select the generated zip file in `build/dist/rebirth-0.2.0-Ghidra.zip`.
4. Restart Ghidra.

### Headless CLI Installation
Unpack the distribution zip into `<GHIDRA_INSTALL_DIR>/Ghidra/Extensions/`.

---

## Usage

### Interactive (GUI)
1. Open a binary in Ghidra's CodeBrowser.
2. In the menu bar, navigate to **Tools -> Rebirth -> Recover C++ Classes and Structs**.
3. Inspect recovered classes and struct layouts in the **Data Type Manager** under `/Rebirth`.

### Auto-Analysis
Rebirth automatically registers as an Analyzer. In the **Analysis -> Auto Analyze...** dialogue, configure options under **Rebirth C++ Class Recovery**:
- Enable/disable MSVC or Itanium parsers
- Configure minimum vtable methods threshold
- Enable/disable field inference via P-code
- Set paths for DOT and JSON exports

### Headless Scripting
Execute via Ghidra's headless analyzer:
```bash
analyzeHeadless /path/to/project ProjectName \
    -import /path/to/stripped_binary \
    -postScript RebirthQuickStart.java
```

---

## Comparison with Existing Tools

| Capability / Feature                | Rebirth | ClassInformer | rtti-explorer | Built-in Ghidra RTTI |
|-------------------------------------|:-------:|:-------------:|:-------------:|:--------------------:|
| MSVC x86-64 RTTI Parsing            | Yes     | Yes (IDA only)| Yes (Python)  | Partial              |
| Itanium C++ ABI (GCC / Clang)       | Yes     | No            | Partial       | Basic                |
| High P-code Field Inference         | Yes     | No            | No            | No                   |
| Automatic Struct Creation           | Yes     | No            | No            | Manual               |
| Renames Virtual Methods             | Yes     | Names vtables | No            | No                   |
| Applies `this` Parameter Types      | Yes     | No            | No            | No                   |
| Constructor / Destructor Detection  | Yes     | No            | No            | No                   |
| Hierarchy Graph Export (DOT / JSON) | Yes     | CSV only      | JSON only     | No                   |
| Fully Non-Destructive to User Types | Yes     | Overwrites    | Read-only     | Varies               |

---

## Supported ABIs

- **MSVC (Visual Studio):** x86 and x86-64 (`_RTTICompleteObjectLocator`, `TypeDescriptor`, `_RTTIClassHierarchyDescriptor`, `_RTTIBaseClassArray`, `_RTTIBaseClassDescriptor`).
- **Itanium ABI (GCC, Clang):** ELF and Mach-O (`__class_type_info`, `__si_class_type_info`, `__vmi_class_type_info`).

---

## Limitations

- Binaries compiled with `-fno-rtti` or `/GR-` lack RTTI metadata; for these binaries, vtable detection succeeds but class names must be assigned manually.
- Field inference relies on observed accesses within compiled methods; unreferenced struct fields are represented as padding bytes.

---

## Roadmap

- [x] v0.1: x86-64 MSVC RTTI recovery, struct creation, virtual method renaming.
- [x] v0.2: Itanium ABI support, multiple/diamond inheritance resolution, P-code field inference.
- [ ] v0.3: Arm64 ABI support and virtual base table (`vbtable`) offsets.
- [ ] v0.4: Interactive hierarchy browser dockable panel.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
