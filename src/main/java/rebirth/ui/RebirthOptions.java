package rebirth.ui;

import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

/**
 * Configuration options for the Rebirth analysis pipeline.
 */
public class RebirthOptions {

    public static final String OPTION_ENABLE_MSVC = "Enable MSVC RTTI";
    public static final String OPTION_ENABLE_ITANIUM = "Enable Itanium RTTI";
    public static final String OPTION_CREATE_STRUCTS = "Create Struct Data Types";
    public static final String OPTION_APPLY_TYPES = "Apply Class Structs to 'this'";
    public static final String OPTION_DETECT_CTORS = "Detect Constructors and Destructors";
    public static final String OPTION_INFER_FIELDS = "Infer Struct Fields via P-code";
    public static final String OPTION_CONFIDENCE_THRESHOLD = "Confidence Threshold";
    public static final String OPTION_MIN_METHODS = "Minimum Vtable Methods";
    public static final String OPTION_EXPORT_DOT = "Export Graphviz DOT Path";
    public static final String OPTION_EXPORT_JSON = "Export JSON Path";

    private boolean enableMsvc = true;
    private boolean enableItanium = true;
    private boolean createStructs = true;
    private boolean applyTypes = true;
    private boolean detectCtors = true;
    private boolean inferFields = true;
    private double confidenceThreshold = 0.6;
    private int minVtableMethods = 2;
    private String exportDotPath = "";
    private String exportJsonPath = "";

    public RebirthOptions() {
    }

    public void register(Options options, Program program) {
        options.registerOption(OPTION_ENABLE_MSVC, enableMsvc, null, "Parse MSVC RTTI Complete Object Locators and Class Hierarchy");
        options.registerOption(OPTION_ENABLE_ITANIUM, enableItanium, null, "Parse Itanium ABI __class_type_info and inheritance");
        options.registerOption(OPTION_CREATE_STRUCTS, createStructs, null, "Generate Ghidra StructureDataTypes with vptrs and inferred fields");
        options.registerOption(OPTION_APPLY_TYPES, applyTypes, null, "Rename virtual methods and set 'this' parameter to class struct pointer");
        options.registerOption(OPTION_DETECT_CTORS, detectCtors, null, "Identify constructors and destructors based on vtable stores");
        options.registerOption(OPTION_INFER_FIELDS, inferFields, null, "Infer fields by decompiling methods and tracking 'this' access");
        options.registerOption(OPTION_CONFIDENCE_THRESHOLD, confidenceThreshold, null, "Minimum confidence threshold to commit inferred fields");
        options.registerOption(OPTION_MIN_METHODS, minVtableMethods, null, "Minimum consecutive function pointers to consider a valid vtable");
        options.registerOption(OPTION_EXPORT_DOT, exportDotPath, null, "File path to export DOT hierarchy graph (leave empty to skip)");
        options.registerOption(OPTION_EXPORT_JSON, exportJsonPath, null, "File path to export structured JSON (leave empty to skip)");
    }

    public void load(Options options) {
        enableMsvc = options.getBoolean(OPTION_ENABLE_MSVC, enableMsvc);
        enableItanium = options.getBoolean(OPTION_ENABLE_ITANIUM, enableItanium);
        createStructs = options.getBoolean(OPTION_CREATE_STRUCTS, createStructs);
        applyTypes = options.getBoolean(OPTION_APPLY_TYPES, applyTypes);
        detectCtors = options.getBoolean(OPTION_DETECT_CTORS, detectCtors);
        inferFields = options.getBoolean(OPTION_INFER_FIELDS, inferFields);
        confidenceThreshold = options.getDouble(OPTION_CONFIDENCE_THRESHOLD, confidenceThreshold);
        minVtableMethods = options.getInt(OPTION_MIN_METHODS, minVtableMethods);
        exportDotPath = options.getString(OPTION_EXPORT_DOT, exportDotPath);
        exportJsonPath = options.getString(OPTION_EXPORT_JSON, exportJsonPath);
    }

    public boolean isEnableMsvc() { return enableMsvc; }
    public void setEnableMsvc(boolean enableMsvc) { this.enableMsvc = enableMsvc; }

    public boolean isEnableItanium() { return enableItanium; }
    public void setEnableItanium(boolean enableItanium) { this.enableItanium = enableItanium; }

    public boolean isCreateStructs() { return createStructs; }
    public void setCreateStructs(boolean createStructs) { this.createStructs = createStructs; }

    public boolean isApplyTypes() { return applyTypes; }
    public void setApplyTypes(boolean applyTypes) { this.applyTypes = applyTypes; }

    public boolean isDetectCtors() { return detectCtors; }
    public void setDetectCtors(boolean detectCtors) { this.detectCtors = detectCtors; }

    public boolean isInferFields() { return inferFields; }
    public void setInferFields(boolean inferFields) { this.inferFields = inferFields; }

    public double getConfidenceThreshold() { return confidenceThreshold; }
    public void setConfidenceThreshold(double confidenceThreshold) { this.confidenceThreshold = confidenceThreshold; }

    public int getMinVtableMethods() { return minVtableMethods; }
    public void setMinVtableMethods(int minVtableMethods) { this.minVtableMethods = minVtableMethods; }

    public String getExportDotPath() { return exportDotPath; }
    public void setExportDotPath(String exportDotPath) { this.exportDotPath = exportDotPath; }

    public String getExportJsonPath() { return exportJsonPath; }
    public void setExportJsonPath(String exportJsonPath) { this.exportJsonPath = exportJsonPath; }
}
