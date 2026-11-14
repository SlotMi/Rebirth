package rebirth.ui;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import rebirth.analysis.ConstructorDetector;
import rebirth.analysis.FieldInferencer;
import rebirth.core.*;
import rebirth.export.DotExporter;
import rebirth.export.JsonExporter;
import rebirth.types.DataTypeApplier;
import rebirth.types.StructBuilder;

import java.io.File;
import java.util.*;

/**
 * Headless and GUI runnable Ghidra Analyzer for recovering C++ classes,
 * inheritance hierarchies, and struct layouts from stripped binaries.
 */
public class RebirthAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "Rebirth C++ Class Recovery";
    private static final String DESCRIPTION = "Recovers C++ classes, vtables, inheritance hierarchies, and struct layouts from stripped binaries.";

    private final RebirthOptions options = new RebirthOptions();

    public RebirthAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setDefaultEnablement(true);
        setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
    }

    @Override
    public boolean getDefaultEnablement(Program program) {
        return true;
    }

    @Override
    public boolean canAnalyze(Program program) {
        return program != null;
    }

    @Override
    public void registerOptions(Options opt, Program program) {
        options.register(opt, program);
    }

    @Override
    public void optionsChanged(Options opt, Program program) {
        options.load(opt);
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) {
        return runAnalysis(program, options, monitor, log);
    }

    /**
     * Executes the complete Rebirth recovery pipeline on the target program wrapped in a single transaction.
     */
    public boolean runAnalysis(Program program, RebirthOptions opt, TaskMonitor monitor, MessageLog log) {
        if (program == null) {
            return false;
        }

        int txId = program.startTransaction("Rebirth C++ Class Recovery");
        boolean success = false;

        try {
            monitor.setMessage("Rebirth: Scanning for virtual method tables...");
            VtableFinder finder = new VtableFinder(opt.getMinVtableMethods());
            List<VtableFinder.VtableCandidate> candidates = finder.findVtables(program);
            log.appendMsg(String.format("Rebirth: Discovered %d candidate vtables.", candidates.size()));

            List<RttiParser> parsers = new ArrayList<>();
            if (opt.isEnableMsvc()) {
                parsers.add(new MsvcRttiParser());
            }
            if (opt.isEnableItanium()) {
                parsers.add(new ItaniumRttiParser());
            }

            HierarchyBuilder hierarchy = new HierarchyBuilder();

            // 1. Parse RTTI for each vtable candidate
            monitor.initialize(candidates.size());
            int parsedCount = 0;
            for (VtableFinder.VtableCandidate cand : candidates) {
                if (monitor.isCancelled()) {
                    break;
                }
                monitor.incrementProgress(1);

                for (RttiParser parser : parsers) {
                    if (parser.canParse(program, cand.getAddress())) {
                        ClassModel model = parser.parse(program, cand.getAddress(), cand.getMethods());
                        if (model != null) {
                            hierarchy.addClass(model);
                            parsedCount++;
                            break;
                        }
                    }
                }
            }

            log.appendMsg(String.format("Rebirth: Successfully parsed RTTI for %d vtables into %d unique classes.",
                    parsedCount, hierarchy.getClasses().size()));

            // 2. Topological ordering of classes
            List<ClassModel> classes = hierarchy.getTopologicallySortedClasses();

            // 3. Constructor & Destructor Detection
            if (opt.isDetectCtors()) {
                monitor.setMessage("Rebirth: Identifying constructors and destructors...");
                ConstructorDetector ctorDetector = new ConstructorDetector();
                int ctorsFound = 0;
                int dtorsFound = 0;
                for (ClassModel cls : classes) {
                    var detections = ctorDetector.analyzeClass(program, cls);
                    for (var d : detections) {
                        if (d.role == ConstructorDetector.FunctionRole.CONSTRUCTOR) ctorsFound++;
                        else if (d.role == ConstructorDetector.FunctionRole.DESTRUCTOR) dtorsFound++;
                    }
                }
                log.appendMsg(String.format("Rebirth: Identified %d constructors and %d destructors.", ctorsFound, dtorsFound));
            }

            // 4. Field Inference via High-level P-code
            if (opt.isInferFields()) {
                monitor.setMessage("Rebirth: Inferring struct fields via decompiler P-code...");
                FieldInferencer fieldInferencer = new FieldInferencer();
                int totalFields = 0;
                for (ClassModel cls : classes) {
                    var fields = fieldInferencer.inferFields(program, cls, monitor);
                    totalFields += fields.size();
                }
                log.appendMsg(String.format("Rebirth: Inferred %d struct fields across classes.", totalFields));
            }

            // 5. Structure Data Type Generation
            StructBuilder structBuilder = new StructBuilder();
            Map<ClassModel, Structure> generatedStructs = new HashMap<>();
            if (opt.isCreateStructs()) {
                monitor.setMessage("Rebirth: Creating Ghidra structure data types...");
                for (ClassModel cls : classes) {
                    Structure struct = structBuilder.buildStructure(program, cls, false);
                    if (struct != null) {
                        generatedStructs.put(cls, struct);
                    }
                }
                log.appendMsg(String.format("Rebirth: Generated %d class structures in DataTypeManager.", generatedStructs.size()));
            }

            // 6. Apply Data Types and Rename Methods
            if (opt.isApplyTypes()) {
                monitor.setMessage("Rebirth: Applying data types to methods and renaming...");
                DataTypeApplier applier = new DataTypeApplier();
                int totalRenamed = 0;
                int totalSignatures = 0;
                for (ClassModel cls : classes) {
                    Structure struct = generatedStructs.get(cls);
                    if (struct != null) {
                        var res = applier.applyToClass(program, cls, struct);
                        totalRenamed += res.methodsRenamed;
                        totalSignatures += res.signaturesUpdated;
                    }
                }
                log.appendMsg(String.format("Rebirth: Renamed %d virtual methods, updated %d method signatures with 'this'.",
                        totalRenamed, totalSignatures));
            }

            // 7. Optional Exports
            if (opt.getExportDotPath() != null && !opt.getExportDotPath().trim().isEmpty()) {
                try {
                    new DotExporter().exportToFile(classes, new File(opt.getExportDotPath().trim()));
                    log.appendMsg("Rebirth: Exported DOT hierarchy graph to " + opt.getExportDotPath());
                } catch (Exception e) {
                    log.appendMsg("Rebirth Error: Failed to export DOT graph: " + e.getMessage());
                }
            }

            if (opt.getExportJsonPath() != null && !opt.getExportJsonPath().trim().isEmpty()) {
                try {
                    new JsonExporter().exportToFile(classes, new File(opt.getExportJsonPath().trim()));
                    log.appendMsg("Rebirth: Exported JSON metadata to " + opt.getExportJsonPath());
                } catch (Exception e) {
                    log.appendMsg("Rebirth Error: Failed to export JSON: " + e.getMessage());
                }
            }

            success = true;
            log.appendMsg(String.format("Rebirth: Completed analysis successfully. %d classes fully reconstructed.", classes.size()));
        } catch (Exception e) {
            log.appendException(e);
            Msg.error(this, "Rebirth analysis encountered an error: " + e.getMessage(), e);
        } finally {
            program.endTransaction(txId, success);
        }

        return success;
    }
}
