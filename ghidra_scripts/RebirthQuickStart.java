// Quick-start script for Rebirth C++ Class Recovery in Ghidra.
//@category Rebirth
//@keybinding ctrl alt R
//@menupath Tools.Rebirth.Run QuickStart

import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.util.task.TaskMonitor;
import rebirth.ui.RebirthAnalyzer;
import rebirth.ui.RebirthOptions;

public class RebirthQuickStart extends GhidraScript {

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            printerr("Rebirth: No program currently open.");
            return;
        }

        println("==================================================");
        println(" Rebirth C++ Class & Struct Recovery QuickStart   ");
        println(" Target Program: " + currentProgram.getName());
        println(" Pointer Size:   " + currentProgram.getDefaultPointerSize());
        println(" Image Base:     " + currentProgram.getImageBase());
        println("==================================================");

        RebirthOptions options = new RebirthOptions();
        options.setEnableMsvc(true);
        options.setEnableItanium(true);
        options.setCreateStructs(true);
        options.setApplyTypes(true);
        options.setDetectCtors(true);
        options.setInferFields(true);

        RebirthAnalyzer analyzer = new RebirthAnalyzer();
        MessageLog log = new MessageLog();

        boolean ok = analyzer.runAnalysis(currentProgram, options, monitor, log);

        println("\n--- Analysis Log Output ---");
        println(log.toString());

        if (ok) {
            println("Rebirth: Analysis succeeded! Check Data Type Manager under /Rebirth for generated structs.");
        } else {
            printerr("Rebirth: Analysis completed with warnings or errors.");
        }
    }
}
