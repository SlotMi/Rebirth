package rebirth.ui;

import docking.action.DockingAction;
import docking.action.MenuData;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.Task;
import ghidra.util.task.TaskLauncher;
import ghidra.util.task.TaskMonitor;

/**
 * Ghidra GUI Plugin providing user-triggered menu actions for the Rebirth C++ recovery pipeline.
 */
//@formatter:off
@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = "Rebirth",
    category = PluginCategoryNames.ANALYSIS,
    shortDescription = "Rebirth C++ Class Recovery",
    description = "Recovers C++ classes, inheritance hierarchies, and struct layouts from stripped binaries."
)
//@formatter:on
public class RebirthPlugin extends ProgramPlugin {

    public RebirthPlugin(PluginTool tool) {
        super(tool);
        setupActions();
    }

    private void setupActions() {
        // Action 1: On-demand run
        DockingAction runAction = new DockingAction("Rebirth: Recover Classes", getName()) {
            @Override
            public void actionPerformed(docking.ActionContext context) {
                Program program = getCurrentProgram();
                if (program == null) {
                    Msg.showWarn(this, null, "Rebirth", "No active program loaded.");
                    return;
                }

                Task task = new Task("Rebirth C++ Recovery", true, true, true) {
                    @Override
                    public void run(TaskMonitor monitor) {
                        MessageLog log = new MessageLog();
                        RebirthAnalyzer analyzer = new RebirthAnalyzer();
                        RebirthOptions options = new RebirthOptions();
                        boolean ok = analyzer.runAnalysis(program, options, monitor, log);
                        if (ok) {
                            Msg.showInfo(this, null, "Rebirth Recovery Complete",
                                    "Successfully analyzed C++ classes. Check console and DataTypeManager for recovered structures.");
                        } else {
                            Msg.showError(this, null, "Rebirth Analysis", "Analysis encountered issues. Check logs:\n" + log);
                        }
                    }
                };
                new TaskLauncher(task, getTool().getToolFrame());
            }

            @Override
            public boolean isEnabledForContext(docking.ActionContext context) {
                return getCurrentProgram() != null;
            }
        };

        runAction.setMenuBarData(new MenuData(new String[]{"Tools", "Rebirth", "Recover C++ Classes and Structs"}, null, "Rebirth"));
        tool.addAction(runAction);
    }
}
