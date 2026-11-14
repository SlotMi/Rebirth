package rebirth.export;

import rebirth.core.ClassModel;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.Collection;

/**
 * Exports recovered class models and inheritance hierarchies to Graphviz DOT format.
 */
public class DotExporter {

    public DotExporter() {
    }

    public String exportToString(Collection<ClassModel> classes) {
        StringBuilder sb = new StringBuilder();
        sb.append("digraph ClassHierarchy {\n");
        sb.append("    rankdir=BT;\n");
        sb.append("    node [shape=record, fontname=\"Courier\", fontsize=10];\n");
        sb.append("    edge [fontname=\"Helvetica\", fontsize=9];\n\n");

        for (ClassModel cls : classes) {
            String nodeId = sanitizeId(cls.getDemangledName());
            sb.append("    ").append(nodeId).append(" [label=\"{");
            sb.append(escapeDot(cls.getDemangledName())).append(" (").append(cls.getAbi()).append(")");

            // Methods section
            if (!cls.getVirtualMethods().isEmpty()) {
                sb.append("|");
                for (int i = 0; i < cls.getVirtualMethods().size(); i++) {
                    sb.append("+ vmethod_").append(i).append("()\\l");
                }
            }

            // Fields section
            if (!cls.getFields().isEmpty()) {
                sb.append("|");
                for (ClassModel.FieldInfo field : cls.getFields()) {
                    sb.append(String.format("+0x%02X: %s %s\\l", field.getOffset(), field.getTypeName(), field.getFieldName()));
                }
            }

            sb.append("}\"];\n");

            // Inheritance edges (directed towards base class)
            for (ClassModel.BaseClassInfo base : cls.getBaseClasses()) {
                String baseId = sanitizeId(base.getName());
                String edgeStyle = base.isVirtual() ? "dashed" : "solid";
                String edgeLabel = String.format("offset: 0x%X%s", base.getOffset(), base.isVirtual() ? " (virtual)" : "");
                sb.append("    ").append(nodeId).append(" -> ").append(baseId)
                        .append(" [style=").append(edgeStyle)
                        .append(", label=\"").append(edgeLabel).append("\"];\n");
            }
            sb.append("\n");
        }

        sb.append("}\n");
        return sb.toString();
    }

    public void exportToFile(Collection<ClassModel> classes, File outputFile) throws IOException {
        String dotContent = exportToString(classes);
        try (PrintWriter writer = new PrintWriter(new FileWriter(outputFile))) {
            writer.write(dotContent);
        }
    }

    private String sanitizeId(String name) {
        return "\"" + name.replace("\"", "\\\"") + "\"";
    }

    private String escapeDot(String text) {
        return text.replace("{", "\\{")
                   .replace("}", "\\}")
                   .replace("|", "\\|")
                   .replace("<", "\\<")
                   .replace(">", "\\>");
    }
}
