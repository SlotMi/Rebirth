package rebirth.export;

import rebirth.core.ClassModel;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.Collection;

/**
 * Exports recovered class models and inheritance hierarchies to structured JSON format.
 */
public class JsonExporter {

    public JsonExporter() {
    }

    public String exportToString(Collection<ClassModel> classes) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"version\": \"0.2.0\",\n");
        sb.append("  \"classes_count\": ").append(classes.size()).append(",\n");
        sb.append("  \"classes\": [\n");

        int classIdx = 0;
        for (ClassModel cls : classes) {
            sb.append("    {\n");
            sb.append("      \"name\": \"").append(escapeJson(cls.getDemangledName())).append("\",\n");
            sb.append("      \"mangled_name\": \"").append(escapeJson(cls.getMangledName() != null ? cls.getMangledName() : "")).append("\",\n");
            sb.append("      \"namespace\": \"").append(escapeJson(cls.getNamespace())).append("\",\n");
            sb.append("      \"abi\": \"").append(escapeJson(cls.getAbi())).append("\",\n");
            sb.append("      \"confidence\": ").append(String.format(java.util.Locale.US, "%.2f", cls.getConfidence())).append(",\n");
            sb.append("      \"primary_vtable\": \"").append(cls.getPrimaryVtableAddress() != null ? cls.getPrimaryVtableAddress().toString() : "null").append("\",\n");

            // Base classes
            sb.append("      \"base_classes\": [");
            for (int i = 0; i < cls.getBaseClasses().size(); i++) {
                var base = cls.getBaseClasses().get(i);
                if (i > 0) sb.append(", ");
                sb.append("{\"name\": \"").append(escapeJson(base.getName()))
                  .append("\", \"offset\": ").append(base.getOffset())
                  .append(", \"virtual\": ").append(base.isVirtual()).append("}");
            }
            sb.append("],\n");

            // Virtual methods
            sb.append("      \"virtual_methods\": [");
            for (int i = 0; i < cls.getVirtualMethods().size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append("\"").append(cls.getVirtualMethods().get(i).toString()).append("\"");
            }
            sb.append("],\n");

            // Constructors
            sb.append("      \"constructors\": [");
            for (int i = 0; i < cls.getConstructors().size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append("\"").append(cls.getConstructors().get(i).toString()).append("\"");
            }
            sb.append("],\n");

            // Destructors
            sb.append("      \"destructors\": [");
            for (int i = 0; i < cls.getDestructors().size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append("\"").append(cls.getDestructors().get(i).toString()).append("\"");
            }
            sb.append("],\n");

            // Fields
            sb.append("      \"fields\": [\n");
            for (int i = 0; i < cls.getFields().size(); i++) {
                var f = cls.getFields().get(i);
                sb.append("        {\"offset\": ").append(f.getOffset())
                  .append(", \"size\": ").append(f.getSize())
                  .append(", \"type\": \"").append(escapeJson(f.getTypeName()))
                  .append("\", \"name\": \"").append(escapeJson(f.getFieldName()))
                  .append("\", \"confidence\": ").append(String.format(java.util.Locale.US, "%.2f", f.getConfidence()))
                  .append("}");
                if (i + 1 < cls.getFields().size()) sb.append(",");
                sb.append("\n");
            }
            sb.append("      ]\n");

            sb.append("    }");
            if (++classIdx < classes.size()) {
                sb.append(",");
            }
            sb.append("\n");
        }

        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    public void exportToFile(Collection<ClassModel> classes, File outputFile) throws IOException {
        String jsonContent = exportToString(classes);
        try (PrintWriter writer = new PrintWriter(new FileWriter(outputFile))) {
            writer.write(jsonContent);
        }
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\b", "\\b")
                .replace("\f", "\\f")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
