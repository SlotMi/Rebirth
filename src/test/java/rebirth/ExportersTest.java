package rebirth;

import org.junit.jupiter.api.Test;
import rebirth.core.ClassModel;
import rebirth.export.DotExporter;
import rebirth.export.JsonExporter;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class ExportersTest {

    @Test
    void testDotExporter() {
        DotExporter exporter = new DotExporter();

        ClassModel base = new ClassModel("Base");
        base.setAbi("MSVC");
        base.addField(new ClassModel.FieldInfo(8, 4, "int", "field_0x0008", 0.9));

        ClassModel derived = new ClassModel("Derived");
        derived.setAbi("MSVC");
        derived.addBaseClass(new ClassModel.BaseClassInfo("Base", 0, false, false));
        derived.addField(new ClassModel.FieldInfo(12, 4, "float", "field_0x000C", 0.8));

        String dot = exporter.exportToString(List.of(base, derived));
        assertNotNull(dot);
        assertTrue(dot.contains("digraph ClassHierarchy"));
        assertTrue(dot.contains("Base (MSVC)"));
        assertTrue(dot.contains("Derived (MSVC)"));
        assertTrue(dot.contains("\"Derived\" -> \"Base\""));
        assertTrue(dot.contains("offset: 0x0"));
    }

    @Test
    void testJsonExporter() {
        JsonExporter exporter = new JsonExporter();

        ClassModel cls = new ClassModel(".?AVWidget@UI@@", "UI::Widget");
        cls.setAbi("Itanium");
        cls.setConfidence(0.95);
        cls.addBaseClass(new ClassModel.BaseClassInfo("Component", 0, false, false));
        cls.addField(new ClassModel.FieldInfo(8, 4, "int", "width", 0.9));
        cls.addField(new ClassModel.FieldInfo(12, 4, "int", "height", 0.9));

        String json = exporter.exportToString(List.of(cls));
        assertNotNull(json);
        assertTrue(json.contains("\"version\": \"0.2.0\""));
        assertTrue(json.contains("\"classes_count\": 1"));
        assertTrue(json.contains("\"name\": \"UI::Widget\""));
        assertTrue(json.contains("\"namespace\": \"UI\""));
        assertTrue(json.contains("\"abi\": \"Itanium\""));
        assertTrue(json.contains("\"base_classes\": [{\"name\": \"Component\", \"offset\": 0, \"virtual\": false}]"));
        assertTrue(json.contains("\"width\""));
    }
}
