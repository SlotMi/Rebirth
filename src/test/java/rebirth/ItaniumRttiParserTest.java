package rebirth;

import org.junit.jupiter.api.Test;
import rebirth.core.ItaniumRttiParser;

import static org.junit.jupiter.api.Assertions.*;

public class ItaniumRttiParserTest {

    @Test
    void testDemangleSimpleClass() {
        String demangled = ItaniumRttiParser.parseItaniumMangledFallback("7Derived");
        assertEquals("Derived", demangled);
    }

    @Test
    void testDemangleNestedNamespaces() {
        String demangled = ItaniumRttiParser.parseItaniumMangledFallback("N3Foo3BarE");
        assertEquals("Foo::Bar", demangled);
    }

    @Test
    void testDemangleMultiLevel() {
        String demangled = ItaniumRttiParser.parseItaniumMangledFallback("N5Audio6Engine11SynthesizerE");
        assertEquals("Audio::Engine::Synthesizer", demangled);
    }

    @Test
    void testDemangleStdNamespace() {
        String demangled = ItaniumRttiParser.parseItaniumMangledFallback("NSt6vectorE");
        assertEquals("std::vector", demangled);
    }

    @Test
    void testValidMangledNames() {
        assertTrue(ItaniumRttiParser.isValidItaniumMangledName("7Derived"));
        assertTrue(ItaniumRttiParser.isValidItaniumMangledName("N3Foo3BarE"));
        assertFalse(ItaniumRttiParser.isValidItaniumMangledName(""));
        assertFalse(ItaniumRttiParser.isValidItaniumMangledName(null));
        assertFalse(ItaniumRttiParser.isValidItaniumMangledName("??_7Base@@6B@"));
    }

    @Test
    void testGetAbiName() {
        ItaniumRttiParser parser = new ItaniumRttiParser();
        assertEquals("Itanium", parser.getAbiName());
    }
}
