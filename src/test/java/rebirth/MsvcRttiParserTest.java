package rebirth;

import org.junit.jupiter.api.Test;
import rebirth.core.MsvcRttiParser;

import static org.junit.jupiter.api.Assertions.*;

public class MsvcRttiParserTest {

    @Test
    void testDemangleSimpleClass() {
        String demangled = MsvcRttiParser.parseMsvcMangledFallback(".?AVBase@@");
        assertEquals("Base", demangled);
    }

    @Test
    void testDemangleDerivedClass() {
        String demangled = MsvcRttiParser.parseMsvcMangledFallback(".?AVDerived@@");
        assertEquals("Derived", demangled);
    }

    @Test
    void testDemangleNamespaces() {
        String demangled = MsvcRttiParser.parseMsvcMangledFallback(".?AVWidget@UI@MyApp@@");
        assertEquals("MyApp::UI::Widget", demangled);
    }

    @Test
    void testDemangleDeepNamespace() {
        String demangled = MsvcRttiParser.parseMsvcMangledFallback(".?AVAudioBuffer@DSP@Engine@Audio@@");
        assertEquals("Audio::Engine::DSP::AudioBuffer", demangled);
    }

    @Test
    void testDemangleStruct() {
        String demangled = MsvcRttiParser.parseMsvcMangledFallback(".?AUPoint@@");
        assertEquals("Point", demangled);
    }

    @Test
    void testDemangleTemplate() {
        String demangled = MsvcRttiParser.parseMsvcMangledFallback(".?AV?$Container@H@Collections@@");
        assertEquals("Collections::Container", demangled);
    }

    @Test
    void testGetAbiName() {
        MsvcRttiParser parser = new MsvcRttiParser();
        assertEquals("MSVC", parser.getAbiName());
    }
}
