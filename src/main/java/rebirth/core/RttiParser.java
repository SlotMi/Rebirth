package rebirth.core;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import java.util.List;

/**
 * Common interface for ABI-specific RTTI parsers (MSVC and Itanium ABI).
 */
public interface RttiParser {

    /**
     * Checks whether the given vtable candidate possesses valid RTTI for this parser's ABI.
     *
     * @param program the Ghidra program
     * @param vtableAddr the starting address of the vtable (slot 0)
     * @return true if valid RTTI metadata is associated with this vtable
     */
    boolean canParse(Program program, Address vtableAddr);

    /**
     * Parses the RTTI metadata associated with the given vtable address.
     *
     * @param program the Ghidra program
     * @param vtableAddr the starting address of the vtable (slot 0)
     * @param methods the list of virtual function addresses discovered in this vtable
     * @return a populated ClassModel, or null if parsing fails
     */
    ClassModel parse(Program program, Address vtableAddr, List<Address> methods);

    /**
     * Returns the name of the ABI handled by this parser (e.g., "MSVC", "Itanium").
     */
    String getAbiName();
}
