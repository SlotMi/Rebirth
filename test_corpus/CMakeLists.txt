cmake_minimum_required(VERSION 3.16)
project(RebirthTestCorpus CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Ensure RTTI is enabled
if (MSVC)
    add_compile_options(/GR /W4)
else()
    add_compile_options(-frtti -Wall -Wextra)
endif()

set(SAMPLES
    single_inheritance
    multiple_inheritance
    diamond_inheritance
)

foreach(SAMPLE ${SAMPLES})
    # Target built with debug symbols (Ground Truth)
    add_executable(${SAMPLE}_symbols ${SAMPLE}.cpp)
    set_target_properties(${SAMPLE}_symbols PROPERTIES OUTPUT_NAME "${SAMPLE}_with_symbols")

    # Target stripped of debug symbols
    add_executable(${SAMPLE}_stripped ${SAMPLE}.cpp)
    set_target_properties(${SAMPLE}_stripped PROPERTIES OUTPUT_NAME "${SAMPLE}_stripped")

    if (MSVC)
        # For MSVC, strip symbols by disabling PDB generation or stripping debug info in link flags
        target_link_options(${SAMPLE}_stripped PRIVATE "/DEBUG:NONE")
    else()
        # For GCC/Clang, strip via -s
        target_link_options(${SAMPLE}_stripped PRIVATE "-s")
    endif()
endforeach()
