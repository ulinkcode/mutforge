cmake_minimum_required(VERSION 3.20)
project(mutforge VERSION 0.8.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(MUTFORGE_BUILD_TESTS "Build MutForge unit tests" ON)
option(MUTFORGE_BUILD_DEMO_FUZZERS "Build LibFuzzer demo & self-fuzz targets (requires Clang with libFuzzer)" OFF)
option(MUTFORGE_BUILD_BENCHMARKS "Build dependency-free microbenchmarks" OFF)
option(MUTFORGE_ENABLE_SANITIZERS "Build core & tests with ASan+UBSan" OFF)
option(MUTFORGE_EMBED_SOURCE_DIR "Embed source tree path into CLI binary for dev builds" OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CheckCXXSourceCompiles)
find_package(Threads REQUIRED)

# Shared structure-aware engine compiled once (PIC) and reused by core, LibFuzzer runtime, and AFL++ bridge.
add_library(mutforge_engine STATIC
    src/json.cpp
    src/checksum.cpp
    src/frame_spec_parse.cpp
    src/frame_wire.cpp
    src/frame_validate.cpp
    src/frame_v3.cpp
    src/mutator.cpp
)
add_library(mutforge::engine ALIAS mutforge_engine)
set_target_properties(mutforge_engine PROPERTIES
    EXPORT_NAME engine
    POSITION_INDEPENDENT_CODE ON
)
target_compile_features(mutforge_engine PUBLIC cxx_std_20)
target_include_directories(mutforge_engine PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(mutforge_engine PUBLIC Threads::Threads)
target_compile_options(mutforge_engine PRIVATE -Wall -Wextra -Wpedantic)
if(MUTFORGE_EMBED_SOURCE_DIR)
    target_compile_definitions(mutforge_engine PRIVATE MUTFORGE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
endif()

if(MUTFORGE_ENABLE_SANITIZERS)
    target_compile_options(mutforge_engine PUBLIC $<BUILD_INTERFACE:-fsanitize=address,undefined -fno-omit-frame-pointer>)
    target_link_options(mutforge_engine PUBLIC $<BUILD_INTERFACE:-fsanitize=address,undefined>)
endif()

add_library(mutforge_core STATIC
    src/process.cpp
    src/cov_frontier.cpp
    src/crash_prover.cpp
    src/proto_extract.cpp
    src/pcap_reader.cpp
    src/sample_infer.cpp
    src/evolve.cpp
)
add_library(mutforge::core ALIAS mutforge_core)
set_target_properties(mutforge_core PROPERTIES
    EXPORT_NAME core
    POSITION_INDEPENDENT_CODE ON
)
target_link_libraries(mutforge_core PUBLIC mutforge_engine)
target_compile_options(mutforge_core PRIVATE -Wall -Wextra -Wpedantic)

add_executable(mutforge
    src/main.cpp
    src/cli/cli_common.cpp
    src/cli/cmd_draft.cpp
    src/cli/cmd_dict.cpp
    src/cli/cmd_init.cpp
    src/cli/cmd_spec.cpp
    src/cli/cmd_spec_group.cpp
    src/cli/cmd_setup.cpp
    src/cli/cmd_mutate.cpp
    src/cli/campaign_manifest.cpp
    src/cli/campaign_runner.cpp
    src/cli/cmd_fuzz_bench.cpp
    src/cli/cmd_analysis.cpp
)
target_link_libraries(mutforge PRIVATE mutforge_core)
target_compile_options(mutforge PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(mutforge PRIVATE MUTFORGE_VERSION="${PROJECT_VERSION}")
if(MUTFORGE_EMBED_SOURCE_DIR)
    target_compile_definitions(mutforge PRIVATE MUTFORGE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
endif()

if(MUTFORGE_BUILD_BENCHMARKS)
    add_executable(mutforge_mutator_microbench benchmarks/mutator_microbench.cpp)
    target_link_libraries(mutforge_mutator_microbench PRIVATE mutforge_engine)
    target_compile_options(mutforge_mutator_microbench PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_definitions(mutforge_mutator_microbench PRIVATE MUTFORGE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
endif()

# Static runtime linked into LibFuzzer targets to activate declarative structure-aware mutation.
add_library(mutforge_fuzzer_rt STATIC
    src/fuzzer_bridge.cpp
)
add_library(mutforge::fuzzer_rt ALIAS mutforge_fuzzer_rt)
set_target_properties(mutforge_fuzzer_rt PROPERTIES
    EXPORT_NAME fuzzer_rt
    POSITION_INDEPENDENT_CODE ON
)
target_link_libraries(mutforge_fuzzer_rt PUBLIC mutforge_engine)
target_compile_options(mutforge_fuzzer_rt PRIVATE -Wall -Wextra -Wpedantic)
if(APPLE)
    target_link_options(mutforge_fuzzer_rt INTERFACE -Wl,-u,_LLVMFuzzerCustomMutator -Wl,-u,_LLVMFuzzerCustomCrossOver)
else()
    target_link_options(mutforge_fuzzer_rt INTERFACE -Wl,-u,LLVMFuzzerCustomMutator -Wl,-u,LLVMFuzzerCustomCrossOver)
endif()

# AFL++ custom mutator shared library (libmutforge_afl.so / .dylib).
add_library(mutforge_afl SHARED
    src/afl_bridge.cpp
)
set_target_properties(mutforge_afl PROPERTIES EXPORT_NAME afl)
target_link_libraries(mutforge_afl PRIVATE mutforge_engine)
target_compile_options(mutforge_afl PRIVATE -Wall -Wextra -Wpedantic)

if(MUTFORGE_BUILD_DEMO_FUZZERS AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer")
    check_cxx_source_compiles(
        "#include <cstddef>\n#include <cstdint>\nextern \"C\" int LLVMFuzzerTestOneInput(const uint8_t*, size_t){return 0;}"
        MUTFORGE_HAS_LIBFUZZER
    )
    unset(CMAKE_REQUIRED_FLAGS)
else()
    set(MUTFORGE_HAS_LIBFUZZER FALSE)
endif()

if(MUTFORGE_BUILD_DEMO_FUZZERS AND MUTFORGE_HAS_LIBFUZZER)
    set(DEMO_FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping -g -O1)

    add_executable(demo_fuzzer_plain
        targets/demo_proto/demo_proto.c
        targets/demo_proto/fuzz_demo.cpp
    )
    target_compile_options(demo_fuzzer_plain PRIVATE ${DEMO_FUZZ_FLAGS})
    target_link_options(demo_fuzzer_plain PRIVATE ${DEMO_FUZZ_FLAGS})

    add_executable(demo_fuzzer_mutforge
        targets/demo_proto/demo_proto.c
        targets/demo_proto/fuzz_demo.cpp
    )
    target_compile_options(demo_fuzzer_mutforge PRIVATE ${DEMO_FUZZ_FLAGS})
    target_link_options(demo_fuzzer_mutforge PRIVATE ${DEMO_FUZZ_FLAGS})
    target_link_libraries(demo_fuzzer_mutforge PRIVATE mutforge::fuzzer_rt)

    add_executable(demo_fuzzer_patched
        targets/demo_proto/demo_proto.c
        targets/demo_proto/fuzz_demo.cpp
    )
    target_compile_definitions(demo_fuzzer_patched PRIVATE DEMO_PROTO_FIXED=1)
    target_compile_options(demo_fuzzer_patched PRIVATE ${DEMO_FUZZ_FLAGS})
    target_link_options(demo_fuzzer_patched PRIVATE ${DEMO_FUZZ_FLAGS})

    # Dogfooding self-fuzzer for MutForge's own JSON, FrameSpec, inspect, and StructureMutator parsers.
    add_executable(fuzz_mutforge_parsers
        tests/fuzz_parsers.cpp
        src/json.cpp
        src/checksum.cpp
        src/frame_spec_parse.cpp
        src/frame_wire.cpp
        src/frame_validate.cpp
        src/frame_v3.cpp
        src/mutator.cpp
        src/pcap_reader.cpp
        src/sample_infer.cpp
    )
    target_include_directories(fuzz_mutforge_parsers PRIVATE include)
    target_compile_options(fuzz_mutforge_parsers PRIVATE -Wall -Wextra -Wpedantic -fsanitize=fuzzer,address,undefined -g -O1)
    target_link_options(fuzz_mutforge_parsers PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

if(MUTFORGE_BUILD_TESTS)
    enable_testing()
    find_program(MUTFORGE_CLANG_EXE clang)
    foreach(t test_json test_frame_spec test_mutator test_cov_frontier test_crash_prover test_proto_extract test_infer_pcap test_inplace_scheduler test_v3_specs)
        if(t STREQUAL "test_proto_extract" AND NOT MUTFORGE_CLANG_EXE)
            continue()
        endif()
        add_executable(${t} tests/${t}.cpp)
        target_link_libraries(${t} PRIVATE mutforge_core Threads::Threads)
        target_compile_options(${t} PRIVATE -Wall -Wextra -Wpedantic)
        target_compile_definitions(${t} PRIVATE MUTFORGE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME ${t} COMMAND ${t})
    endforeach()

    add_executable(test_afl_bridge tests/test_afl_bridge.cpp)
    target_link_libraries(test_afl_bridge PRIVATE mutforge_core ${CMAKE_DL_LIBS})
    target_compile_options(test_afl_bridge PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_definitions(test_afl_bridge PRIVATE
        MUTFORGE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
        MUTFORGE_AFL_LIB_PATH="$<TARGET_FILE:mutforge_afl>"
    )
    add_test(NAME test_afl_bridge COMMAND test_afl_bridge)
endif()

install(TARGETS mutforge mutforge_engine mutforge_core mutforge_fuzzer_rt mutforge_afl
    EXPORT mutforgeTargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/mutforge DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES
    LICENSE
    NOTICE
    docs/framespec.schema.json
    docs/framespec.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/mutforge
)
install(DIRECTORY specs DESTINATION ${CMAKE_INSTALL_DATADIR}/mutforge)
install(EXPORT mutforgeTargets
    FILE mutforgeTargets.cmake
    NAMESPACE mutforge::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/mutforge
)
configure_package_config_file(
    cmake/mutforgeConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/mutforgeConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/mutforge
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/mutforgeConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/mutforgeConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/mutforgeConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/mutforge
)
