cmake_minimum_required(VERSION 3.20)
project(mutforge VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(MUTFORGE_BUILD_TESTS "Build MutForge unit tests" ON)
option(MUTFORGE_BUILD_DEMO_FUZZERS "Build demo_proto LibFuzzer benchmark targets (requires Clang)" ON)
option(MUTFORGE_ENABLE_SANITIZERS "Build core & tests with ASan+UBSan" OFF)

add_library(mutforge_core STATIC
    src/json.cpp
    src/checksum.cpp
    src/frame_spec.cpp
    src/mutator.cpp
    src/process.cpp
    src/cov_frontier.cpp
    src/crash_prover.cpp
    src/proto_extract.cpp
)
target_include_directories(mutforge_core PUBLIC include)
target_compile_options(mutforge_core PRIVATE -Wall -Wextra -Wpedantic)

if(MUTFORGE_ENABLE_SANITIZERS)
    target_compile_options(mutforge_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(mutforge_core PUBLIC -fsanitize=address,undefined)
endif()

add_executable(mutforge src/main.cpp)
target_link_libraries(mutforge PRIVATE mutforge_core)
target_compile_options(mutforge PRIVATE -Wall -Wextra -Wpedantic)

# Runtime static library linked into LibFuzzer targets to activate declarative structure-aware mutation.
add_library(mutforge_fuzzer_rt STATIC
    src/fuzzer_bridge.cpp
    src/json.cpp
    src/checksum.cpp
    src/frame_spec.cpp
    src/mutator.cpp
)
target_include_directories(mutforge_fuzzer_rt PUBLIC include)
target_compile_options(mutforge_fuzzer_rt PRIVATE -Wall -Wextra -Wpedantic -O2)
if(APPLE)
    target_link_options(mutforge_fuzzer_rt INTERFACE -Wl,-u,_LLVMFuzzerCustomMutator -Wl,-u,_LLVMFuzzerCustomCrossOver)
else()
    target_link_options(mutforge_fuzzer_rt INTERFACE -Wl,-u,LLVMFuzzerCustomMutator -Wl,-u,LLVMFuzzerCustomCrossOver)
endif()

if(MUTFORGE_BUILD_DEMO_FUZZERS AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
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
    target_link_libraries(demo_fuzzer_mutforge PRIVATE mutforge_fuzzer_rt)

    add_executable(demo_fuzzer_patched
        targets/demo_proto/demo_proto.c
        targets/demo_proto/fuzz_demo.cpp
    )
    target_compile_definitions(demo_fuzzer_patched PRIVATE DEMO_PROTO_FIXED=1)
    target_compile_options(demo_fuzzer_patched PRIVATE ${DEMO_FUZZ_FLAGS})
    target_link_options(demo_fuzzer_patched PRIVATE ${DEMO_FUZZ_FLAGS})
endif()

if(MUTFORGE_BUILD_TESTS)
    enable_testing()
    foreach(t test_json test_frame_spec test_mutator test_cov_frontier test_crash_prover test_proto_extract)
        add_executable(${t} tests/${t}.cpp)
        target_link_libraries(${t} PRIVATE mutforge_core)
        target_compile_options(${t} PRIVATE -Wall -Wextra -Wpedantic)
        target_compile_definitions(${t} PRIVATE MUTFORGE_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
        add_test(NAME ${t} COMMAND ${t})
    endforeach()
endif()

include(GNUInstallDirs)
install(TARGETS mutforge mutforge_fuzzer_rt
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/mutforge DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
