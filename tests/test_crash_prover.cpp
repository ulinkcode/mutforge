#include "test_framework.hpp"
#include <mutforge/crash_prover.hpp>

#include <filesystem>
#include <fstream>
#include <sstream>

using namespace mutforge;

MF_TEST(parse_asan_trace_and_stable_hash) {
    const char* log1 = R"(
=================================================================
==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x603000000030 at pc 0x55a1 bp 0x7ffc sp 0x7ffc
WRITE of size 48 at 0x603000000030 thread T0
    #0 0x55a1 in __asan_memcpy /src/asan_interceptors.cpp:10
    #1 0x55a2 in demo_proto_parse /work/demo_proto.c:112:17
    #2 0x55a3 in LLVMFuzzerTestOneInput /work/fuzz_demo.cpp:7:11

0x603000000030 is located 0 bytes to the right of 16-byte region [0x603000000020,0x603000000030)
allocated by thread T0 here:
    #0 0x55b0 in malloc /src/asan_malloc_linux.cpp:69
    #1 0x55b1 in demo_proto_parse /work/demo_proto.c:101:22
SUMMARY: AddressSanitizer: heap-buffer-overflow /work/demo_proto.c:112:17 in demo_proto_parse
)";
    const char* log2 = R"(
==99999==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x603000009990 at pc 0x77b1 bp 0x7ffd sp 0x7ffd
    #0 0x77b1 in __asan_memcpy (/build/other_bin+0xdae29) (BuildId: deadbeef)
    #1 0x77b2 in demo_proto_parse /work/demo_proto.c:112:17
    #2 0x77b3 in LLVMFuzzerTestOneInput /work/fuzz_demo.cpp:7:11
    #3 0x77b4 in fuzzer::RunOneTest(fuzzer::Fuzzer*, char const*, unsigned long) (/build/other_bin+0x2914f) (BuildId: deadbeef)
    #4 0x77b5 in main (/build/other_bin+0x58cc2) (BuildId: deadbeef)
    #5 0x77b6 in __libc_start_main csu/../csu/libc-start.c:392:3
)";

    auto r1 = parse_sanitizer_output(log1, 1);
    auto r2 = parse_sanitizer_output(log2, 1);
    MF_EXPECT(r1.crashed);
    MF_EXPECT(r1.deduplicated);
    MF_EXPECT(r2.deduplicated);
    MF_EXPECT_EQ(r1.sanitizer, std::string("AddressSanitizer"));
    MF_EXPECT_EQ(r1.error_kind, std::string("heap-buffer-overflow"));
    MF_EXPECT_EQ(r1.stack_hash, r2.stack_hash);
    // Secondary allocation frames must not pollute the crash stack.
    MF_EXPECT_EQ(r1.frames.size(), size_t{3});
    MF_EXPECT_EQ(r1.frames[1].function, std::string("demo_proto_parse"));
    MF_EXPECT_EQ(r2.frames[0].function, std::string("__asan_memcpy"));
    MF_EXPECT_EQ(r2.frames[4].function, std::string("main"));
}

MF_TEST(parse_ubsan_runtime_error) {
    const char* log = R"(
/work/parser.c:88:12: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    #0 0x401234 in parse_header /work/parser.c:88:12
    #1 0x401567 in LLVMFuzzerTestOneInput /work/fuzz.cpp:10:5
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /work/parser.c:88:12
)";
    auto r = parse_sanitizer_output(log, 1);
    MF_EXPECT(r.crashed);
    MF_EXPECT_EQ(r.sanitizer, std::string("UndefinedBehaviorSanitizer"));
    MF_EXPECT(r.error_kind.find("signed integer overflow") != std::string::npos);
    MF_EXPECT_EQ(r.frames.size(), size_t{2});
    MF_EXPECT(!r.stack_hash.empty());
}

MF_TEST(emit_c_reproducer_writes_bytes_and_entrypoint) {
    namespace fs = std::filesystem;
    const fs::path tmp_dir = fs::temp_directory_path() / "mutforge_test_repro";
    fs::create_directories(tmp_dir);
    const fs::path poc = tmp_dir / "poc.bin";
    const fs::path cfile = tmp_dir / "repro.c";

    {
        std::ofstream ofs(poc, std::ios::binary);
        const unsigned char data[] = {0x4d, 0x46, 0x50, 0x31};
        ofs.write(reinterpret_cast<const char*>(data), sizeof(data));
    }
    emit_c_reproducer(poc.string(), cfile.string(), "demo_proto_parse");

    std::ifstream ifs(cfile);
    std::ostringstream ss;
    ss << ifs.rdbuf();
    const std::string code = ss.str();
    MF_EXPECT(code.find("0x4d, 0x46, 0x50, 0x31") != std::string::npos);
    MF_EXPECT(code.find("(void)demo_proto_parse(kPocBytes, 4);") != std::string::npos);
    MF_EXPECT(code.find("clang -fsanitize=address") != std::string::npos);

    bool threw = false;
    try {
        emit_c_reproducer(poc.string(), cfile.string(), "foo; system(\"id\")");
    } catch (const std::exception&) {
        threw = true;
    }
    MF_EXPECT(threw);
    fs::remove_all(tmp_dir);
}

MF_TEST(clean_run_reports_not_crashed) {
    auto r = parse_sanitizer_output("Executed 1 inputs in 0.001s", 0);
    MF_EXPECT(!r.crashed);
    MF_EXPECT_EQ(crash_outcome_name(r.outcome), std::string_view("clean_exit"));
    MF_EXPECT(r.stack_hash.empty());
}

MF_TEST(nonzero_exit_timeout_and_launch_error_are_not_crashes) {
    auto nz = parse_sanitizer_output("usage: bad argument", 1, 0, false, false);
    MF_EXPECT(!nz.crashed);
    MF_EXPECT_EQ(crash_outcome_name(nz.outcome), std::string_view("nonzero_exit"));
    MF_EXPECT(nz.stack_hash.empty());

    auto to = parse_sanitizer_output("", -1, 0, true, false);
    MF_EXPECT(!to.crashed);
    MF_EXPECT_EQ(crash_outcome_name(to.outcome), std::string_view("timeout"));
    MF_EXPECT(to.stack_hash.empty());

    auto le = parse_sanitizer_output("", 127, 0, false, true);
    MF_EXPECT(!le.crashed);
    MF_EXPECT_EQ(crash_outcome_name(le.outcome), std::string_view("launch_error"));
    MF_EXPECT(le.stack_hash.empty());

    // Fatal POSIX signal (SIGSEGV = 11) IS a real crash, but without stack frames it cannot be deduplicated.
    auto sig = parse_sanitizer_output("", 139, 11, false, false);
    MF_EXPECT(sig.crashed);
    MF_EXPECT(!sig.deduplicated);
    MF_EXPECT_EQ(crash_outcome_name(sig.outcome), std::string_view("signal_crash"));
    MF_EXPECT_EQ(sig.error_kind, std::string("SIGSEGV"));
    MF_EXPECT(sig.stack_hash.empty());
}

MF_TEST(stack_hash_distinguishes_line_numbers_and_normalizes_paths) {
    const char* log_dir_a = R"(
==100==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020
    #0 0x1001 in parse_pkt /home/alice/repo/src/parser.c:112:5
    #1 0x1002 in LLVMFuzzerTestOneInput /home/alice/repo/fuzz.cpp:9:3
)";
    const char* log_dir_b = R"(
==200==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6080
    #0 0x2001 in parse_pkt /ci/workspace/src/parser.c:112:19
    #1 0x2002 in LLVMFuzzerTestOneInput /ci/workspace/fuzz.cpp:9:11
)";
    const char* log_diff_line = R"(
==300==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6080
    #0 0x3001 in parse_pkt /ci/workspace/src/parser.c:245:5
    #1 0x3002 in LLVMFuzzerTestOneInput /ci/workspace/fuzz.cpp:9:11
)";
    auto ra = parse_sanitizer_output(log_dir_a, 1);
    auto rb = parse_sanitizer_output(log_dir_b, 1);
    auto rc = parse_sanitizer_output(log_diff_line, 1);
    MF_EXPECT(ra.crashed && rb.crashed && rc.crashed);
    MF_EXPECT_EQ(ra.stack_hash, rb.stack_hash);
    MF_EXPECT(ra.stack_hash != rc.stack_hash);
}

MF_TEST(bin_false_is_not_a_crash_and_not_fixed_by_bin_true) {
    namespace fs = std::filesystem;
    if (!fs::exists("/bin/false") || !fs::exists("/bin/true")) {
        return;
    }
    const fs::path tmp_dir = fs::temp_directory_path() / "mutforge_test_false_true";
    fs::create_directories(tmp_dir);
    const fs::path poc = tmp_dir / "input.bin";
    {
        std::ofstream ofs(poc, std::ios::binary);
        ofs << "ABCD";
    }
    auto cr = prove_crash("/bin/false", poc.string(), 5);
    MF_EXPECT(!cr.crashed);
    MF_EXPECT_EQ(crash_outcome_name(cr.outcome), std::string_view("nonzero_exit"));

    auto vp = verify_patch("/bin/false", "/bin/true", poc.string(), 5);
    MF_EXPECT_EQ(patch_status_name(vp.status), std::string_view("NO_REPRO"));
    fs::remove_all(tmp_dir);
}

MF_TEST(parse_msan_tsan_and_lsan_reports) {
    const char* msan_log = R"(
==111==WARNING: MemorySanitizer: use-of-uninitialized-value
==111==ERROR: MemorySanitizer: use-of-uninitialized-value
    #0 0x4010 in parse_hdr /src/hdr.c:42:9
)";
    auto r_msan = parse_sanitizer_output(msan_log, 1);
    MF_EXPECT(r_msan.crashed);
    MF_EXPECT_EQ(r_msan.sanitizer, std::string("MemorySanitizer"));
    MF_EXPECT_EQ(r_msan.error_kind, std::string("use-of-uninitialized-value"));
    MF_EXPECT(r_msan.deduplicated);

    const char* tsan_log = R"(
WARNING: ThreadSanitizer: data race (pid=222)
    #0 0x4020 in shared_inc /src/race.c:18:5
)";
    auto r_tsan = parse_sanitizer_output(tsan_log, 66);
    MF_EXPECT(r_tsan.crashed);
    MF_EXPECT_EQ(r_tsan.sanitizer, std::string("ThreadSanitizer"));
    MF_EXPECT_EQ(r_tsan.error_kind, std::string("data race"));
    MF_EXPECT(r_tsan.deduplicated);

    const char* lsan_log = R"(
==333==ERROR: LeakSanitizer: detected memory leaks
    #0 0x4030 in alloc_pkt /src/mem.c:55:12
)";
    auto r_lsan = parse_sanitizer_output(lsan_log, 1);
    MF_EXPECT(r_lsan.crashed);
    MF_EXPECT_EQ(r_lsan.sanitizer, std::string("LeakSanitizer"));
    MF_EXPECT(r_lsan.deduplicated);
}

MF_TEST(non_ubsan_runtime_error_message_is_not_a_crash) {
    auto r1 = parse_sanitizer_output("myapp: runtime error: bad config\n", 1);
    MF_EXPECT(!r1.crashed);
    MF_EXPECT_EQ(crash_outcome_name(r1.outcome), std::string_view("nonzero_exit"));

    auto r2 = parse_sanitizer_output("runtime error: invalid flag\n", 1);
    MF_EXPECT(!r2.crashed);
    MF_EXPECT_EQ(crash_outcome_name(r2.outcome), std::string_view("nonzero_exit"));

    auto r3 = parse_sanitizer_output("foo :12: runtime error: misleading message\n", 1);
    MF_EXPECT(!r3.crashed);
    MF_EXPECT_EQ(crash_outcome_name(r3.outcome), std::string_view("nonzero_exit"));

    auto line_only = parse_sanitizer_output("parser.c:42: runtime error: shift exponent 64 is too large\n", 1);
    MF_EXPECT(line_only.crashed);
    MF_EXPECT_EQ(crash_outcome_name(line_only.outcome), std::string_view("sanitizer_crash"));
    MF_EXPECT_EQ(line_only.sanitizer, std::string("UndefinedBehaviorSanitizer"));

    auto summary_only =
        parse_sanitizer_output("SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /work/parser.c:42\n", 1);
    MF_EXPECT(summary_only.crashed);
    MF_EXPECT_EQ(crash_outcome_name(summary_only.outcome), std::string_view("sanitizer_crash"));
    MF_EXPECT_EQ(summary_only.sanitizer, std::string("UndefinedBehaviorSanitizer"));
    MF_EXPECT_EQ(summary_only.error_kind, std::string("undefined-behavior"));
}

MF_TEST(tsan_secondary_stack_does_not_pollute_frames_or_hash) {
    const char* primary_only = R"(
WARNING: ThreadSanitizer: data race (pid=222)
  Write of size 4 at 0x55aa by thread T1:
    #0 0x4020 in shared_inc /src/race.c:18:5
    #1 0x4024 in worker_entry /src/race.c:40:9
)";
    const char* with_secondary = R"(
WARNING: ThreadSanitizer: data race (pid=222)
  Write of size 4 at 0x55aa by thread T1:
    #0 0x4020 in shared_inc /src/race.c:18:5
    #1 0x4024 in worker_entry /src/race.c:40:9

  Previous write of size 4 at 0x55aa by main thread:
    #0 0x4010 in init_state /src/race.c:10:3
    #1 0x4014 in main /src/race.c:55:5
)";
    auto r1 = parse_sanitizer_output(primary_only, 66);
    auto r2 = parse_sanitizer_output(with_secondary, 66);
    MF_EXPECT(r1.crashed && r2.crashed);
    MF_EXPECT_EQ(r1.frames.size(), size_t{2});
    MF_EXPECT_EQ(r2.frames.size(), size_t{2});
    MF_EXPECT_EQ(r1.stack_hash, r2.stack_hash);
}

MF_TEST(minimize_crash_input_ddmin_fallback_for_standalone_binary) {
    namespace fs = std::filesystem;
    if (!fs::exists("/bin/sh")) {
        return;
    }
    const fs::path tmp_dir = fs::temp_directory_path() / "mutforge_test_ddmin";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir);

    const fs::path script = tmp_dir / "target.sh";
    {
        std::ofstream ofs(script);
        ofs << "#!/bin/sh\n"
            << "if [ -f \"$1\" ] && grep -q \"BOOM\" \"$1\" 2>/dev/null; then\n"
            << "  kill -ABRT $$\n"
            << "fi\n"
            << "exit 0\n";
    }
    fs::permissions(script, fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec,
                    fs::perm_options::replace);

    const fs::path poc = tmp_dir / "crash.bin";
    {
        std::ofstream ofs(poc, std::ios::binary);
        ofs << "aaaaaaaabbbbbbbbBOOMccccccccdddddddd1234";
    }
    const fs::path out = tmp_dir / "min.bin";
    MF_EXPECT(minimize_crash_input(script.string(), poc.string(), out.string(), 20));
    MF_EXPECT(fs::exists(out));
    MF_EXPECT(!fs::exists(out.string() + ".ddmin.tmp"));

    std::ifstream ifs(out, std::ios::binary);
    std::string min_bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    MF_EXPECT_EQ(min_bytes, std::string("BOOM"));

    auto rep = prove_crash(script.string(), out.string(), 5);
    MF_EXPECT(rep.crashed);
    MF_EXPECT_EQ(rep.error_kind, std::string("SIGABRT"));
    fs::remove_all(tmp_dir, ec);
}

MF_TEST(stdout_sanitizer_spoof_with_zero_exit_is_clean) {
    namespace fs = std::filesystem;
    if (!fs::exists("/bin/sh")) {
        return;
    }
    const fs::path tmp_dir = fs::temp_directory_path() / "mutforge_test_spoof_stdout";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir);

    const fs::path script = tmp_dir / "echo_asan.sh";
    {
        std::ofstream ofs(script);
        ofs << "#!/bin/sh\n"
            << "echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow'\n"
            << "exit 0\n";
    }
    fs::permissions(script, fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec,
                    fs::perm_options::replace);
    const fs::path poc = tmp_dir / "in.bin";
    {
        std::ofstream ofs(poc, std::ios::binary);
        ofs << "hello";
    }
    auto rep = prove_crash(script.string(), poc.string(), 5);
    MF_EXPECT(!rep.crashed);
    MF_EXPECT_EQ(crash_outcome_name(rep.outcome), std::string_view("clean_exit"));
    fs::remove_all(tmp_dir, ec);
}

int main() { return mutforge::test::run_all(); }
