#include "process.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
#ifdef __linux__
#include <sys/personality.h>
#endif

namespace mutforge {

namespace {

constexpr size_t kMaxStdoutBytes = 64ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxStderrBytes = 2ULL * 1024ULL * 1024ULL;

volatile sig_atomic_t g_active_child_pgid = 0;
volatile sig_atomic_t g_interrupted_sig = 0;

void forward_cancel_signal(int sig) noexcept {
    g_interrupted_sig = sig;
    const pid_t pgid = static_cast<pid_t>(g_active_child_pgid);
    if (pgid > 0) {
        // Send SIGTERM first so LLVM profraw / stats dumps can flush gracefully; parent escalates to SIGKILL.
        kill(-pgid, SIGTERM);
    }
}

struct ScopedChildSignalForwarder {
    struct sigaction prev_int = {};
    struct sigaction prev_term = {};
    bool installed_int = false;
    bool installed_term = false;

    explicit ScopedChildSignalForwarder(pid_t pgid) {
        g_interrupted_sig = 0;
        g_active_child_pgid = static_cast<sig_atomic_t>(pgid);
        struct sigaction sa = {};
        sa.sa_handler = &forward_cancel_signal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        if (sigaction(SIGINT, &sa, &prev_int) == 0) {
            installed_int = true;
            if (sigaction(SIGTERM, &sa, &prev_term) == 0) {
                installed_term = true;
            } else {
                sigaction(SIGINT, &prev_int, nullptr);
                installed_int = false;
            }
        }
    }

    ~ScopedChildSignalForwarder() {
        g_active_child_pgid = 0;
        if (installed_int) {
            sigaction(SIGINT, &prev_int, nullptr);
        }
        if (installed_term) {
            sigaction(SIGTERM, &prev_term, nullptr);
        }
    }
};

struct LaunchFailureMsg {
    int stage = 0; // 1 = chdir, 2 = execvp, 3 = stdin open
    int err = 0;
};

void set_nonblocking(int fd) noexcept {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

#ifndef __linux__
void set_cloexec(int fd) noexcept {
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}
#endif

int create_cloexec_pipe(int fds[2]) noexcept {
#ifdef __linux__
    return pipe2(fds, O_CLOEXEC);
#else
    if (pipe(fds) != 0) {
        return -1;
    }
    set_cloexec(fds[0]);
    set_cloexec(fds[1]);
    return 0;
#endif
}

void append_capped(std::string& dst, const char* data, size_t n, size_t cap, bool& truncated) {
    if (dst.size() >= cap) {
        truncated = true;
        return;
    }
    const size_t avail = cap - dst.size();
    if (n > avail) {
        dst.append(data, avail);
        truncated = true;
    } else {
        dst.append(data, n);
    }
}

} // namespace

ProcessResult run_process(const std::vector<std::string>& argv,
                          const std::vector<std::pair<std::string, std::string>>& env_overrides, int timeout_sec,
                          bool capture_stderr, bool disable_aslr, const OutputCallback& on_stdout,
                          const std::string& working_directory, const std::string& stdin_file_path) {
    if (argv.empty()) {
        throw std::runtime_error("run_process: empty argv");
    }

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int exec_pipe[2] = {-1, -1};
    if (create_cloexec_pipe(out_pipe) != 0) {
        throw std::runtime_error("run_process: pipe() failed");
    }
    if (create_cloexec_pipe(exec_pipe) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        throw std::runtime_error("run_process: exec pipe() failed");
    }

    if (!capture_stderr && create_cloexec_pipe(err_pipe) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(exec_pipe[0]);
        close(exec_pipe[1]);
        throw std::runtime_error("run_process: stderr pipe() failed");
    }

    // Prepare argv and merged envp BEFORE fork() so child stays strictly async-signal-safe.
    std::vector<char*> cargv;
    cargv.reserve(argv.size() + 1);
    for (const auto& arg : argv) {
        cargv.push_back(const_cast<char*>(arg.c_str()));
    }
    cargv.push_back(nullptr);

    std::vector<std::string> env_storage;
    std::vector<char*> cenvp;
    if (!env_overrides.empty()) {
        if (environ) {
            for (char** ep = environ; *ep != nullptr; ++ep) {
                std::string entry(*ep);
                const size_t eq = entry.find('=');
                const std::string_view key =
                    (eq == std::string::npos) ? std::string_view(entry) : std::string_view(entry).substr(0, eq);
                bool overridden = false;
                for (const auto& [k, v] : env_overrides) {
                    (void)v;
                    if (k == key) {
                        overridden = true;
                        break;
                    }
                }
                if (!overridden) {
                    env_storage.push_back(std::move(entry));
                }
            }
        }
        for (const auto& [k, v] : env_overrides) {
            env_storage.push_back(k + "=" + v);
        }
        cenvp.reserve(env_storage.size() + 1);
        for (auto& e : env_storage) {
            cenvp.push_back(e.data());
        }
        cenvp.push_back(nullptr);
    }

    const char* chdir_cstr = working_directory.empty() ? nullptr : working_directory.c_str();
    const char* stdin_cstr = stdin_file_path.empty() ? nullptr : stdin_file_path.c_str();

    const pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(exec_pipe[0]);
        close(exec_pipe[1]);
        if (!capture_stderr) {
            close(err_pipe[0]);
            close(err_pipe[1]);
        }
        throw std::runtime_error("run_process: fork() failed");
    }

    if (pid == 0) {
        (void)setpgid(0, 0);

        close(exec_pipe[0]);
        close(out_pipe[0]);
        dup2(out_pipe[1], STDOUT_FILENO);
        if (capture_stderr) {
            dup2(out_pipe[1], STDERR_FILENO);
        } else {
            close(err_pipe[0]);
            dup2(err_pipe[1], STDERR_FILENO);
            close(err_pipe[1]);
        }
        close(out_pipe[1]);

        if (!cenvp.empty()) {
            environ = cenvp.data();
        }
        if (chdir_cstr != nullptr && ::chdir(chdir_cstr) != 0) {
            const LaunchFailureMsg msg{1, errno};
            if (write(exec_pipe[1], &msg, sizeof(msg)) < 0) {
                // Best-effort errno propagation; child immediately exits with 127.
            }
            close(exec_pipe[1]);
            _exit(127);
        }
        if (stdin_cstr != nullptr) {
            const int in_fd = ::open(stdin_cstr, O_RDONLY);
            if (in_fd < 0) {
                const LaunchFailureMsg msg{3, errno};
                if (write(exec_pipe[1], &msg, sizeof(msg)) < 0) {
                    // Best-effort errno propagation; child immediately exits with 127.
                }
                close(exec_pipe[1]);
                _exit(127);
            }
            (void)dup2(in_fd, STDIN_FILENO);
            close(in_fd);
        }
#ifdef __linux__
        if (disable_aslr) {
            const int cur = personality(0xffffffffUL);
            if (cur != -1) {
                (void)personality(static_cast<unsigned long>(cur) | ADDR_NO_RANDOMIZE);
            }
        }
#else
        (void)disable_aslr;
#endif

        execvp(cargv[0], cargv.data());
        const LaunchFailureMsg msg{2, errno};
        if (write(exec_pipe[1], &msg, sizeof(msg)) < 0) {
            // Best-effort errno propagation; child immediately exits with 127.
        }
        close(exec_pipe[1]);
        _exit(127);
    }

    // Parent process
    (void)setpgid(pid, pid);
    ScopedChildSignalForwarder sig_guard(pid);

    close(exec_pipe[1]);
    close(out_pipe[1]);
    set_nonblocking(out_pipe[0]);
    if (!capture_stderr) {
        close(err_pipe[1]);
        set_nonblocking(err_pipe[0]);
    }

    ProcessResult result;
    LaunchFailureMsg fail_msg{};
    ssize_t er = -1;
    do {
        er = read(exec_pipe[0], &fail_msg, sizeof(fail_msg));
    } while (er < 0 && errno == EINTR);
    close(exec_pipe[0]);
    if (er == static_cast<ssize_t>(sizeof(fail_msg)) && fail_msg.err != 0) {
        result.launch_failed = true;
        result.launch_errno = fail_msg.err;
        if (fail_msg.stage == 1) {
            result.launch_error =
                "chdir('" + working_directory + "') failed: " + std::string(std::strerror(fail_msg.err));
        } else if (fail_msg.stage == 3) {
            result.launch_error =
                "open stdin('" + stdin_file_path + "') failed: " + std::string(std::strerror(fail_msg.err));
        } else {
            result.launch_error = "execvp('" + argv[0] + "') failed: " + std::string(std::strerror(fail_msg.err));
        }
    }

    auto monotonic_ms = []() -> int64_t {
        timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<int64_t>(ts.tv_sec) * 1000 + static_cast<int64_t>(ts.tv_nsec) / 1000000;
    };
    const int64_t start_ms = monotonic_ms();
    char buf[8192];

    bool out_open = true;
    bool err_open = !capture_stderr;
    int64_t cancel_term_sent_ms = -1;

    while (out_open || err_open) {
        if (g_interrupted_sig != 0) {
            if (cancel_term_sent_ms < 0) {
                cancel_term_sent_ms = monotonic_ms();
                kill(-pid, SIGTERM);
            } else if (monotonic_ms() - cancel_term_sent_ms >= 200) {
                kill(-pid, SIGKILL);
                kill(pid, SIGKILL);
                break;
            }
        }
        int poll_ms = 200;
        if (timeout_sec > 0) {
            const int64_t elapsed = monotonic_ms() - start_ms;
            const int64_t limit_ms = static_cast<int64_t>(timeout_sec) * 1000;
            if (elapsed >= limit_ms) {
                result.timed_out = true;
                kill(-pid, SIGKILL);
                kill(pid, SIGKILL);
                break;
            }
            poll_ms = static_cast<int>(std::min<int64_t>(200, limit_ms - elapsed));
        }

        struct pollfd pfds[2]{};
        nfds_t nfds = 0;
        int out_slot = -1;
        int err_slot = -1;
        if (out_open) {
            out_slot = static_cast<int>(nfds);
            pfds[nfds].fd = out_pipe[0];
            pfds[nfds].events = POLLIN | POLLHUP;
            ++nfds;
        }
        if (err_open) {
            err_slot = static_cast<int>(nfds);
            pfds[nfds].fd = err_pipe[0];
            pfds[nfds].events = POLLIN | POLLHUP;
            ++nfds;
        }

        int rc = poll(pfds, nfds, poll_ms);
        if (rc > 0) {
            auto drain = [&](int fd, std::string& dst, size_t cap, bool& open_flag, const OutputCallback& cb) {
                for (;;) {
                    ssize_t n = read(fd, buf, sizeof(buf));
                    if (n > 0) {
                        if (cb) {
                            cb(std::string_view(buf, static_cast<size_t>(n)));
                        } else {
                            append_capped(dst, buf, static_cast<size_t>(n), cap, result.truncated);
                        }
                    } else if (n == 0) {
                        open_flag = false;
                        break;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    } else {
                        open_flag = false;
                        break;
                    }
                }
            };
            if (out_slot >= 0 && (pfds[out_slot].revents & (POLLIN | POLLHUP | POLLERR))) {
                drain(out_pipe[0], result.output, kMaxStdoutBytes, out_open, on_stdout);
            }
            if (err_slot >= 0 && (pfds[err_slot].revents & (POLLIN | POLLHUP | POLLERR))) {
                drain(err_pipe[0], result.stderr_output, kMaxStderrBytes, err_open, {});
            }
        } else if (rc < 0 && errno != EINTR) {
            break;
        }
    }

    close(out_pipe[0]);
    if (!capture_stderr) {
        close(err_pipe[0]);
    }

    int status = 0;
    bool reaped = false;
    bool killed_after_close = false;
    while (!reaped) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            g_active_child_pgid = 0; // guard against PID reuse immediately upon reap
            reaped = true;
            break;
        }
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            g_active_child_pgid = 0;
            break;
        }
        if (g_interrupted_sig != 0) {
            if (cancel_term_sent_ms < 0) {
                cancel_term_sent_ms = monotonic_ms();
                kill(-pid, SIGTERM);
            } else if (monotonic_ms() - cancel_term_sent_ms >= 200) {
                kill(-pid, SIGKILL);
                kill(pid, SIGKILL);
            }
        } else if (timeout_sec > 0 && !killed_after_close) {
            const int64_t elapsed = monotonic_ms() - start_ms;
            const int64_t limit_ms = static_cast<int64_t>(timeout_sec) * 1000;
            if (elapsed >= limit_ms) {
                result.timed_out = true;
                killed_after_close = true;
                kill(-pid, SIGKILL);
                kill(pid, SIGKILL);
            }
        }
        timespec req{0, 10000000L}; // 10 ms
        nanosleep(&req, nullptr);
    }

    if (WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.term_signal = WTERMSIG(status);
        result.exit_code = 128 + result.term_signal;
    }

    if (g_interrupted_sig != 0) {
        const int sig = static_cast<int>(g_interrupted_sig);
        result.term_signal = sig;
        result.exit_code = 128 + sig;
    }
    return result;
}

} // namespace mutforge
