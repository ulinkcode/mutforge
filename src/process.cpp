#include <mutforge/process.hpp>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/personality.h>
#endif

namespace mutforge {

namespace {

constexpr size_t kMaxStdoutBytes = 64ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxStderrBytes = 2ULL * 1024ULL * 1024ULL;

void set_nonblocking(int fd) noexcept {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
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
                          bool capture_stderr, bool disable_aslr, const OutputCallback& on_stdout) {
    if (argv.empty()) {
        throw std::runtime_error("run_process: empty argv");
    }

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (pipe(out_pipe) != 0) {
        throw std::runtime_error("run_process: pipe() failed");
    }
    if (!capture_stderr && pipe(err_pipe) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        throw std::runtime_error("run_process: stderr pipe() failed");
    }

    const pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        if (!capture_stderr) {
            close(err_pipe[0]);
            close(err_pipe[1]);
        }
        throw std::runtime_error("run_process: fork() failed");
    }

    if (pid == 0) {
        // Place child in its own process group so timeout kills grandchildren cleanly.
        (void)setpgid(0, 0);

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

        for (const auto& [k, v] : env_overrides) {
            setenv(k.c_str(), v.c_str(), 1);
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

        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto& arg : argv) {
            cargv.push_back(const_cast<char*>(arg.c_str()));
        }
        cargv.push_back(nullptr);

        execvp(cargv[0], cargv.data());
        _exit(127);
    }

    // Parent process
    close(out_pipe[1]);
    set_nonblocking(out_pipe[0]);
    if (!capture_stderr) {
        close(err_pipe[1]);
        set_nonblocking(err_pipe[0]);
    }

    ProcessResult result;
    auto monotonic_ms = []() -> int64_t {
        struct timespec ts {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<int64_t>(ts.tv_sec) * 1000 + static_cast<int64_t>(ts.tv_nsec) / 1000000;
    };
    const int64_t start_ms = monotonic_ms();
    char buf[8192];

    bool out_open = true;
    bool err_open = !capture_stderr;

    while (out_open || err_open) {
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
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            break;
        }
    }

    if (WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.exit_code = 128 + WTERMSIG(status);
    }
    return result;
}

} // namespace mutforge
