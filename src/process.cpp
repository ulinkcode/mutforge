#include <mutforge/process.hpp>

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

ProcessResult run_process(const std::vector<std::string>& argv,
                          const std::vector<std::pair<std::string, std::string>>& env_overrides, int timeout_sec,
                          bool capture_stderr, bool disable_aslr) {
    if (argv.empty()) {
        throw std::runtime_error("run_process: empty argv");
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        throw std::runtime_error("run_process: pipe() failed");
    }

    const pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        throw std::runtime_error("run_process: fork() failed");
    }

    if (pid == 0) {
        // Child process: redirect stdout (and optionally stderr) to pipe write end.
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        if (capture_stderr) {
            dup2(pipefd[1], STDERR_FILENO);
        } else {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
        }
        close(pipefd[1]);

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
    close(pipefd[1]);
    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    ProcessResult result;
    auto monotonic_ms = []() -> int64_t {
        struct timespec ts {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<int64_t>(ts.tv_sec) * 1000 + static_cast<int64_t>(ts.tv_nsec) / 1000000;
    };
    const int64_t start_ms = monotonic_ms();
    char buf[8192];

    for (;;) {
        int poll_ms = 200;
        if (timeout_sec > 0) {
            const int64_t elapsed = monotonic_ms() - start_ms;
            const int64_t limit_ms = static_cast<int64_t>(timeout_sec) * 1000;
            if (elapsed >= limit_ms) {
                result.timed_out = true;
                kill(pid, SIGKILL);
                break;
            }
            poll_ms = static_cast<int>(std::min<int64_t>(200, limit_ms - elapsed));
        }

        struct pollfd pfd {};
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        int rc = poll(&pfd, 1, poll_ms);
        if (rc > 0) {
            bool eof = false;
            for (;;) {
                ssize_t n = read(pipefd[0], buf, sizeof(buf));
                if (n > 0) {
                    result.output.append(buf, static_cast<size_t>(n));
                } else if (n == 0) {
                    eof = true;
                    break;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else {
                    eof = true;
                    break;
                }
            }
            if (eof) {
                break;
            }
        } else if (rc < 0 && errno != EINTR) {
            break;
        }
    }

    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            break;
    }

    if (WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.exit_code = 128 + WTERMSIG(status);
    }
    return result;
}

} // namespace mutforge
