#ifndef LSPRIVILEGE_UTILS_H
#define LSPRIVILEGE_UTILS_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sched.h>
#include <sys/resource.h>
#include <unistd.h>

#include "support/native_resource.hpp"

#define COLOR_GREEN "\033[32m"
#define COLOR_RED "\033[31m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_DEFAULT "\033[0m"

/* Log-and-continue syscall wrapper. */
#define SYSCHK(x) ([&] { \
        auto __res = (x); \
        if (__res == (decltype(__res))-1) \
            pr_error("SYSCHK(" #x "): %m\n"); \
        return __res; \
    }())

#ifdef ANDROID_APP_NO_LKM
#define pr_error(fmt, ...) do { \
        __android_log_print(ANDROID_LOG_ERROR, "pixel4_exploit", "[!] " fmt, ##__VA_ARGS__); \
        exit(-1); \
    } while (0)
#define pr_warning(fmt, ...) do { \
        __android_log_print(ANDROID_LOG_WARN, "pixel4_exploit", "[-] " fmt, ##__VA_ARGS__); \
    } while (0)
#define pr_info(fmt, ...) do { \
        __android_log_print(ANDROID_LOG_INFO, "pixel4_exploit", "[*] " fmt, ##__VA_ARGS__); \
    } while (0)
#define pr_success(fmt, ...) do { \
        __android_log_print(ANDROID_LOG_INFO, "pixel4_exploit", "[+] " fmt, ##__VA_ARGS__); \
    } while (0)
#else
#define pr_error(fmt, ...) do { \
        printf(COLOR_RED "[!] " COLOR_DEFAULT fmt, ##__VA_ARGS__); \
        exit(-1); \
    } while (0)
#define pr_warning(fmt, ...) do { \
        printf(COLOR_RED "[-] " COLOR_DEFAULT fmt, ##__VA_ARGS__); \
    } while (0)
#define pr_info(fmt, ...) do { \
        printf(COLOR_YELLOW "[*] " COLOR_DEFAULT fmt, ##__VA_ARGS__); \
    } while (0)
#define pr_success(fmt, ...) do { \
        printf(COLOR_GREEN "[+] " COLOR_DEFAULT fmt, ##__VA_ARGS__); \
    } while (0)
#endif

namespace lsprivilege::kernel {
    static inline void pin_to_core(size_t core) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(core, &cpuset);
        SYSCHK(sched_setaffinity(0, sizeof(cpu_set_t), &cpuset));
    }

    static inline void set_limit(void) {
        struct rlimit r;
        SYSCHK(getrlimit(RLIMIT_NOFILE, &r));
        r.rlim_cur = r.rlim_max;
        SYSCHK(setrlimit(RLIMIT_NOFILE, &r));
        SYSCHK(getrlimit(RLIMIT_NPROC, &r));
        r.rlim_cur = r.rlim_max;
        SYSCHK(setrlimit(RLIMIT_NPROC, &r));
    }

    static inline void set_unbuffer(void) {
        SYSCHK(setvbuf(stdin, nullptr, _IONBF, 0));
        SYSCHK(setvbuf(stdout, nullptr, _IONBF, 0));
        SYSCHK(setvbuf(stderr, nullptr, _IONBF, 0));
    }
} // namespace lsprivilege::kernel

#endif
