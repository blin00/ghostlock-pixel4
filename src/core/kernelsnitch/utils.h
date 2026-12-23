#ifndef LSPRIVILEGE_KERNELSNITCH_UTILS_H
#define LSPRIVILEGE_KERNELSNITCH_UTILS_H

#ifndef __ARM
#define __ARM 1
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <cassert>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

#include "support/logging.h"

#ifndef ASSERT_pr
#define ASSERT_pr(cond, fmt, ...) do { \
        if (!!(cond) == 0) \
            pr_warning("[detected] assert(%s): " fmt, #cond, ##__VA_ARGS__); \
    } while (0)
#endif

namespace lsprivilege::kernel {
    static inline void reset_cpu_pin(void) {
        cpu_set_t cpuset;
        memset(&cpuset, 0xff, sizeof(cpu_set_t));
        SYSCHK(sched_setaffinity(0, sizeof(cpu_set_t), &cpuset));
    }
} // namespace lsprivilege::kernel

#endif
