#ifndef LSPRIVILEGE_KERNEL_CONSTANTS_HPP
#define LSPRIVILEGE_KERNEL_CONSTANTS_HPP

#include <cstdint>

#include "kernel/offset.h"

namespace lsprivilege::kernel {
    inline constexpr unsigned PSELECT_ROUTE_NFDS = 320;
    inline constexpr int32_t PSELECT_CONSUMER_NICE = 19;

    struct local_sched_attr {
        uint32_t size;
        uint32_t sched_policy;
        uint64_t sched_flags;
        int32_t sched_nice;
        uint32_t sched_priority;
        uint64_t sched_runtime;
        uint64_t sched_deadline;
        uint64_t sched_period;
    };
} // namespace lsprivilege::kernel

#endif
