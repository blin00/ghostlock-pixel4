#ifndef LSPRIVILEGE_VICTIM_PROCESS_HPP
#define LSPRIVILEGE_VICTIM_PROCESS_HPP

#include "common.h"
#include "session/victim_context.hpp"

#include <optional>

namespace lsprivilege::session::victim {
    /* Verification contexts handed to retry_write_stage callbacks. */
    struct w2_stage_context {
        VictimContext &pipes;
    };

    /* Complete credential readback for W2: a uid-only probe accepts a
     * credential whose caps write failed after uid was already zeroed. */
    struct W2Probe {
        uint32_t ruid;
        uint32_t euid;
        uint32_t suid;
        uint32_t rgid;
        uint32_t egid;
        uint32_t sgid;
        uint32_t securebits;
        uint32_t reserved; /* align cap_effective to 8 bytes; always zero */
        uint64_t cap_effective;
    };

    /* Fork the victim and read back the task pointer perf leaked. Returns
     * nullopt when the fork/pipe setup failed (retryable). */
    struct VictimSpawn {
        pid_t pid;
        uintptr_t task;
    };

    std::optional<VictimSpawn> spawn_victim(VictimContext &p);

    /* Stage verification callbacks. */
    int32_t verify_selinux_stage(void *context);

    int32_t verify_w2_stage(void *context);

    int32_t verify_seccomp_probe_stage(void *context);
} // namespace lsprivilege::session::victim

#endif
