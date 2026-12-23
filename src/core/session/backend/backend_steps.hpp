#ifndef LSPRIVILEGE_SESSION_BACKEND_STEPS_HPP
#define LSPRIVILEGE_SESSION_BACKEND_STEPS_HPP

#include "profile/model.h"
#include "session/stage_types.hpp"

namespace lsprivilege::session {
    struct ExploitSession;
}

namespace lsprivilege::session::backend {
    /* Process setup, runtime configuration, profile installation, the
     * already-rooted guard and the CPU pin. */
    [[nodiscard]] StageResult run_common_setup(
        ExploitSession &session, const profile::kernel_offsets &decoded,
        const char *debug_dir, bool force_attack);
} // namespace lsprivilege::session::backend

#endif
