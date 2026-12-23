#include "session/backend/backend_steps.hpp"

#include "attack/ops.hpp"
#include "common.h"
#include "session/exploit_session.hpp"
#include "session/handoff_probe.hpp"
#include "session/runtime_config.h"
#include "support/decls.hpp"
#include "support/fatal_error.hpp"

#include <unistd.h>

#include <cerrno>
#include <csignal>

namespace lsprivilege::session::backend {
    StageResult run_common_setup(ExploitSession &session,
                                 const profile::kernel_offsets &decoded,
                                 const char *debug_dir, bool force_attack) {
        support::disable_rseq_for_thread();
        kernel::set_unbuffer();
        signal(SIGPIPE, SIG_IGN);
        kernel::set_limit();
        route::reserve_standard_io();
        if (config::runtime_config_snapshot().init() != 0) {
            pr_error("runtime configuration failed errno=%d\n", errno);
            throw FatalError{};
        }
        if (debug_dir && debug_dir[0])
            config::runtime_config_snapshot().debug_dir = debug_dir;
        if (!session.profile.loaded())
            attack::install_profile(decoded);
        if (!force_attack && ksu_root_owned()) {
            pr_warning("%s already has root; skipping exploit "
                       "(cold boot for a clean run, or enable the forced test)\n",
                       config::runtime_config_snapshot().manager_name());
            return StageResult::Done;
        }

        support::log_startup_context();
        support::init_p0_profile();
        kernel::pin_to_core(
                static_cast<size_t>(config::runtime_config_snapshot().main_cpu));
        pr_info("main thread running on cpu=%d\n", sched_getcpu());

        attack::timer_reset();
        attack::timer_mark("exploit start");
        return StageResult::Continue;
    }
} // namespace lsprivilege::session::backend
