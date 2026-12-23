#ifndef LSPRIVILEGE_PIPELINE_HPP
#define LSPRIVILEGE_PIPELINE_HPP

#include "route/backend_contract.hpp"
#include "route/component_catalog.hpp"
#include "route/frontend_contract.hpp"
#include "route/route_policy.hpp"
#include "session/exploit_session.hpp"
#include "session/stage_types.hpp"

namespace lsprivilege::runtime {
    enum class RunCode {
        Completed,
        DiagnosticStop,
        Failed,
        Rejected,
    };

    enum class RunStage {
        None,
        Backend,
        Frontend,
    };

    struct RunResult final {
        RunCode code = RunCode::Failed;
        RunStage stage = RunStage::None;
    };

    template <class Frontend, class Backend, class Middleware>
    struct Pipeline final {
        static constexpr FrontendKind frontend = Frontend::kind;
        static constexpr BackendKind backend = Backend::kind;
        static constexpr MiddlewareKind middleware = Middleware::kind;
        static_assert(combination_supported(
            ComponentSelection{Frontend::kind, Backend::kind, Middleware::kind}));
        static_assert(route::MiddlewarePolicy<Middleware>);
        static_assert(FrontendExecution<Frontend>);
        static_assert(BackendExecution<Backend, Middleware>);

        static constexpr DispatchTarget target =
                dispatch_target_of(Frontend::kind, Backend::kind, Middleware::kind);
        static_assert(target != DispatchTarget::None);

        [[nodiscard]] static RunResult run(session::ExploitSession &exploit_session,
                                           const profile::kernel_offsets &decoded,
                                           const char *debug_dir, bool force_attack) {
            session::VictimChain chain{};
            switch (Backend::template run<Middleware>(exploit_session, decoded, debug_dir,
                                                      force_attack, chain)) {
                case session::StageResult::Failed:
                    return RunResult{.code = RunCode::Failed, .stage = RunStage::Backend};
                case session::StageResult::Done:
                    return RunResult{.code = RunCode::DiagnosticStop, .stage = RunStage::Backend};
                case session::StageResult::Continue:
                    break;
            }
            switch (Frontend::run(exploit_session, chain)) {
                case session::StageResult::Failed:
                    return RunResult{.code = RunCode::Failed, .stage = RunStage::Frontend};
                case session::StageResult::Done:
                    return RunResult{.code = RunCode::Completed, .stage = RunStage::Frontend};
                case session::StageResult::Continue:
                    return RunResult{.code = RunCode::Failed, .stage = RunStage::Frontend};
            }
            return RunResult{.code = RunCode::Failed, .stage = RunStage::Frontend};
        }
    };
} // namespace lsprivilege::runtime

#endif
