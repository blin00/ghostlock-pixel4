#ifndef LSPRIVILEGE_ROUTE_POLICY_HPP
#define LSPRIVILEGE_ROUTE_POLICY_HPP

#include <concepts>
#include <type_traits>

#include "memory/payload_builder.h"
#include "profile/model.h"
#include "route/route_status.h"

namespace lsprivilege::session {
    struct ExploitSession;
}

namespace lsprivilege::route {
    namespace sigreturn_stack {
        bool sigreturn_prepare(session::ExploitSession &exploit_session);
        bool sigreturn_write_handoff(session::ExploitSession &exploit_session);
        void sigreturn_finalize(session::ExploitSession &exploit_session);
    } // namespace sigreturn_stack

    using RouteKind = lsprivilege::profile::RouteKind;

    struct SigreturnPolicy final {
        static constexpr RouteKind kind = RouteKind::SigreturnStack;

        static bool supported(const profile::TargetProfile &profile) noexcept {
            return profile.supports(kind);
        }
    };

    template<class P>
    concept MiddlewarePolicy = requires {
        { P::kind } -> std::convertible_to<RouteKind>;
    };

    static_assert(MiddlewarePolicy<SigreturnPolicy>);
} // namespace lsprivilege::route

#endif
