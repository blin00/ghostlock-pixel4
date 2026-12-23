#ifndef LSPRIVILEGE_FRONTEND_CONTRACT_HPP
#define LSPRIVILEGE_FRONTEND_CONTRACT_HPP

#include <concepts>
#include <cstdint>
#include <tuple>
#include <utility>

#include "route/component_catalog.hpp"
#include "session/stage_types.hpp"

namespace lsprivilege::session {
    struct ExploitSession;
}

namespace lsprivilege::runtime::frontend {
    struct RootChildFrontend final {
        static constexpr FrontendKind kind = FrontendKind::RootChild;
    };

    static_assert(frontend_available(RootChildFrontend::kind));
} // namespace lsprivilege::runtime::frontend

namespace lsprivilege::runtime {
    template <class F>
    concept FrontendIdentity = requires {
        { F::kind } -> std::convertible_to<FrontendKind>;
    };

    template <class F>
    concept FrontendExecution = FrontendIdentity<F> &&
        requires(session::ExploitSession &exploit_session,
                 const session::VictimChain &chain) {
            { F::run(exploit_session, chain) } -> std::same_as<session::StageResult>;
        };

    using FrontendIdentityList = std::tuple<frontend::RootChildFrontend>;

    template <class Fn, class... Fs>
    constexpr void for_each_frontend(Fn &&fn, std::tuple<Fs...> *) {
        (fn.template operator()<Fs>(), ...);
    }

    template <class Fn>
    constexpr void for_each_frontend(Fn &&fn) {
        for_each_frontend(std::forward<Fn>(fn),
                          static_cast<FrontendIdentityList *>(nullptr));
    }

    static_assert(FrontendIdentity<frontend::RootChildFrontend>);
} // namespace lsprivilege::runtime

#endif
