#ifndef LSPRIVILEGE_BACKEND_CONTRACT_HPP
#define LSPRIVILEGE_BACKEND_CONTRACT_HPP

#include <concepts>
#include <tuple>
#include <type_traits>
#include <utility>

#include "profile/model.h"
#include "route/backend_policy.hpp"
#include "route/component_catalog.hpp"
#include "session/stage_types.hpp"

namespace lsprivilege::session {
    struct ExploitSession;
}

namespace lsprivilege::runtime {
    template <class B>
    concept BackendIdentity = requires {
        { B::kind } -> std::convertible_to<BackendKind>;
    };

    template <class B, class Middleware>
    concept BackendExecution = BackendIdentity<B> &&
        requires(session::ExploitSession &exploit_session,
                 const profile::kernel_offsets &decoded, const char *debug_dir,
                 bool force_attack, session::VictimChain &chain) {
            { B::template run<Middleware>(exploit_session, decoded, debug_dir,
                                          force_attack, chain) }
                -> std::same_as<session::StageResult>;
        };

    using BackendIdentityList = std::tuple<backend::Cve2026_43499Sigreturn>;

    template <class Fn, class... Bs>
    constexpr void for_each_backend(Fn &&fn, std::tuple<Bs...> *) {
        (fn.template operator()<Bs>(), ...);
    }

    template <class Fn>
    constexpr void for_each_backend(Fn &&fn) {
        for_each_backend(std::forward<Fn>(fn),
                         static_cast<BackendIdentityList *>(nullptr));
    }

    static_assert(BackendIdentity<backend::Cve2026_43499Sigreturn>);
} // namespace lsprivilege::runtime

#endif
