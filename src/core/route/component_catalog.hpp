#ifndef LSPRIVILEGE_COMPONENT_CATALOG_HPP
#define LSPRIVILEGE_COMPONENT_CATALOG_HPP

#include <cstdint>
#include <string_view>

#include "profile/model.h"

namespace lsprivilege::runtime {
    /* The focused Pixel 4 build ships exactly one available combination:
     * root_child x cve_2026_43499_sigreturn x sigreturn_stack. The numeric ids
     * match the PRIV1 wire ids so profile files carry the same selection. */
    enum class FrontendKind : std::uint8_t {
        RootChild = 1,
    };

    enum class BackendKind : std::uint8_t {
        Cve2026_43499_Sigreturn = 4,
    };

    using MiddlewareKind = lsprivilege::profile::RouteKind;

    struct ComponentSelection final {
        FrontendKind frontend;
        BackendKind backend;
        MiddlewareKind middleware;
    };

    [[nodiscard]] constexpr bool frontend_available(FrontendKind kind) noexcept {
        return kind == FrontendKind::RootChild;
    }

    [[nodiscard]] constexpr bool backend_available(BackendKind kind) noexcept {
        return kind == BackendKind::Cve2026_43499_Sigreturn;
    }

    [[nodiscard]] constexpr bool middleware_available(MiddlewareKind kind) noexcept {
        return kind == MiddlewareKind::SigreturnStack;
    }

    [[nodiscard]] constexpr bool selection_supported(
        const ComponentSelection &selection) noexcept {
        return frontend_available(selection.frontend) &&
               backend_available(selection.backend) &&
               middleware_available(selection.middleware);
    }

    [[nodiscard]] constexpr bool combination_supported(
        const ComponentSelection &selection) noexcept {
        return selection_supported(selection);
    }

    enum class DispatchTarget : std::uint8_t {
        None,
        RootChild_Cve43499Sigreturn_SigreturnStack,
    };

    [[nodiscard]] constexpr DispatchTarget dispatch_target_of(
        FrontendKind frontend, BackendKind backend,
        MiddlewareKind middleware) noexcept {
        if (frontend == FrontendKind::RootChild &&
            backend == BackendKind::Cve2026_43499_Sigreturn &&
            middleware == MiddlewareKind::SigreturnStack) {
            return DispatchTarget::RootChild_Cve43499Sigreturn_SigreturnStack;
        }
        return DispatchTarget::None;
    }

    [[nodiscard]] constexpr DispatchTarget dispatch_target(
        const ComponentSelection &selection) noexcept {
        if (!combination_supported(selection)) return DispatchTarget::None;
        return dispatch_target_of(selection.frontend, selection.backend,
                                  selection.middleware);
    }

    [[nodiscard]] constexpr std::string_view frontend_name(FrontendKind kind) noexcept {
        return kind == FrontendKind::RootChild ? "root_child" : "unknown";
    }

    [[nodiscard]] constexpr std::string_view backend_name(BackendKind kind) noexcept {
        return kind == BackendKind::Cve2026_43499_Sigreturn
                   ? "cve_2026_43499_sigreturn"
                   : "unknown";
    }

    [[nodiscard]] constexpr std::string_view middleware_name(MiddlewareKind kind) noexcept {
        return kind == MiddlewareKind::SigreturnStack ? "sigreturn_stack" : "unknown";
    }
} // namespace lsprivilege::runtime

#endif
