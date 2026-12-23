#ifndef LSPRIVILEGE_BACKEND_POLICY_HPP
#define LSPRIVILEGE_BACKEND_POLICY_HPP

#include "route/component_catalog.hpp"

namespace lsprivilege::runtime::backend {
    /* CVE-2026-43499 on the 4.14 rt_sigreturn primitive (Pixel 4). */
    struct Cve2026_43499Sigreturn final {
        static constexpr BackendKind kind = BackendKind::Cve2026_43499_Sigreturn;
    };

    static_assert(backend_available(Cve2026_43499Sigreturn::kind));
} // namespace lsprivilege::runtime::backend

#endif
