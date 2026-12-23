#ifndef LSPRIVILEGE_PROFILE_BINARY_H
#define LSPRIVILEGE_PROFILE_BINARY_H

/* Binary transport for the resolved profile, shared with Kotlin.
 * Little-endian object sections with presence carried by key occurrence. */

#include "profile/model.h"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace lsprivilege::binary_profile {
    inline constexpr uint32_t kMagic = 0x0D000721u;
    inline constexpr uint16_t kVersion = 2u;
    /* The focused Pixel 4 build has one catalogued component selection. */
    inline constexpr uint16_t kFrontendRootChild = 1u;
    inline constexpr uint16_t kBackendCve202643499Sigreturn = 4u;

    [[nodiscard]] constexpr bool frontend_known(uint16_t id) noexcept {
        return id == kFrontendRootChild;
    }

    [[nodiscard]] constexpr bool backend_known(uint16_t id) noexcept {
        return id == kBackendCve202643499Sigreturn;
    }

    struct component_ids {
        uint16_t frontend;
        uint16_t backend;
        uint16_t middleware;
    };

    int32_t parse(std::string_view document, struct lsprivilege::profile::kernel_offsets *out,
              char *release_buf, size_t release_buf_cap, component_ids *ids = nullptr);

    int32_t serialize(const struct lsprivilege::profile::kernel_offsets *in, char *buffer, size_t capacity);
} // namespace lsprivilege::binary_profile

#endif
