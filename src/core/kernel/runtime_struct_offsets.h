#ifndef RUNTIME_STRUCT_OFFSETS_H
#define RUNTIME_STRUCT_OFFSETS_H

#include "profile/model.h"
#include "session/exploit_session.hpp"

namespace lsprivilege::profile {
    inline uint32_t symbol_or_default(uint32_t value, uint32_t fallback) {
        return lsprivilege::session::g_exploit_session.profile.or_default(value, fallback);
    }

    template<typename F>
    inline uint32_t symbol_u32(F get, uint32_t fallback) {
        const kernel_offsets *values = lsprivilege::session::g_exploit_session.profile.values();
        return symbol_or_default(values ? static_cast<uint32_t>(get(*values)) : 0,
                                 fallback);
    }

    template<typename F>
    inline uint64_t symbol_image(F get, uint64_t fallback) {
        return lsprivilege::kernel::KIMAGE_TEXT_BASE +
               static_cast<uint64_t>(symbol_u32(get, static_cast<uint32_t>(fallback)));
    }

    inline uintptr_t slide_nfulnl_logger_image() {
        return symbol_image(
            [](const kernel_offsets &v) { return v.offsets.slide_nfulnl_logger; },
            lsprivilege::kernel::SLIDE_NFULNL_LOGGER_OFF);
    }

    inline uintptr_t slide_random_boot_id_data_image() {
        return symbol_image(
            [](const kernel_offsets &v) { return v.offsets.slide_boot_id; },
            lsprivilege::kernel::SLIDE_RANDOM_BOOT_ID_DATA_OFF);
    }

    inline uintptr_t slide_init_task_image() {
        return symbol_image(
            [](const kernel_offsets &v) { return v.offsets.init_task; },
            lsprivilege::kernel::INIT_TASK_OFF);
    }

    inline uintptr_t slide_root_task_group_image() {
        return symbol_image(
            [](const kernel_offsets &v) { return v.offsets.root_task_group; },
            lsprivilege::kernel::ROOT_TASK_GROUP_OFF);
    }

    inline uintptr_t slide_sysctl_bootid_image() {
        return symbol_image(
            [](const kernel_offsets &v) { return v.offsets.slide_boot_id; },
            lsprivilege::kernel::SLIDE_SYSCTL_BOOTID_OFF);
    }

    inline uint32_t task_cred_off() {
        return symbol_u32([](const kernel_offsets &v) { return v.task.cred; }, 0x900);
    }

    inline uint32_t task_seccomp_off() {
        return symbol_u32(
            [](const kernel_offsets &v) { return v.task.seccomp; }, 0x9C8);
    }
} // namespace lsprivilege::profile

#endif
