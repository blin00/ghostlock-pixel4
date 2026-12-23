#ifndef LSPRIVILEGE_PROFILE_H
#define LSPRIVILEGE_PROFILE_H

#include <cstddef>
#include <cstdint>

#include <array>
#include <cstring>
#include <optional>
#include <string_view>
#include <utility>

namespace lsprivilege::profile {
    struct execution_settings {
        uint32_t recommended_main_cpu, recommended_consumer_cpu;
        uint32_t race_route_wait_ms, race_route_done_timeout_ms;
        uint32_t race_setup_settle_us, race_state_poll_interval_us;
        uint32_t w1_attempts, w1_settle_us;
        uint32_t w2_attempts, w2_settle_us;
        uint32_t w3_chain_rounds, w3_attempts, w3_settle_us;
        uint32_t handoff_pre_dispatch_settle_ms, handoff_module_poll_attempts;
        uint32_t handoff_module_poll_interval_ms, handoff_enforce_poll_attempts;
        uint32_t handoff_enforce_poll_interval_ms;
    };

    enum class RouteKind : uint8_t {
        Auto = 0,
        SigreturnStack = 5,
    };

    inline constexpr uint8_t kRouteAuto = std::to_underlying(RouteKind::Auto);
    inline constexpr uint8_t kRouteSigreturnStack =
            std::to_underlying(RouteKind::SigreturnStack);

    struct RouteCatalogEntry {
        std::string_view token;
        uint8_t wire;
    };

    inline constexpr RouteCatalogEntry kRouteCatalog[] = {
        {"sigreturn_stack", kRouteSigreturnStack},
    };

    [[nodiscard]] inline uint8_t route_kind_from_string(std::string_view name) {
        for (const RouteCatalogEntry &entry : kRouteCatalog) {
            if (name == entry.token) return entry.wire;
        }
        return kRouteAuto;
    }

    struct ProfileMeta {
        uint8_t kernel_major = 0;
        uint8_t recommend_shizuku = 0;
    };

    struct TaskStructOffsets {
        uint32_t pid = 0, cred = 0, tasks = 0, seccomp = 0;
    };

    struct KernelOffsets {
        uint64_t init_task = 0, init_cred = 0;
        uint64_t root_task_group = 0, selinux_enforcing = 0;
        uint64_t slide_nfulnl_logger = 0, slide_boot_id = 0;
    };

    struct KernelMisc {
        std::optional<uint64_t> kernel_phys_load;
        std::optional<uint64_t> kernel_phys_offset;
        /* Image-domain base of _text (0xffffff8008080000 on the Pixel 4). */
        std::optional<uint64_t> image_text_base;
    };

    struct SigreturnLayout {
        std::optional<int32_t> waiter_off;
        std::optional<uint64_t> probe_low;
        std::optional<uint64_t> probe_high;
        std::optional<uint64_t> holder_get_fd_set_off;
        std::optional<uint64_t> holder_core_select_off;
        std::optional<uint64_t> holder_do_select_off;
        std::optional<uint64_t> ashmem_misc_fops;
        std::optional<uint64_t> ashmem_fops;
        std::optional<uint32_t> cred_uid_off;
        std::optional<uint32_t> cred_securebits_off;
        std::optional<uint32_t> cred_caps_off;
        std::optional<uint32_t> caps_slots;
        std::optional<uint64_t> futex_wake_off;
        std::optional<uint32_t> futex_wake_size;
        std::optional<uint64_t> kaslr_align;
        std::optional<uint64_t> configfs_read_off;
        std::optional<uint64_t> configfs_write_off;
        std::optional<uint64_t> ashmem_ioctl_off;
        std::optional<uint64_t> ashmem_compat_ioctl_off;
        std::optional<uint64_t> ashmem_mmap_off;
        std::optional<uint64_t> ashmem_open_off;
        std::optional<uint64_t> ashmem_release_off;
        std::optional<uint64_t> noop_llseek_off;
    };

    struct RouteGeometry {
        SigreturnLayout sigreturn;
    };

    struct kernel_offsets {
        const char *uname_r;
        uint8_t route;
        ProfileMeta meta;
        TaskStructOffsets task;
        KernelOffsets offsets;
        KernelMisc misc;
        RouteGeometry geometry;
        struct execution_settings execution;

        [[nodiscard]] RouteKind route_kind() const noexcept {
            return static_cast<RouteKind>(route);
        }
    };

    /* Immutable runtime snapshot copied from the transport representation. */
    class TargetProfile final {
    public:
        TargetProfile() noexcept = default;

        explicit TargetProfile(const struct kernel_offsets &transport) noexcept
            : values_(transport), loaded_(true) {
            copy_release(transport.uname_r);
        }

        TargetProfile(const TargetProfile &other) noexcept
            : values_(other.values_), release_(other.release_),
              loaded_(other.loaded_) {
            rebind_release();
        }

        TargetProfile &operator=(const TargetProfile &other) noexcept {
            if (this != &other) {
                values_ = other.values_;
                release_ = other.release_;
                loaded_ = other.loaded_;
                rebind_release();
            }
            return *this;
        }

        TargetProfile(TargetProfile &&other) noexcept
            : TargetProfile(other) {
        }

        TargetProfile &operator=(TargetProfile &&other) noexcept {
            return *this = other;
        }

        [[nodiscard]] const struct kernel_offsets *values() const noexcept {
            return loaded_ ? &values_ : nullptr;
        }

        [[nodiscard]] bool loaded() const noexcept { return loaded_; }

        [[nodiscard]] RouteKind route() const noexcept {
            return loaded_ ? static_cast<RouteKind>(values_.route) : RouteKind::Auto;
        }

        [[nodiscard]] bool supports(RouteKind kind) const noexcept {
            return route() == kind;
        }

        [[nodiscard]] const char *release() const noexcept {
            return loaded_ && values_.uname_r ? values_.uname_r : "";
        }

        [[nodiscard]] const struct execution_settings *execution() const noexcept {
            return loaded_ ? &values_.execution : nullptr;
        }

#define LSPRIVILEGE_EXEC_U32(name) \
        [[nodiscard]] uint32_t name() const noexcept { return values_.execution.name; }
        LSPRIVILEGE_EXEC_U32(recommended_main_cpu)
        LSPRIVILEGE_EXEC_U32(recommended_consumer_cpu)
        LSPRIVILEGE_EXEC_U32(race_route_wait_ms)
        [[nodiscard]] uint32_t race_route_done_timeout_ms() const noexcept {
            constexpr uint32_t kDefaultRouteDoneTimeoutMs = 300000;
            return or_default(values_.execution.race_route_done_timeout_ms,
                              kDefaultRouteDoneTimeoutMs);
        }
        LSPRIVILEGE_EXEC_U32(race_setup_settle_us)
        LSPRIVILEGE_EXEC_U32(race_state_poll_interval_us)
        LSPRIVILEGE_EXEC_U32(w1_attempts)
        LSPRIVILEGE_EXEC_U32(w1_settle_us)
        LSPRIVILEGE_EXEC_U32(w2_attempts)
        LSPRIVILEGE_EXEC_U32(w2_settle_us)
        LSPRIVILEGE_EXEC_U32(w3_chain_rounds)
        LSPRIVILEGE_EXEC_U32(w3_attempts)
        LSPRIVILEGE_EXEC_U32(w3_settle_us)
        LSPRIVILEGE_EXEC_U32(handoff_pre_dispatch_settle_ms)
        LSPRIVILEGE_EXEC_U32(handoff_module_poll_attempts)
        LSPRIVILEGE_EXEC_U32(handoff_module_poll_interval_ms)
        LSPRIVILEGE_EXEC_U32(handoff_enforce_poll_attempts)
        LSPRIVILEGE_EXEC_U32(handoff_enforce_poll_interval_ms)
#undef LSPRIVILEGE_EXEC_U32

        [[nodiscard]] uint64_t session_settle_ms() const noexcept {
            if (!loaded_) return 0;
            return static_cast<uint64_t>(values_.execution.handoff_pre_dispatch_settle_ms) +
                   static_cast<uint64_t>(values_.execution.handoff_module_poll_attempts) *
                           values_.execution.handoff_module_poll_interval_ms +
                   static_cast<uint64_t>(values_.execution.handoff_enforce_poll_attempts) *
                           values_.execution.handoff_enforce_poll_interval_ms;
        }

        [[nodiscard]] SigreturnLayout sigreturn_layout() const noexcept {
            if (!loaded_) return SigreturnLayout{};
            return values_.geometry.sigreturn;
        }

        [[nodiscard]] uint64_t image_text_base(uint64_t fallback) const noexcept {
            if (!loaded_ || !values_.misc.image_text_base) return fallback;
            return *values_.misc.image_text_base;
        }

        [[nodiscard]] uint32_t or_default(uint32_t value, uint32_t fallback)
        const noexcept {
            return (loaded_ && value) ? value : fallback;
        }

        static TargetProfile from(const struct kernel_offsets *values) {
            return values ? TargetProfile(*values) : TargetProfile();
        }

    private:
        void copy_release(const char *release) noexcept {
            release_.fill('\0');
            if (release) {
                const size_t length = std::strlen(release);
                const size_t copied =
                        length < release_.size() ? length : release_.size() - 1;
                std::memcpy(release_.data(), release, copied);
            }
            rebind_release();
        }

        void rebind_release() noexcept {
            values_.uname_r = loaded_ ? release_.data() : nullptr;
        }

        struct kernel_offsets values_{};
        std::array<char, 256> release_{};
        bool loaded_ = false;
    };
} // namespace lsprivilege::profile

#endif
