#ifndef LSPRIVILEGE_ROUTE_SIGRETURN_STACK_ROUTE_H
#define LSPRIVILEGE_ROUTE_SIGRETURN_STACK_ROUTE_H

#include <array>
#include <cstdint>

#include "memory/payload_builder.h"
#include "profile/model.h"
#include "race/pi_race.h"
#include "route/route_status.h"
#include "support/native_resource.hpp"

namespace lsprivilege::route::sigreturn_stack {
    /* One sigreturn-stack write attempt. The route runs on the waiter thread:
     * execute() arms the rt_sigreturn vregs overlay, lets the consumer walk the
     * stale waiter and, on the first successful walk, installs the holder fops
     * table and acquires the configfs channel. Later calls reuse the channel.
     *
     * The route object owns no kernel resource: the holder thread, the fops
     * table and the channel fd live in the process-lifetime middleware state
     * and are released by the policy's finalize() hook. destroy() only reports
     * userspace state. */
    class SigreturnStackRoute final {
    public:
        SigreturnStackRoute(race::PiRace *race_context,
                            const memory::WriteRequest *route_request,
                            const profile::TargetProfile &profile_value,
                            profile::SigreturnLayout route_layout,
                            const std::array<int32_t, 3> &stdio_backup_value) noexcept;

        ~SigreturnStackRoute() noexcept = default;

        SigreturnStackRoute(const SigreturnStackRoute &) = delete;

        SigreturnStackRoute &operator=(const SigreturnStackRoute &) = delete;

        SigreturnStackRoute(SigreturnStackRoute &&) = delete;

        SigreturnStackRoute &operator=(SigreturnStackRoute &&) = delete;

        /* Validate the profile geometry and record the retryable state. The
         * holder starts lazily in execute(), after the slide hook published the
         * runtime base. */
        [[nodiscard]] int32_t prepare() noexcept;

        /* Arm the vregs overlay and perform one write through the channel. */
        [[nodiscard]] RouteStatus execute() noexcept;

        /* Stop the consumer trigger and bounded-drain it. */
        void disarm() noexcept;

        /* Restore stdio and publish the userspace/kernel cleanup state. */
        void destroy() noexcept;

        [[nodiscard]] int32_t fail(int32_t step, int32_t error_number) noexcept;

        lsprivilege::race::PiRace *race = nullptr;
        const lsprivilege::memory::WriteRequest *request = nullptr;
        const lsprivilege::profile::TargetProfile &profile;
        lsprivilege::profile::SigreturnLayout layout{};
        std::array<lsprivilege::support::BorrowedFd, 3> stdio_backup;
        int32_t consumer_stuck = 0;
        int32_t calls = 0;
        int32_t successes = 0;
        lsprivilege::route::RouteStatus status{};
    };
} // namespace lsprivilege::route::sigreturn_stack

#endif
