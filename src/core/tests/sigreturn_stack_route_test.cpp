/* Host contract test for the sigreturn_stack route: the profile geometry is
 * validated before the race, and the lifecycle publishes the userspace/kernel
 * cleanup state. The Android vregs/holder/channel units are not linked here. */

#include "route/route_lifecycle.hpp"
#include "route/sigreturn_stack_route.h"

#include <array>
#include <cassert>
#include <cstdio>

using namespace lsprivilege;

namespace {
    profile::kernel_offsets complete_profile() {
        profile::kernel_offsets values = {};
        values.route = profile::kRouteSigreturnStack;
        profile::RouteGeometry &g = values.geometry;
        g.sigreturn.waiter_off = 0x100;
        g.sigreturn.probe_low = 0xa1e0;
        g.sigreturn.probe_high = 0xb500;
        g.sigreturn.holder_get_fd_set_off = 0x227d70;
        g.sigreturn.holder_core_select_off = 0x227b68;
        g.sigreturn.holder_do_select_off = 0x227e78;
        g.sigreturn.ashmem_misc_fops = 0x25110a8;
        g.sigreturn.ashmem_fops = 0x17fa350;
        g.sigreturn.cred_uid_off = 4;
        g.sigreturn.cred_securebits_off = 36;
        g.sigreturn.cred_caps_off = 40;
        g.sigreturn.caps_slots = 3;
        g.sigreturn.futex_wake_off = 0xfe5b0;
        g.sigreturn.futex_wake_size = 0x3c8;
        g.sigreturn.kaslr_align = 0x200000;
        g.sigreturn.configfs_read_off = 0x2b8d50;
        g.sigreturn.configfs_write_off = 0x2b9200;
        g.sigreturn.ashmem_ioctl_off = 0xd89aa8;
        g.sigreturn.ashmem_compat_ioctl_off = 0xd8a380;
        g.sigreturn.ashmem_mmap_off = 0xd8a3d0;
        g.sigreturn.ashmem_open_off = 0xd8a538;
        g.sigreturn.ashmem_release_off = 0xd8a5b0;
        g.sigreturn.noop_llseek_off = 0x209488;
        return values;
    }

    route::RouteStatus run_once(const profile::kernel_offsets &values) {
        static race::PiRace pi_race;
        const profile::TargetProfile profile = profile::TargetProfile::from(&values);
        memory::WriteRequest request = {.mode = memory::WriteMode::Zero};
        route::sigreturn_stack::SigreturnStackRoute context(
            &pi_race, &request, profile, profile.sigreturn_layout(), {-1, -1, -1});
        return route::run_route_lifecycle(context);
    }
} // namespace

int32_t main(void) {
    const profile::kernel_offsets complete = complete_profile();
    const route::RouteStatus ok = run_once(complete);
    /* Host execute() is unsupported, but the lifecycle must still disarm and
     * mark userspace clean; with both cleanup flags set it degrades to a
     * fallback-safe result instead of a dirty one. */
    assert(ok.code == route::ROUTE_FALLBACK_SAFE);
    assert(ok.userspace_clean == 1 && ok.kernel_disarmed == 1);

    profile::kernel_offsets incomplete = complete;
    incomplete.geometry.sigreturn.ashmem_fops.reset();
    const route::RouteStatus rejected = run_once(incomplete);
    assert(rejected.code == route::ROUTE_FALLBACK_SAFE);
    assert(rejected.step == 30);

    profile::kernel_offsets bad_waiter = complete;
    bad_waiter.geometry.sigreturn.waiter_off = 0x1f0;
    const route::RouteStatus waiter_rejected = run_once(bad_waiter);
    assert(waiter_rejected.code == route::ROUTE_FALLBACK_SAFE);
    assert(waiter_rejected.step == 30);

    profile::kernel_offsets bad_caps = complete;
    bad_caps.geometry.sigreturn.caps_slots = 0;
    const route::RouteStatus caps_rejected = run_once(bad_caps);
    assert(caps_rejected.code == route::ROUTE_FALLBACK_SAFE);
    assert(caps_rejected.step == 30);

    profile::kernel_offsets bad_align = complete;
    bad_align.geometry.sigreturn.kaslr_align = 0x1001;
    const route::RouteStatus align_rejected = run_once(bad_align);
    assert(align_rejected.code == route::ROUTE_FALLBACK_SAFE);
    assert(align_rejected.step == 30);

    /* The Magisk settle is the profile's post-dispatch window, not a code
     * constant: shipped tuning is pre + module + enforce = 25 000 ms. */
    profile::kernel_offsets tuned = complete;
    tuned.execution.handoff_pre_dispatch_settle_ms = 2000;
    tuned.execution.handoff_module_poll_attempts = 30;
    tuned.execution.handoff_module_poll_interval_ms = 100;
    tuned.execution.handoff_enforce_poll_attempts = 200;
    tuned.execution.handoff_enforce_poll_interval_ms = 100;
    const profile::TargetProfile tuned_profile = profile::TargetProfile::from(&tuned);
    assert(tuned_profile.session_settle_ms() == 25000);
    profile::kernel_offsets untuned = complete;
    const profile::TargetProfile untuned_profile = profile::TargetProfile::from(&untuned);
    assert(untuned_profile.session_settle_ms() == 0);

    puts("sigreturn_stack_route_test: ok");
    return 0;
}
