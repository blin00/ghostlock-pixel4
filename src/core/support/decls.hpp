#ifndef LSPRIVILEGE_SUPPORT_DECLS_HPP
#define LSPRIVILEGE_SUPPORT_DECLS_HPP

#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace lsprivilege::support {
    void read_first_line(const char *path, char *buf, size_t len);

    void log_startup_context(void);

    void log_sync(void);

    [[noreturn]] void fail_stop_dirty_race(const char *reason,
                                           int32_t error_number) noexcept;

    void disable_rseq_for_thread(void);

    void init_p0_profile(void);

    long futex_op(
        uint32_t *uaddr, int32_t op, uint32_t val,
        const void *timeout_or_value, uint32_t *uaddr2, uint32_t val3);

    long sched_setattr_tid(int32_t tid, int32_t nice_value);
} // namespace lsprivilege::support

#endif
