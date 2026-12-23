#ifndef LSPRIVILEGE_ROUTE_THREADS_HPP
#define LSPRIVILEGE_ROUTE_THREADS_HPP

#include "common.h"

namespace lsprivilege::race {
    /* Owner and consumer entries used by the sigreturn_stack PI race. The
     * waiter entry lives in route/sigreturn_stack_route.cpp because it drives
     * the vregs route directly. */
    void *owner_thread(void *arg);

    void *consumer_thread(void *arg);
} // namespace lsprivilege::race

#endif
