#ifndef LSPRIVILEGE_SESSION_MARKERS_HPP
#define LSPRIVILEGE_SESSION_MARKERS_HPP

namespace lsprivilege::session {
    /* Terminal line written by the detached session script. Both the script
     * that emits it and the root_child wait that observes it use this header. */
    inline constexpr char kSessionDoneMarker[] = "session: done";
    inline constexpr char kSessionEnforceMarker[] = "enforce=Enforcing";
} // namespace lsprivilege::session

#endif
