# Pixel 4 CVE-2026-43499 native source

Focused 4.14 `sigreturn_stack` port for the Google Pixel 4 (`flame`, SM8150,
kernel `4.14.276-g6ef255005cea-ab9062920`).

## Layout

| Path | Responsibility |
| --- | --- |
| `main.cpp` | CLI, built-in Pixel 4 profile, orchestrator dispatch. |
| `kernel/` | Target constants, profile-driven symbol/struct offsets. |
| `profile/` | PRIV1 v2 binary profile codec and typed model. |
| `memory/address_space.*` | Image/direct-map address translation. |
| `race/` | PI race owner/consumer threads. |
| `route/sigreturn_stack_route.*` | `sigreturn_stack` middleware: PI race trigger, CHANNEL setup, write application. |
| `route/sigreturn/` | `rt_sigreturn` vregs holder/fire/probe and perf KASLR slide leak. |
| `session/` | Exploit session, setup, victim child protocol, root handoff. |
| `session/backend/cve_2026_43499_sigreturn_backend.*` | W1 SELinux + W2 credential writes. |
| `support/` | Shared logging (`pr_*`/`SYSCHK`), child process, pthread and fd helpers. |

The route reaches kernel read/write through the `sys_rt_sigreturn` fpsimd vregs
overlay and the hijacked `/dev/ashmem` -> `configfs` channel. CFI trampoline
offsets for the fake `file_operations` table live in the Pixel 4 profile in
`main.cpp`; see `../PIXEL4.md`.
