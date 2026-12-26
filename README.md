A very vibed port of GhostLock (CVE-2026-43499) to the Pixel 4 by DeepSeek. See `src/PIXEL4.md` for its README.

# Build

* Set `$ANDROID_NDK_HOME` appropriately (tested with r29)
* Run `make -C src lsprivilege`
* Built binary is at `build/native/lsprivilege`

# Run

Pixel 4 must be on the latest released software version - `13.0.0 (TP1A.221005.002.B2, Feb 2023)`, with kernel `Linux localhost 4.14.276-g6ef255005cea-ab9062920 #1 SMP PREEMPT Wed Sep 14 08:05:09 UTC 2022 aarch64 Android`.

`./lsprivilege` with no arguments spawns an interactive root shell, with selinux set to permissive while the shell is open. It should work from both the adb shell and within an app (like Termux).

To also set the selinux context of the shell, use `--context (context)` - even with selinux globally permissive, some checks still apply - e.g. for `setprop` to work, you need to be `u:r:vendor_init:s0`.

To run a custom post-exploitation command as root instead of opening an interactive shell, use `--script (command)`; the argument is passed verbatim to `/system/bin/sh -c` (and selinux is not set back to enforcing afterwards).

# Credits
* https://github.com/NebuSec/CyberMeowfia
* https://github.com/LSPosed/LSPrivilege
