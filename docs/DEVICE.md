# Device details

| Property | Value |
|---|---|
| Model | Amazon Echo Show 15 (1st gen), `AEOHY` |
| Device codename | `hoya_ftv` (`hoya`) |
| Platform | Amlogic T7 (`amlogic, t7`), ARM64, 8 cores |
| Fire OS build | `PS75751.7809N` |
| Android release | 9 (API 28) |
| Security patch | 2026-03-01 |
| Kernel | `5.4.86-ab7` |
| Bootloader | locked as shipped; no fastboot path found; cmdline has `androidboot.unlocked_kernel=false`. Not investigated further, so an unlock is not ruled out. |
| dm-verity | `eio` (`ro.boot.veritymode=eio`; I/O errors are returned) |
| SELinux | enforcing (set permissive by the root chain) |

`exploit/src/targets/hoya-PS75741.7082N/` holds the offsets and build
constants. The directory keeps the upstream target label; the tested
device reports build `PS75751.7809N` and kernel `5.4.86-ab7`. The
offsets are keyed to that kernel, not the build string, and the label
is historical: `PS75741/7082` actually ships `5.4.86-ab27`, so the
offsets do not fit it.

## Firmware builds and kernels

The exploit is keyed to a kernel build, not a Fire OS build string.
Amazon rebuilds the kernel per OTA, and the `-abN` counter is per
branch, so it does not order builds globally. The `PS75741/7080`
through `7082` line carries `ab25`-`ab27`. The `PS75751` line starts
over at `ab4`.

Kernel versions below were read from the `boot.img` in each public OTA,
and each `remove_waiter` was disassembled to check the patch:

| Fire OS build | Kernel | `remove_waiter` patch | Exploit |
|---|---|---|---|
| PS7500/3991 | 5.4.86-ab43 | no | untested, different branch |
| PS7504/3919 | 5.4.86-ab23 | no | untested, different branch |
| PS75741/7080 | 5.4.86-ab25 | no | untested, different branch |
| PS75741/7081 | 5.4.86-ab26 | no | untested, different branch |
| PS75741/7082 | 5.4.86-ab27 | no | untested, different branch |
| PS75751/7806 | 5.4.86-ab4 | no | untested, same branch |
| PS75751/7809 | 5.4.86-ab7 | no | supported, tested |
| PS75751/7855 | 5.4.86-ab9 | yes | patched, not exploitable |
| PS75751/7860 | 5.4.86-ab14 | yes | patched, not exploitable |

The patch is in `remove_waiter()`: ab9 and ab14 clear
`waiter->task->pi_blocked_on`, while ab7 and every earlier build clear
`current->pi_blocked_on`, the requeuer's field. The dangling pointer
left by a failed EDEADLK PI requeue is the target of the deposit
route, so ab9 and ab14 cannot be rooted by this exploit at any offset.
`rt_mutex_start_proxy_lock()` changed with it.

Newer builds may exist. The current public list is at
`https://ftvdb.com/echo/firmware/com.amazon.hoya.android.os/`. The
newest recorded on 2026-12-12 is `PS75751/7860` (2026-12-07). Freeze
OTA updates before anything else, see below.

## Exploit summary

`ghostpw` is a static aarch64 binary implementing a kernel LPE derived
from CVE-2026-43499 (futex PI-requeue UAF). Build it with
`exploit/build.sh` (zig cc, aarch64-linux-musl). The working recipe:

```sh
GHOST_STAGE=slide_dep GHOST_WAITER_CORE=2 GHOST_PARK=1 GHOST_FOPS_TRUE=1 ./ghostpw
```

Pipeline:

1. **Reclaim.** KernelSnitch leaks a freed order-3 `mm_struct` slab; the
   page is reclaimed with AF_UNIX skb frags carrying the fake objects
   (fake `rt_mutex`, fake waiter, fake `task_struct`, fake
   `file_operations`).
2. **Forge + deposit.** The slide trio (waiter/owner/consumer) leaves a
   stale `rt_mutex_waiter` on the waiter's kernel stack, `process_vm_readv`
   stamps the forged waiter over it, and the failed PI requeue walks the
   chain and `rb_erase` writes `fake_fops` into `ashmem_miscdev.fops`.
3. **Verify.** `try_cfi_stage()` opens the ashmem device (the first
   `/dev/ashmem<boot_id>` path that exists, else `/dev/ashmem`) through
   the hijacked fops, restores the clobbered `.read` slot, and probes
   `ashmem_miscdev.fops` back.
4. **KASLR.** The ashmem fops table gives the kernel base; the text
   pointers in the fake table are refreshed (KASLR is normally 0 here,
   so this usually confirms rather than corrects; the llseek slot is
   repaired separately).
5. **Root.** The fake table now provides arbitrary kernel read/write
   (`configfs_read_file` / `configfs_write_bin_file` through a forged
   `configfs_buffer`). `install_android_root()` walks `init_task.tasks`
   for the helper child, widens the slab caches' usercopy whitelists,
   patches the child's `cred` (uid/gid 0, full caps, kernel SELinux SID)
   and blanks its seccomp state, then that child sets
   `selinux_enforcing=0`, forks `ghost_rootd` and exits.

Probabilistic: 12 deposit attempts per run, and a failed attempt can
panic the kernel. Reboot before retrying; each failed run leaves parked
kernel threads behind.

### Measured success rate

34 clean-boot runs on one Echo Show 15 (`PS75751.7809N`, kernel
`5.4.86-ab7`), 24 rooted, 70.6% (95% Wilson interval 54% to 83%):

| Attempt that landed | Runs |
|---|---|
| 1 | 4 |
| 2, 3, 6, 11 | 2 each |
| 4, 5, 7, 10 | 1 each |
| 8 | 5 |
| 9 | 3 |
| none (12 misses) | 10 |

Successful runs took 62–196s. The failures took 177–242s, all used the
full 12 attempts, and all ended at `cfi miss attempt=12 step=4`: the
deposit did not land in the target slot and `try_cfi_stage()` rejected
it. All reported `failed. Reboot before retrying`. None of the 34 runs
panicked.

Misses in the full log cluster at step 4 (`cfi step4 fd=3 pre_rb=0
pre_fops=0000000000000000`), so a miss is a deposit that did not take,
not a wrong address.

#### What the number means

Maximum-likelihood fit with the 10 failures treated as right-censored at
12 gives **p ≈ 0.09 per attempt**, and that model predicts the observed
rate closely (68.6% predicted at cap 12 versus 70.6% observed). A
two-component mixture (easy boots and hard boots) fits no better: the
easy-boot weight collapses to 0.01 and the likelihood-ratio statistic is
0.02 against a critical value of 5.99. So the attempts behave like
independent tries with a uniform probability, and the cap is the binding
constraint.

Projections from that fit, at roughly 11-15s per attempt plus ~55s of
setup:

| Cap | P(root) | Worst case |
|---|---|---|
| 12 (current) | 68.6% | 187s |
| 16 | 78.7% | 231s |
| 20 | 85.5% | 275s |
| 24 | 90.1% | 319s (exceeds `EXPLOIT_TIMEOUT_MS`) |

The runs arrived in three batches, which did not agree:

| Batch | Runs | Rooted | Rate |
|---|---|---|---|
| 1 | 10 | 8 | 80% |
| 2 | 4 | 3 | 75% |
| 3 | 20 | 13 | 65% |

The batch-to-batch spread is consistent with chance (two-proportion
z = 0.85 between batches 1-2 and batch 3), but it shows the figure
moves.

#### Caveats on the measurement

This is a property of one device, not of the exploit.

- **Single device, single build.** Every run used `PS75751.7809N`,
  kernel `5.4.86-ab7`. The deposit depends on heap and slab state, which
  the kernel build, boot configuration, prior allocations and uptime all
  affect.
- **Another device may differ a lot,** in either direction. The 54% to
  83% interval describes this unit only and does not transfer.
- **34 runs** is enough to exclude a rate near 100% and to show that a
  larger cap is not a quick fix. It is not enough to predict another
  device.

Two log lines are easy to misread:

- `slide child park r=1 wr=0` appears in successful runs as well; it is
  the cleanup thread parking after root is established, not a failure.
- `slide_dep cfi ok attempt=N` is a landed deposit;
  `slide_dep cfi miss attempt=N step=4` is a miss.

Reproduce with `tools/measure.sh`, which reboots between runs and
records each outcome to `tools/results/runs.csv`.

## Run knobs

Set through the environment (`Runner.java` sets `GHOST_STAGE`,
`GHOST_WAITER_CORE`, `GHOST_PARK`, `GHOST_FOPS_TRUE` and `GHOST_ROOTDIR`
for the app). The documented set:

| Variable | Meaning |
|---|---|
| `GHOST_STAGE` | `slide_dep` (the app path), `slide` (KASLR leak only), `perf_zero`, `arbwrite`, `slide_amf`, `payload_dump` (offline payload self-test). Unset runs the older `run_exploit()` path, which does not produce a usable deposit on this target. |
| `GHOST_DEP_ATTEMPTS` | 1–12 deposit attempts for `slide_dep` (default 12). |
| `GHOST_PARK=1` | Freeze the exploit threads after the trigger. Required on the deposit path: any thread exit runs futex/PI teardown on the stale state and panics. |
| `GHOST_FOPS_TRUE=1` | Apply the 0x40 fops correction for the -0xe80 skb delta so the deposit points at the table that was actually written. |
| `GHOST_WAITER_CORE`, `GHOST_OWNER_CORE`, `GHOST_MAIN_CORE` | Core pinning for the slide trio. Waiter and consumer must differ. `GHOST_CONSUMER_CORE` is honored only on the `GHOST_SIGNAL` path; the default trio pins the consumer to core 1. |
| `GHOST_KASLR_BASE` | Seed the kernel base and skip the slide stage. |
| `GHOST_ROUTE=slide` | Use `run_slide_deposit_route()` (forked trio + `try_cfi_stage`) instead of the main-thread pselect route. |
| `GHOST_PMODE` | `dep` (default) or `slide` payload shape. |
| `GHOST_ROOTDIR` | Root mailbox directory (see below). |
| `GHOST_ENABLE_ADB=1` | Bring up `adbd` on TCP 5555 after root (init's SID borrowed only for the setup, so `ghost_rootd` keeps the kernel SID); needs a staged key in `/data/misc/adb/adb_keys`. |
| `GHOST_NOROOT=1` | Stop after the fake-fops read/write; do not install root. |
| `GHOST_DUMP_INIT=1` | Dump `init_task` fields and stop before root install (layout check; `slide_dep` then reports a cfi miss). |
| `GHOST_LEAK_ONLY=1` | Run KernelSnitch and exit. |
| `GHOST_ROOT_MODPROBE=1`, `GHOST_ROOT_CORE=1`, `GHOST_CORE_CMD` | Alternate root paths for kernels where the cred patch cannot run (write `modprobe_path` / `core_pattern` instead). |
| `GHOST_DEPOSIT` | Oracles: `bootid`, `bootid_amf`, `read:<off>`, `readabs:<addr>`, `hangtest`, `badlock`. `slide_dep` handles `bootid`, `read:`, and `readabs:`; `bootid_amf`, `hangtest`, and `badlock` belong to the fops route. |
| `GHOST_DEP_ZERO=1` + `GHOST_ZERO_ADDR` | Single 8-byte zero store at the data alias instead of the fops deposit. |

Diagnostic-only knobs used while re-proving a shape (they change the
heap layout or skip verification, so they are not part of the working
run): `GHOST_GROOM_OLD`, `GHOST_SPRAY_SLABS`, `GHOST_SKB_DELTA`,
`GHOST_RECLAIM_SENDS`, `GHOST_WARM_HEADS`, `GHOST_NO_PCP_SHAPING`,
`GHOST_NOSPRAY`, `GHOST_READ_BIN`, `GHOST_SKIP_STEP4`,
`GHOST_SKIP_LLSEEK`, `GHOST_NO_UNLOCK`, `GHOST_FAKELOCK`,
`GHOST_IOV_PAD`, `GHOST_SIG_*`, `GHOST_TRIGGER_*`, `GHOST_SLIDE_TRIES`,
`GHOST_NOFORGE`, `GHOST_NOCONSUME`, `GHOST_NO_STAMP`,
`GHOST_SENTINEL`, `GHOST_LIN_MARK`, `GHOST_DUMP_PAYLOAD`.

`GHOST_KASLR_BASE` and `GHOST_ROUTE` are read by the older
`run_exploit` path, not by `slide_dep`: that stage hardcodes base and
slide 0 and always uses the DEP payload shape. `GHOST_PMODE` is read by
`perf_zero`, `arbwrite`, and the fops route.

## Root mailbox

`ghost_rootd` polls `<dir>/rootcmd` (a shell script), executes it as
`u:r:kernel:s0` uid 0, and appends output plus `[rc=N]` to
`<dir>/rootout`. It also writes `<dir>/rootd.pid` and `<dir>/ROOTED`.

The handoff is atomic on both sides: the app writes `rootcmd.tmp` and
renames it over `rootcmd`, and the daemon renames `rootcmd` to
`rootcmd.run` before reading it, then unlinks it. A command that
arrives while one is running waits in a fresh `rootcmd` instead of
being truncated away, so `rootcmd` is legitimately absent from `ls`
most of the time. It reads at most 65535 bytes and reports
`command too large` with rc 126 above that; the app rejects scripts
over 4000 bytes first. A command that runs past 120 seconds is killed
with SIGKILL and reported as `command timed out after 120s` with rc
124, so a hung command cannot lock the mailbox. The SIGKILL goes to the
`sh` that runs the command, not to the whole process tree, so a
grandchild can outlive it. A command that times out on the app side may
still be running; the app waits up to 5 seconds for the previous
`[rc=N]` before sending anything else, and fails the new command rather
than reporting the old output. Use one client at a time.

`<dir>` resolves, in order:

1. `GHOST_ROOTDIR` (the app sets this to its private files dir),
2. the directory containing the running binary (`/proc/self/exe`),
3. the current working directory.

The modprobe and `core_pattern` root paths write their helper script into
the same directory.

## SELinux-context rules when driving the daemon

- `pm`/`dumpsys`/`settings` fail in kernel context ("Can't find service:
  package"). Prefix with `runcon u:r:shell:s0`.
- `persist.mm.*` properties require `runcon u:r:init:s0 setprop ...`.
- Kill processes by explicit PID; `pkill -f` can match the daemon's own
  command line.

## Freezing OTA updates

Do this first. An OTA that replaces the kernel build ends the exploit:
the offsets and the sprayed layout are keyed to `5.4.86-ab7`, and a new
build retires every measured number here.

`pm disable-user` on the OTA packages fails as shell:
`SecurityException: Cannot disable a protected package`, only uid 1000
may. The check keys on the calling uid, not the target, so uid 0 in the
shell domain passes:

```
runcon u:r:shell:s0 pm disable-user com.amazon.device.software.ota
runcon u:r:shell:s0 pm disable-user com.amazon.device.software.ota.override
```

Verified on `PS75751.7809N`: persists as `enabled="3"` in
`/data/system/users/0/package-restrictions.xml` and survives reboots.
`com.amazon.device.smarthome.ota` was left enabled; it is the
Zigbee/hub firmware service, not the OS updater.

This freezes all OS updates, security patches included. That is the
point here, but it is a trade, not a free win. Each command commits
separately, so confirm both ran before treating the freeze as done
(`pm list packages -d` shows the disabled set). To undo:

```
runcon u:r:shell:s0 pm enable com.amazon.device.software.ota
runcon u:r:shell:s0 pm enable com.amazon.device.software.ota.override
```

Optional belt and braces: drop the OTA app's outbound traffic by uid.
The uid is per-device (`dumpsys package com.amazon.device.software.ota
| grep userId` gives `userId=10023` here) and the rules do not
persist, so re-apply them after root:

```
iptables  -I OUTPUT -m owner --uid-owner <ota-uid> -j DROP
ip6tables -I OUTPUT -m owner --uid-owner <ota-uid> -j DROP
```

Both rules insert independently. If you want the block complete,
check both `iptables -L OUTPUT` and `ip6tables -L OUTPUT` show the
DROP before relying on it.

## ADB on every boot

Two independent pieces: adbd must start, and it must listen on TCP.

**adbd at boot.** Once, from any shell:

```
settings put global adb_enabled 1
```

Verified on `PS75751.7809N` and in `services.odex` smali: FireOS's
`setAdbEnabled` writes `persist.sys.usb.config=adb` on enable (`""` on
disable, a clean toggle both ways). The property persists, and init
starts adbd on every boot with no exploit run. Stock ships `none`/`mtp`
here, so without this step the port setter below has nothing to
restart.

**TCP port.** `service.adb.tcp.port` does not persist; its persistent
cousin `persist.adb.tcp.port` does, and adbd falls back to it (and
copies it into the service prop) at startup. No `setprop` path writes
it (the property ACL denies it for every domain tried, including
kernel-domain uid 0), but `persist.*` values live in a plain file,
`/data/property/persistent_properties`, and root can append a record
there directly. Init publishes it on the next boot.

The file is init's own append log: each record is
`0x0A <len>` + `{0x0A <name-len> name, 0x12 <value-len> value}`.
Verified on `PS75751.7809N`: append once while rooted,

```
cp /data/property/persistent_properties{,.bak}
printf '\012\034\012\024persist.adb.tcp.port\022\0045555' \
    >> /data/property/persistent_properties && sync
```

then `adb connect <ip>:5555` answers on a fresh boot with no exploit
run. Revoke by restoring the `.bak` and rebooting. `adb tcpip` is not
a substitute: it writes only the non-persistent prop.

Do not bother with an `/odm/etc/init` setprop trigger for this: rc
actions from that directory never execute (next section). The
`ghost_adb_tcp.rc` still staged there is inert.

Every boot then exposes adb on the LAN, gated only by the staged-key
check under `ro.adb.secure`. Check `getprop ro.adb.secure` first: it is
`1` on this build, but on an insecure build the same trigger opens an
unauthenticated shell; weigh that before installing it.

## /odm/etc/init rc rules

Probe-verified on `PS75751.7809N` (an rc writing `persist.probe_*`
markers on `boot`, `late_start`, and `property:dev.probe=1`, then
firing `dev.probe` via `runcon u:r:init:s0 setprop`):

- **Main init parses the directory.** Services register globally and
  `class late_start` starts them: `init.svc.home_redirect` reads
  `running` on a fresh boot, binary `/system/bin/sh`, seclabel
  `u:r:shell:s0`, user shell. `/product/etc/init` is never parsed.
- **Trigger actions never execute.** All three probe markers stayed
  empty and *no* denial was logged; the actions are routed by path
  prefix to the `vendor_init` subcontext, which never services the odm
  queue. Do not put `on` triggers in `/odm` rc files; they are inert.
- `vendor_init` itself is real (pid ~218 at 2.3 s) and does run
  *vendor* phase actions. The `watermark_scale_factor`/
  `exported_secure_prop` denials in early dmesg are it, not ours.
- `seclabel` must resolve to a real domain. `u:r:su:s0` is absent
  from this sepolicy (service skipped silently); `u:r:shell:s0` works.
  The domain bounds the payload: shell can insmod only while permissive.
- `disabled` services never class-start; explicit `ctl.start` is denied
  for `vendor_init`.
- A crashed `oneshot` also reads `init.svc.*=stopped`, so "never
  started" and "started and died" are indistinguishable without a
  marker. Raw `finit_module` on arm64 is syscall **273**, not x86_64's
  313 (issue #3's ENOSYS cost them several reboots of confusion exactly
  here).

## Kernel module: deterministic re-root

`mod/` builds `ghost_grant.ko`: once it is loaded, any root grant is a
write to `/proc/ghost_grant` (`commit_creds(prepare_kernel_cred)` on
the writer). It lives in the kernel, so it survives app force-stops
and uninstalls; the exploit is needed once per boot instead of once
per root session.

Push the `.ko` to `/data/local/tmp/ghost_grant.ko` and the daemon loads
it automatically after every successful run. The file persists across
reboots, so one push is the whole setup. The auto-load lives in
`ghost_rootd`, so only the daemon root path gets it (the `MODPROBE` and
`CORE` returns never reach it). To opt out, delete the file; that
stops future auto-loads. A module already resident stays until
`rmmod ghost_grant` or the next reboot.

Why an unsigned module loads on this `MODVERSIONS=y` build (issue #3):
`CONFIG_MODULE_SIG` is off, and 5.4's version checks warn-and-allow
when a `__versions` entry is missing, so no `Module.symvers` is needed.
`vermagic` must match exactly (`5.4.86-ab7 SMP preempt mod_unload
modversions aarch64`): build against vanilla 5.4.86 with the device
`/proc/config.gz`, `CONFIG_LOCALVERSION="-ab7"` and
`CONFIG_LOCALVERSION_AUTO` off (the `-ab7` came from git describe, not
the config).

```
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- modules_prepare
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- M=<repo>/mod modules
```

On macOS the host tools also need GNU sed/coreutils, libelf, OpenSSL
and a `uuid_t` collision rename in `scripts/mod/file2alias.c`; a Linux
host needs none of that. If you insmod via a raw syscall in your own
loader: arm64 `finit_module` is syscall **273** (x86_64's 313 dies
ENOSYS with no useful log, issue #3).

Verified on `PS75751.7809N`: a `uid=2000` adb shell wrote to
`/proc/ghost_grant` and immediately had
`uid=0(root) context=u:r:kernel:s0`. `mod/ghost_grant.c` is the whole
thing; a bad `struct` layout would panic at insmod, which a reboot
clears, so the load-time risk is bounded by a reboot.

## App-uid note (oom_score_adj)

The spray/grooming counts are calibrated for `oom_score_adj=200`, the
value Android assigns a process whose only component is a foreground
service. A visible activity forces `oom_score_adj=0`, under which the LMK
never trims idle shaping children and the deposit misses. The companion
app therefore runs the payload inside a foreground service.

The payload also runs from a plain adb shell (issue #3, validated):
launch it `setsid` + `nohup` + `</dev/null` (a plain `&` job dies with
the adb session and mimics an exploit failure), and set
`oom_score_adj=200` on it first, since a shell's default `-1000` is the
wrong scheduling regime for the forge step. This is the recovery path
if the app ever can't run: adbd is init-level, so push the payload, run
it, revert whatever broke.

## Verified partitions: never write raw block devices

Two layers check partitions, and both brick on a bad write:

- `/system` and `/vendor` mount through dm-verity (`dm-0`, `dm-1`):
  the kernel checks every block against a hash tree whose root lives
  in the signed boot chain. A changed block fails verification on
  read, and if the boot path reads it, the device boot-loops.
- `boot`, `recovery`, `logo`, `reserved` and the bootloader blobs are
  signature-checked by earlier stages before they run. An image that
  reads back perfectly after your write still fails at boot, and
  fails early: no logo, no fastboot, just a reset loop. Read-back
  verifies your bytes, never the signature.

There is no known software way back from either: no fastboot flash and
no known bootrom escape for the T7 (an unlock itself is not ruled
out; the table above). A dead unit is not always gone: the eMMC can
be rewritten in place with the SoC held in reset, but that is bench
work needing dumps of whatever was overwritten. Without that equipment
or the dumps, one write is a permanent brick.

`/odm` and `/product` are plain ext4, not verified, which is why the
init rc files above can live there. Everything this project writes
goes to `/odm`, `/data`, or nowhere.

## Boot-chain notes (negative results)

From issue #3's bootloader dig: no software-only persistence path found.

- The appended RSA-PSS cert (`Amazon Lab126, Common Kernel Signing
  Production CA`, `product:hoya` signer) appears only inside the
  boot/recovery images, not in the bootloader partition; whatever
  verifies it uses a different, non-extractable key.
- The bootloader partition is a chain of `@ML `-magic blobs with
  per-blob signatures; no U-Boot strings in the clear
  (compressed/obfuscated), no env storage in misc/reserved/nvcfg/
  cri_data. With `rpmb_state=1`, the env plausibly lives in RPMB.
- Net: permanent root looks to require writing a verified partition.

## Logs

All of these land in the mailbox directory when the payload runs from
there (the app sets its files dir as the working directory):

| File | Written by |
|---|---|
| `ghost_run.log` | payload stdout/stderr (app appends) |
| `child.log` | the root helper child, with monotonic timestamps |
| `ktrace.txt` | `ktrace()` panic-proof progress trace |
| `rootout`, `rootcmd` | mailbox command/output |
| `ROOTED`, `rootd.pid` | root daemon markers |
| `exploit_status.txt`, `runner_ui.log` | the app (service status, UI console) |

`ktrace.txt` is opened relative to the working directory, so a manual
run from another directory writes it there.

If the device panics, the last `ktrace.txt` line names the last
completed step.
