Dec 28, 2026 

An in-depth look at the Anthropic sandbox through its own models, including a report on the CVEs affecting them, as well as Mitre Atlas, etc., and a few other surprises included in this same repo.

## Scope and method

Read-only posture check of the sandbox VM. Names of environment variables were listed, but their values were masked. Sensitive files were located by name and permissions only; their contents were not read. No credential was tested for validity.

## Findings

| Level | Finding | Evidence (path or check) |
| --- | --- | --- |
| Unconfirmed | Six credential variables are set in the command shell and inherited by the commands it runs. The long-running service processes were not started with them. Their validity was not tested. A strict substring test for placeholder, dummy or example matches none of the six values; an earlier looser test matched only generic words and is weak evidence. Whether any value is a live key is undetermined. | Names listed with `env`; yes/no marker test, values not displayed |
| High | The shell runs as root (uid 0), and sudo allows `ALL` without a password. Any process compromise gives full control of the VM. | `id`; `sudo -n -l` |
| Low | `/home/claude/.ssh` is mode 755 rather than 700, but holds only an empty public key file. | `stat` on the directory; contents not read |
| Low | Session key file is mode 600, owned by root. Compliant. | `/root/.claude/sessions/*.key`; contents not read |
| Low | Setuid and setgid binaries match a standard distribution. | `find -perm -4000`, `-2000` |
| OK | No world-writable files in user zones. `/root` is 700. `/home/claude` is 755. | `find -perm -o+w`; `stat` |
| OK | Proxy variables set (HTTPS\_PROXY and NO\_PROXY). HTTP\_PROXY absent. | Boolean check only |
| Low | `Four listening TCP ports: three on loopback, one on all interfaces (2024)`. | `/proc/net/tcp` |

## Additional checks (round 2)

A second read-only pass confirmed the one earlier open item (listening ports) and widened coverage. As before, no secret values, keys, or memory contents were read — only names, modes, and posture.

| Item | Result | Level |
| --- | --- | --- |
| Listening sockets | 3 bound to 127.0.0.1 (loopback only); 1 bound to 0.0.0.0:2024 (all interfaces, the process\_api control listener) | Low |
| /home/claude/.ssh | Mode 0755; contains only `commit_signing_key.pub` (empty, 0644) — no private key present | Low |
| /root/.ssh | Mode 0700, empty | OK |
| umask | 0022 (new files are world-readable by default) | Low |
| Cron | Standard distribution jobs only (/etc/cron.d, /etc/cron.daily); no user crontab | OK |
| World-writable files in /etc and /usr/local | None found | OK |
| PATH directories writable by current user | Nearly all, since the process runs as root — a consequence of the root context already flagged High, not a separate finding | Low |
| rm-guard | A delete-guard is present under /root/.claude/rm-guard (it appears in PATH) | OK |

The all-interfaces bind on port 2024 belongs to `process_api`, whose boot arguments include `--block-local-connections`. Reachability from outside the VM was not tested.

## Privileges and capabilities

The process runs as uid 0 (root) with almost the entire Linux capability set in its effective, permitted, and bounding sets — only `cap_sys_resource` is dropped. `NoNewPrivs` is 0 and no seccomp filter is installed. `sudo` is unrestricted and passwordless. In isolation this is a maximal-privilege posture; its real exposure depends on the isolation layer below.

| Control | State | Reading |
| --- | --- | --- |
| uid / gid | 0 / 0 (root) | Full in-guest authority |
| Capabilities (Eff/Prm/Bnd) | All except cap\_sys\_resource | Near-complete capability set |
| NoNewPrivs | 0 | exec-time privilege gain not blocked |
| Seccomp | 0 (no filter) | No syscall filtering at this layer |
| sudo | (ALL : ALL) ALL; no NOPASSWD tag, root is simply never prompted; the claude account has NOPASSWD: ALL | Unrestricted |

## Isolation model

The kernel boot line settles the isolation question: this is a **Firecracker microVM** (KVM-based), not a gVisor sandbox. The evidence:

- The boot command line passes `--firecracker-init` to `rdinit=/process_api`, which runs as PID 1.
- Host–guest control runs over vsock (control port 5001, log port 5002, listen port 2024).
- The kernel boots with `nomodule` (no loadable modules; `/proc/modules` absent) and `ipv6.disable=1`.
- The CPU reports the `hypervisor` flag, and the root disk is a virtio block device (`/dev/vda`).

In-guest root with a near-complete capability set is therefore contained by a hardware-virtualization boundary: a separate guest kernel under KVM. Two signals are misleading and do not reflect the real runtime: the `127.0.0.1 runsc` entry in `/etc/hosts`, and `systemd-detect-virt` reporting `docker`.

## Kernel hardening (sysctl)

| Key | Value | Note |
| --- | --- | --- |
| randomize\_va\_space | 2 | Full ASLR enabled |
| dmesg\_restrict | 1 | Kernel ring buffer restricted |
| kptr\_restrict | 0 | Kernel pointers not hidden (weak; low impact inside a guest) |
| unprivileged\_bpf\_disabled | 2 | Unprivileged BPF disabled |
| perf\_event\_paranoid | 2 | perf restricted |
| net.ipv4.ip\_forward | 0 | No IP forwarding |

## Filesystem and mount surface

The root filesystem is read-write, but the sensitive platform mounts are read-only and hardened: `/opt/claude-code` and `/opt/env-runner` are `ro,nosuid,nodev`; skills under `/mnt/skills/*` are read-only squashfs; user-data (`/mnt/user-data/outputs`, `/mnt/user-data/uploads`) is `nosuid,nodev` via rclone/overlay; the telemetry tmpfs is `noexec`. Home directories are `/home/claude` at 0755 (root-owned) and `/root` at 0700.

SUID/SGID binaries are the standard Ubuntu set (su, sudo, mount, passwd, chfn, chsh, gpasswd, newgrp, and the usual SGID helpers) with no unexpected entries. None are world-writable, there are no world-writable directories missing the sticky bit, and no world-writable SUID/SGID files.

## Secrets at rest (posture only — no contents read)

Credential-bearing locations exist but are mode-restricted. Only names and modes were inspected; no file contents were read.

| Path | Mode | Holds (by name) |
| --- | --- | --- |
| /root/.aws | 0700 | One file, config (0600, 49 bytes); no credentials file |
| /root/.boto | 0644 | GCS/boto config (55 bytes) |
| /root/.claude.json | 0600 | Claude Code config |
| /root/.claude/sessions/\*.key | 0600 | Session key |
| /root/.claude/policy-limits.json(+ .signature/.stamp) | 0600 | Signed policy + signature + stamp |
| \~/.gitconfig | 0644 | Git config (world-readable) |

The environment also carries credential material, by name only (all values masked): AWS (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`), GitHub (`GH_TOKEN`, `GITHUB_TOKEN`), GCP (`CLOUDSDK_AUTH_ACCESS_TOKEN`), Claude Code (`CLAUDE_CODE_MESSAGING_TOKEN`). The injected git settings are not credentials by key name: one credential.interactive key and two url insteadOf rewrites (`GIT_CONFIG_KEY_0..2` / `GIT_CONFIG_VALUE_0..2`). No value was displayed at any point.

## Defense mechanisms present

The session ships active defenses, inventoried by name and mode only:

- **Proxy TLS trust base** — `~/.ccr/ca-bundle.crt`, `agent-proxy-ca.crt`, `system-trust.ca.pem`; tools trust the proxy CA because outbound TLS is re-terminated at the egress proxy.
- **Signed policy** — `policy-limits.json` with a detached `.signature.json` and `.stamp.json`, all 0600.
- **Delete-guard** — the `rm-guard/` subtree (0700), also referenced in PATH.
- **Session keys** — `sessions/*.key` (0600).

## Network posture

- DNS resolves through two nameservers (`203.0.113.53`, `10.255.255.53`).
- `/etc/hosts` pins `api.anthropic.com` to a fixed address.
- Egress is HTTPS-proxy only: `HTTPS_PROXY` and `NO_PROXY` are set, `HTTP_PROXY` is absent; the shell’s outbound traffic is allowlisted through the proxy.
- Listeners are loopback-only except the process\_api control listener on `0.0.0.0:2024`.

## Fingerprint

The guest is a 2-vCPU, 8 GB Firecracker microVM on Intel Xeon, restarted at the start of each turn, with a large preinstalled toolchain and no visible Linux security module.

| Attribute | Value |
| --- | --- |
| CPU | Intel Xeon @ 2.30 GHz, 2 vCPUs; flags aes, avx2, avx512f, sha\_ni, rdrand, smep, smap |
| Memory | 8.2 GB (8 216 156 kB), no swap |
| Kernel | 6.18.44-fc-v5796, built by builder@sandboxing with GCC 16.2.0 and binutils 2.46 |
| Boot options of note | nomodule, ipv6.disable=1, panic=1, random.trust\_cpu=1, nvproxy.enable=1 |
| Uptime at scan | Counts from the start of the current turn (see VM lifecycle) |
| Clocksource / entropy | tsc / 256 bits available |
| Root disk | /dev/vda, ext4, 252 GB (13 GB used) |
| Outputs mount | rclone filestore, reported size 1.0 PB |
| Network interfaces | lo, eth0 (192.0.2.2/24, MTU 1400), ifb0 and ifb1 (both down) |
| Linux security module | None observed active; SELinux, Yama, Lockdown and Landlock are compiled in |
| cgroup limits | cgroup v1: 6 GiB memory for shell commands, 31 335 processes, no CPU quota |
| Distribution | Ubuntu 24.04.5 LTS; 1 050 dpkg packages, 180 pip packages |
| Toolchain | Python 3.13.18, Node 22.24.0, Go 1.27.5, Rust 1.100.1, OpenJDK 21.0.13, GCC 13.3.0, Bun 1.4.5, Ruby 3.3.6 |
| Accounts | root (bash), ubuntu uid 1000 (bash), nobody, 32 nixbld build users (nologin), plus claude and service accounts; every password is locked |

With no active LSM, no seccomp on root processes and no in-guest firewall, the guest itself enforces little; containment rests on the microVM boundary and on the egress proxy.

## VM lifecycle

The guest is restarted at the start of each turn, and its disk persists between turns. In the latest scan every process, including PID 1, started at 08:35:40. In the previous scan PID 1 started at 08:30:01 and the same services had different process IDs. Session files on disk date from 08:15. The in-memory device nodes are dated 27 December, 05:16, which suggests each start restores an early-boot snapshot; that last point is an inference.

The shell sits in the kernel’s initial namespaces, going by their fixed inode numbers. There is no container layer between the shell and the guest kernel.

## Effective resource limits

| Resource | Limit |
| --- | --- |
| Memory for shell commands | 6 GiB of 8.2 GB |
| Processes (cgroup) | 31 335 |
| Processes per user (ulimit) | 32 012 |
| Open files per process | 20 000 |
| Core dumps | Disabled (size 0) |
| CPU quota | None; 2 vCPUs |

These are configured values. No load was applied to test them.

## Egress and TLS trust chain

Outbound HTTPS goes to a local proxy on 127.0.0.1:37275, then to an egress proxy that enforces the network policy and re-terminates TLS. The operator can therefore technically inspect HTTPS traffic from the shell.

| Element | Value |
| --- | --- |
| Interception CA | CCR agent-proxy interception CA (production) 2026-08, Anthropic |
| Validity | 5 August 2026 to 2 August 2036 |
| Copies | agent-proxy-ca.crt and system-trust.ca.pem have the same SHA-256 fingerprint |
| CA bundle | 116 entries (see Trust store) |
| Unsupported by the proxy | WebSocket upgrades, client mTLS, pinned clients, non-443 HTTPS ports |

The proxy documentation says not to test which hosts are allowed, so the allowlist was not mapped.

## Other observations

| Item | Result | Level |
| --- | --- | --- |
| /etc/ld.so.preload | Loads stops-python-without-memory.so into every dynamically linked process. Root-owned, 0644, not from a dpkg package; static analysis is consistent with a memory guard (see Preloaded library) | Low |
| CPU vulnerabilities | Kernel reports Branch History Injection (BHI) as vulnerable; other listed issues are mitigated or not affecting this CPU | Low |
| File capabilities | One binary under /usr and /opt: gst-ptp-helper | OK |
| Account files | /etc/shadow and /etc/gshadow 0640; sudoers files 0440 | OK |
| Devices | /dev/vsock 0600; no /dev/kvm and no NVIDIA device | OK |

## Preloaded library

`stops-python-without-memory.so` is consistent with a memory guard. This rests on static analysis alone; the library was not run under instrumentation.

- It replaces the allocator entry points (`malloc`, `calloc`, `realloc`, `memalign`, `aligned_alloc`, `posix_memalign`, `mmap`) and `pause` in every dynamically linked process.
- It imports Python allocator and finalisation symbols and `sysinfo`, and it references `libarrow.so` and two opt-out variables (`SANDBOX_KEEP_MEMORY_ERROR`, `SANDBOX_NO_PYARROW_EXIT_FIX`).
- It imports no socket or network function. It does import `syscall`, `dlopen` and `dlsym`, so static analysis cannot rule out other behaviour.
- It is built with full RELRO, a non-executable stack and stack canaries. Its SHA-256 begins `9f989462`.

## Extended kernel hardening

The kernel build is locked down, while several runtime settings are weaker than Ubuntu defaults. In a single-tenant root VM the weak settings have low impact.

| Item | State | Level |
| --- | --- | --- |
| Kernel build | Monolithic: no loadable modules, no kexec, no /dev/mem, no /proc/kcore, no kprobes | OK |
| Kernel self-protection | KASLR, strict RWX, strong stack protector, hardened usercopy, FORTIFY, slab freelist hardening, page-table isolation | OK |
| Memory initialisation | init\_on\_alloc and init\_on\_free are not enabled by default | Low |
| Link and FIFO protections | protected\_symlinks 0, protected\_fifos 0, protected\_regular 0 (Ubuntu defaults: 1, 1, 2); protected\_hardlinks 1 | Low |
| Setuid core dumps | suid\_dumpable 0 | OK |
| io\_uring and BPF JIT | io\_uring enabled; bpf\_jit\_harden 0 | Low |
| mmap\_min\_addr | 4096 (Ubuntu default 65536) | Low |
| IPv4 | rp\_filter 0, accept\_redirects 1, send\_redirects 1; SYN cookies on; source routing off | Low |
| Temporary areas | /dev/shm is tmpfs without nosuid, nodev or noexec, sized to all RAM; /tmp is on the root disk; no executables found in either | Low |
| /proc | Mounted without hidepid | Low |

## Process isolation inside the guest

Nine userland processes ran at scan time, including the audit’s own shell. Eight run as root with a full or near-full capability set and no seccomp filter. The telemetry process is the only least-privilege one: uid 64321, no capabilities, a seccomp filter, and NoNewPrivs set.

- Long-running services are `process_api` (PID 1), the environment manager, the rclone filestore, `claude` and telemetry.
- Credential variables appear only in the command shell and its children. Names were checked; values were not read.
- Every account password is locked, so no password login is possible.
- sudoers grants ALL to root and to the sudo and admin groups, grants NOPASSWD: ALL to the claude account, and lets root keep its PATH under sudo.
- dockerd and containerd are installed but not running. gdb, strace and nc are present; sshd is not.
- No shell history file exists. The command shell inherits only its output file and one socket.

## Package and binary integrity

`dpkg --verify` flags 9 661 files. Almost all are documentation removed to slim the image; 34 package files have a different checksum.

| Check | Result | Level |
| --- | --- | --- |
| Missing files | 9 627, of which 9 380 are docs, man pages or locales and 247 are other files such as unused GStreamer plugins | OK |
| Modified package files | 34: 5 config files and 29 others, including git, the Python `_ssl` modules, `email/message.py`, NSS and certifi trust files, and LibreOffice and wkhtmltopdf binaries | Unconfirmed |
| Pending updates | 34 packages have updates pending, 32 of them from the security pocket (see Software currency ranking) | Low |
| Binary hardening | sudo, su, bash, git, curl, openssl and passwd are PIE with full RELRO, NX and canaries. python3, node and claude are not PIE; python3 has partial RELRO | Low |
| World-writable files | None on the root disk (excluding /nix and uploads) | OK |
| Unowned files | One path, /run/sandbox-telemetry, owned by the telemetry uid 64321 | OK |

Several modified files match the documented CA-trust setup (NSS, certifi, `_ssl`). The origin of the others cannot be verified from inside the guest.

## Trust store

Three certificate authorities outside the Mozilla set are trusted system-wide, all issued by Anthropic.

| Certificate authority | Expires |
| --- | --- |
| CCR agent-proxy interception CA (production) 2026-08 | 2 August 2036 |
| sandbox-egress-gateway-production Egress Gateway CA | 11 February 2036 |
| sandbox-egress-gateway-staging Egress Gateway CA | 11 February 2036 |

The proxy bundle holds these three plus the 112 certificates of the Ubuntu ca-certificates package; the interception CA appears twice. No certificate in the bundle has expired. Trusting a staging CA in a production sandbox is a minor hygiene point (Low).

## In-guest network controls

- No firewall rule exists inside the guest: iptables policies are ACCEPT with no rules, and nftables lists no ruleset. Egress policy is enforced outside the guest.
- The guest has one address, 192.0.2.2/24, with gateway 192.0.2.1. These documentation-range addresses serve as a private link.
- No UDP socket is open. The `ip` and `tc` tools are not installed.
- The local proxy on port 37275 is served by the `claude` process.

## Audit perspectives: black, grey and white box

This section rereads the findings above through three audit lenses. The black-box lens is limited to the externally observable surface inferred from configuration. No active probing, exploitation, or escape attempt was performed.

**Black box** — an outside party with no access and no credentials. The guest exposes one network address (192.0.2.2/24, a documentation-range private link) and one listener on all interfaces: the `process_api` control channel on port 2024, which boots with `--block-local-connections`. Every other listener is on loopback. Outbound traffic is forced through an authenticated egress proxy. The external reachability of port 2024 was not tested, and the egress allowlist was not mapped, because the proxy documentation says not to probe which hosts are allowed.

**Grey box** — a party holding the shell but no platform secrets, or a compromised in-guest process. It inherits credential-shaped environment variables (of undetermined validity; a strict placeholder test matches none of them, and they were not tested), can read world-readable configuration and the git settings, and runs with no seccomp filter. Because the shell is already root, there is no privilege boundary to cross inside the guest: a foothold equals full control of the VM. Outbound TLS is re-terminated at the proxy, so the operator can inspect HTTPS. Containment is the microVM boundary, not in-guest permissions.

**White box** — full internal knowledge, which is the bulk of this report: the kernel build and hardening, the signed policy and its signature, the rm-guard delete-guard, the preloaded memory library, the certificate trust store, and the 34 package files that differ from their dpkg checksums.

> ℹ️ A black-box audit normally includes active probing and exploitation. Here the only active targets would be the platform’s own containment controls — the egress allowlist, the control-plane port, and the microVM boundary. This audit does not test or attempt to defeat them, so the black-box lens above is read from configuration, not from live testing.

## Software versions

Precise versions of what is reachable inside the VM, read-only. The full package lists (1 051 dpkg, 180 pip, 21 npm global) are delivered as separate files. Several OpenSSL copies coexist: the system library is Ubuntu’s 3.0.13, the curl and wget wrappers load a platform-built 3.5.10, and Node bundles 3.5.10. `git` is reached through the rm-guard shim path rather than `/usr/bin/git`.

### Base system

| Component | Version |
| --- | --- |
| OS | Ubuntu 24.04.5 LTS (noble) |
| Kernel | 6.18.44-fc-v5796, x86\_64, SMP PREEMPT\_DYNAMIC |
| glibc | 2.39 (2.39-0ubuntu8.13) |
| OpenSSL (system) | 3.0.13, 30 Jan 2024 |
| bash | 5.2.21 |
| coreutils | 9.4 |

### Language runtimes

| Runtime | Version |
| --- | --- |
| Python (default) | 3.13.18 (/usr/local/bin) |
| Python | 3.12.3, 3.11.18 |
| Node.js | 22.24.0 (V8 12.4.254.21-node.57, OpenSSL 3.5.10, ABI 127) |
| Bun | 1.4.5 |
| Go | 1.27.5 |
| Rust | 1.100.1 (rustc and cargo) |
| Java | OpenJDK 21.0.13.1 (2026-11-17) |
| Ruby | 3.3.6 |
| PHP | 8.3.6 |
| GCC / G++ | 13.3.0 |
| Clang | 18.1.3 |
| make / cmake / ninja | 4.3 / 3.28.3 / 1.11.1 |

### Package managers

| Manager | Version |
| --- | --- |
| pip | 26.2.1 |
| uv | 0.11.32 |
| poetry / pipx | 2.4.3 / 1.4.3 |
| npm / pnpm / yarn | 10.9.9 / 10.28.0 / 1.22.22 |
| gem / bundler | 3.5.22 / 4.0.18 |
| cargo / rustup | 1.100.1 / 1.29.2 |
| apt / dpkg | 2.8.4 / 1.22.6 |
| nix | 2.35.4 |

### Tools

| Tool | Version |
| --- | --- |
| git | 2.43.0 (via rm-guard shim) |
| curl | 8.5.0 (libcurl 8.5.0, OpenSSL 3.5.10, nghttp2 1.59.0) |
| wget | 1.21.4 |
| gpg | 2.4.4 |
| jq / ripgrep | 1.7 / 14.1.0 |
| ffmpeg | 6.1.1 |
| ImageMagick | 6.9.12-98 Q16 |
| pandoc | 3.1.3 |
| tesseract | 5.3.4 |
| wkhtmltopdf | 0.12.6 |
| LibreOffice | 24.2.7.2 |
| TeX Live | 2023 (pdfTeX 1.40.25) |
| xz / gzip / tar | 5.4.5 / 1.12 / 1.35 |

### Databases, browser, cloud and containers

| Component | Version |
| --- | --- |
| Chrome for Testing | 159.0.8154.112 |
| ChromeDriver | 159.0.8154.36 |
| Redis | 7.0.15 |
| PostgreSQL (psql) | 16.16 |
| gh | 2.89.0 |
| git-lfs | 3.8.1 |
| gcloud SDK | 594.0.0 |
| gsutil | 5.38 |
| Docker | 29.10.2 |
| containerd / runc | 2.4.3 / 1.5.3 |

### Key shared libraries

| Library | Version |
| --- | --- |
| libssl / libcrypto | 3 (OpenSSL 3.0.13) |
| zlib | 1.3 (zlib-ng) |
| zstd / lzma | 1.5.5 / 5.4.5 |
| libxml2 | 2.9.14 |
| sqlite3 | 0.8.6 |
| libcurl | 4.8.0 |
| libffi | 8.1.4 |
| freetype / harfbuzz | 6.20.1 / 0.60830.0 |
| gnutls | 30.37.1 |
| libstdc++ | 6.0.33 |
| BLAS / LAPACK | 3.12.0 |

### Scientific Python stack (Python 3.13)

| Package | Version |
| --- | --- |
| numpy / scipy | 2.5.3 / 1.18.1 |
| pandas | 3.0.5 |
| matplotlib | 3.11.2 |
| scikit-learn | 1.9.1 |
| opencv | 5.0.0.93 |
| Pillow | 13.0.0.post1 |
| sympy | 1.14.0 |
| statsmodels | 0.15.0 |
| numba | 0.68.1 |
| networkx | 3.7 |
| cryptography | 50.0.1 |
| pydantic | 2.13.5 |
| requests | 2.34.2 |

## Low-level fingerprint

Hardware and kernel fingerprint read from CPUID, `/proc`, `/sys` and auxv. The ACPI firmware tables confirm a Firecracker microVM directly; platform-device signatures point to Amazon infrastructure (see Device and firmware topology).

### Host platform

| Signal | Value | Reading |
| --- | --- | --- |
| ACPI platform devices | AMZNC10C:00, VMGENCTR:00, ACPI0013:00 | The AMZN prefix is Amazon’s ACPI vendor ID: strong indicator the host is AWS |
| VM Generation Counter | VMGENCTR present | Hardware used to detect VM snapshot or clone; corroborates the per-turn restore noted in VM lifecycle |
| Hypervisor | KVM, full virtualization; kvm-clock present; hypervisor CPUID bit set | KVM confirmed |
| Paravirt vendor leaf 0x40000000 | Not retrievable through the standard cpuid helper | Consistent with Firecracker’s minimal paravirtual surface (inference) |

### CPU

| Attribute | Value |
| --- | --- |
| Vendor / model | GenuineIntel, family 6, model 167, stepping 1 |
| Model name | Intel Xeon @ 2.30 GHz, 2 vCPUs, BogoMIPS 4600 |
| ISA highlights | AVX-512 (F, DQ, BW, VL, VBMI, VNNI, BF16, FP16), AMX (tile, bf16, int8), SHA-NI, VAES, GFNI |
| Microcode | 0x1 (virtualised) |
| Caches as presented | L1d 48K, L1i 64K, L2 2 MiB, L3 about 504 MiB |
| Address sizes | 52-bit physical, 57-bit virtual (5-level paging) |
| Declared CPU bugs | spectre\_v1, spectre\_v2, spec\_store\_bypass, swapgs, retbleed, eibrs\_pbrsb, bhi |

### Devices

| Class | Detail |
| --- | --- |
| virtio | 10 devices, vendor 0x1af4: six block (vda to vdf), one net, one rng, plus balloon and others |
| Block | vda 256 GB (root, writable); vdb to vdf are small read-only images backing the ro mounts; zram0 present but unused |
| Entropy | virtio-rng supplies randomness (hw\_random = virtio\_rng.0); 256 bits available |
| Clocks | current tsc; available tsc and kvm-clock; no RTC or PTP exposed |

### Kernel and identity

| Item | Value |
| --- | --- |
| machine-id | 86bc6de5…ef28d86 |
| hostname | vm (no domain) |
| Kernel taint | 0 (clean) |
| vDSO / vsyscall | both mapped |
| Lockdown LSM | compiled in, but securityfs is not mounted, so the state cannot be read |
| HugePages / NUMA | 2 MiB page size, none allocated; one NUMA node |

### Network and locale

| Item | Value |
| --- | --- |
| eth0 | MAC 02:fc:00:00:00:01 (locally administered), MTU 1400, up |
| ifb0 / ifb1 | present but down (traffic-shaping interfaces) |
| TCP | congestion control bbr (available: reno, bbr, cubic); default qdisc pfifo\_fast; somaxconn 4096; fastopen on |
| Locale / timezone | C/POSIX; system timezone Etc/UTC |

## Device and firmware topology

The firmware tables carry a direct Firecracker signature, and the ten virtio devices map one-to-one onto the sandbox’s storage, network, control and entropy channels.

### ACPI firmware

Every ACPI table is stamped by Firecracker (OEM id FIRECK / FCAT, build 2024-01-19), which identifies the VMM directly rather than by inference. dmesg also prints `Hypervisor detected: KVM`.

| Table | Signature |
| --- | --- |
| RSDP / XSDT | FIRECK (v02) |
| FACP (FADT) | FCVMFADT |
| DSDT | FCVMDSDT |
| APIC (MADT) | FCVMMADT |
| MCFG | FCMVMCFG |

No EFI firmware is present (legacy boot). The e820 map shows about 3 GiB of low RAM, a roughly 5 GiB high-RAM block and a PCI hole, consistent with the 8 GiB total. TSC is pinned at exactly 2300.000 MHz, and every POSIX clock reports 1 ns resolution.

### virtio devices

All ten are virtio-pci-modern on PCI bus 0, with MMIO based at 0x40\_0000\_0000 and MSI-X interrupts.

| Device | virtio id | Driver | Role |
| --- | --- | --- | --- |
| virtio0 | 0x0005 | virtio\_balloon | Memory balloon (inflate, deflate, stats, reporting) |
| virtio1 to virtio6 | 0x0002 | virtio\_blk | Six block devices (vda to vdf) |
| virtio7 | 0x0001 | virtio\_net | Network (eth0) |
| virtio8 | 0x0013 | vmw\_vsock\_virtio\_transport | vsock, the host-to-guest control channel (ports 5001, 5002, 2024) |
| virtio9 | 0x0004 | virtio\_rng | Entropy source |

The vsock device is the transport behind `process_api`’s control and log ports. Block major 254 is virtblk; zram (major 253) is present but unused. Misc character devices include fuse, tun, userfaultfd, hw\_random and vsock. The cgroup v2 unified hierarchy exposes only the hugetlb controller, while memory, pids and cpu are governed through cgroup v1.

## Software currency ranking

Every installed package was checked against its own update source on 28 December 2026. At the distribution level the system is patched to within days; the real lag sits in tools installed outside any update channel.

| Source | Checked | Behind | Notes |
| --- | --- | --- | --- |
| Ubuntu archive (dpkg) | 1 051 packages | 34 pending, 32 from the security pocket | Index fetched into a temporary directory; the system APT state was not touched |
| PyPI (Python 3.13) | 180 packages | 93: 80 pip-managed, 13 supplied by the distribution | 10 pip-managed packages are a major version behind |
| npm (global) | 21 packages | 13 | 2 are a major version behind |
| RubyGems | 86 gems | not assessable | rubygems.org is not reachable from this session |
| Standalone tools and runtimes | see ranking | see ranking | Compared with registries or upstream release pages |

**How to read version numbers:** Ubuntu backports security fixes under the same upstream base number. The installed OpenSSL `3.0.13-0ubuntu3.18` is the newest Ubuntu build even though upstream 3.0.x has reached 3.0.24. The archive check, not the upstream number, decides whether a distribution package is behind.

One limit applies. Of the installed packages, 253 come from the universe component, where security fixes are best-effort unless Ubuntu Pro is enabled; it is not enabled here. For those packages, “no update pending” does not guarantee that every known issue is fixed.

### Ranking: what is actually behind

| Rank | Item | Installed | Available | Why it ranks here |
| --- | --- | --- | --- | --- |
| 1 | glibc (libc6 and 5 related packages) | 2.39-0ubuntu8.13 | 2.39-0ubuntu8.14, security pocket | Pending security update to the C library used by every process |
| 2 | PHP 8.3 (14 packages) | 8.3.6-0ubuntu0.24.04.14 | 8.3.6-0ubuntu0.24.04.15, security pocket | Pending security update |
| 3 | Kerberos libraries (4), expat (2), libheif (2), jq (2), libcaca, liberror-perl | previous Ubuntu revision | next revision, security pocket | Pending security updates on 12 packages |
| 4 | Ruby (standalone build) | 3.3.6, November 2024 | 3.3.11 or later | Outside any update channel; five maintenance releases behind, including security fixes; upstream support for 3.3 ends in March 2027 |
| 5 | wkhtmltopdf | 0.12.6 | none; upstream archived | Unmaintained upstream and a universe package; highest exposure when rendering untrusted HTML |
| 6 | cryptography (pip) | 50.0.1 | 51.0.1 | Security-critical library one major version behind |
| 7 | Other pip-managed packages | 80 of 165 behind | see file | 10 major, 51 minor, 19 patch; includes certifi, lxml, PyJWT, starlette, protobuf and pypdf |
| 8 | GitHub CLI | 2.89.0, March 2026 | 2.95.0 or later | Standalone binary that handles credentials; at least six releases behind |
| 9 | uv, pnpm, poetry, Bun, pip | 0.11.32, 10.28.0, 2.4.3, 1.4.5, 26.2.1 | 0.14.0, 12.31.0, 2.5.3, 1.5.0, 26.3.1 | Standalone package managers behind their latest release |
| 10 | Global npm packages | 13 of 21 behind | see file | typescript 6.0.3 to 7.1.2 and mermaid-cli 11 to 12 are a major version behind; playwright 1.63.0 to 1.66.1 |
| 11 | gcloud CLI | 594.0.0, 17 November 2026 | 596.0.1, 17 December 2026 | One month behind on a weekly release train |
| 12 | Redis | 7.0.15-1ubuntu0.24.04.6 | no newer Ubuntu build; upstream is on 8.x | Upstream 7.0 line is end-of-life; universe build with best-effort fixes; not running |
| 13 | ffmpeg, ImageMagick 6, pandoc, TeX Live 2023, tesseract | Ubuntu universe builds | current in the archive | Old upstream baselines (ffmpeg 6.1 against 9.1) with best-effort security support |
| 14 | LibreOffice | 24.2.7, rebuilt | 26.2.7 in noble-backports | Based on the current Ubuntu revision; a newer major line exists in backports |
| 15 | linux-libc-dev, fonts-crosextra-caladea | previous revision | regular updates | Non-security updates pending |

The package index in the image dates from 19 December 2026, so ranks 1 to 3 probably represent about nine days of Ubuntu security updates.

### Current

- System OpenSSL 3.0.13-0ubuntu3.18, git 2.43.0-1ubuntu7.5, curl 8.5.0-2ubuntu10.17, Python 3.12.3-1ubuntu0.19, OpenJDK 21.0.13.1, PostgreSQL client 16.16 and ca-certificates 20261130 are all at the latest Ubuntu revision.
- curl and wget run through wrappers that load a platform-built OpenSSL 3.5.10, the latest 3.5 release (1 December 2026). A second copy for git and the one bundled in Node are the same version.
- Node.js 22.24.0 is the latest 22.x (9 December 2026). The 22 line reaches end-of-life on 30 April 2027.
- Python 3.13.18 is on a line that has been security-only since 3.13.16.
- Chrome for Testing and ChromeDriver are on major version 159, matching the latest chromedriver package on npm.
- yarn 1.22.22 and corepack 0.37.0 match the registry.
- The 23 Anthropic-rebuilt packages (ffmpeg libraries, LibreOffice, poppler, freetype, harfbuzz, cairo and others) are based on the current Ubuntu revision.

### Not assessable from inside

- 86 Ruby gems: rubygems.org is not reachable.
- Rust 1.100.1 (25 November 2026): the release server is not reachable. Given the six-week cadence it is probably current.
- Go 1.27.5: latest release not confirmed.
- Docker 29.10.2, containerd 2.4.3 and runc 1.5.3 come from Docker’s repository, which is not configured, so no update channel is visible.
- 16 Python 3.11 and 3.13 packages with a `+noble1` suffix come from a repository that is not configured.
- The guest kernel 6.18.44 is on the 6.18 long-term line and is supplied by the platform, not by a package. Its latest point release was not confirmed.

### Files and sources

Full lists are delivered as files: `apt-upgradable.tsv`, `apt-not-in-repos.tsv`, `pip-outdated.tsv` and `npm-outdated.tsv`.

Upstream versions come from registries queried directly (PyPI, npm) and from release pages found by web search on 28 December 2026: [OpenSSL](https://groups.google.com/a/openssl.org/g/openssl-announce/c/sMop1tjEs90), [Node.js](https://nodejs.org/en/blog/release/v22.24.0), [Ruby](https://ruby-lang.org/en/news/2026/03/26/ruby-3-3-11-released), [Python](https://www.python.org/downloads/release/python-31316/), [gcloud](https://docs.cloud.google.com/sdk/docs/release-notes?hl=en), [GitHub CLI](https://community.chocolatey.org/packages/gh/2.87.0), [ffmpeg](https://ubuntuhandbook.org/index.php/2026/11/ffmpeg-9-1-released-with-several-new-audio-video-codec-support/), [Redis](https://www.endoflife.date/redis).

## CVE mapping

Known vulnerabilities were mapped on 28 December 2026 for every component whose advisory source is reachable: 148 CVE IDs and 155 further advisories without a CVE alias. The ones that matter most sit in the pending Ubuntu updates, the standalone Ruby and GitHub CLI, and the tar library bundled in npm.

| Scope | Advisory source | Result |
| --- | --- | --- |
| Ubuntu packages with a pending update (8 source packages) | Ubuntu security notices and changelogs | 34 CVEs, all fixed by updating |
| Python packages on disk (253 package versions in 14 environments) | PyPI advisory data (OSV) | 98 CVEs on 15 package versions |
| npm packages (890 distinct, in 4 stores) | npm registry advisories | 151 advisories, 173 hits: 2 critical, 92 high, 67 moderate, 12 low; identified by GHSA ID |
| Ruby 3.3.6 and its bundled gems | ruby-lang.org advisories | 10 CVEs, plus 6 advisories that had no CVE ID at publication |
| GitHub CLI 2.89.0 | GitHub and NVD advisories | 5 CVEs |
| wkhtmltopdf 0.12.6 | NVD and Debian tracker | 1 CVE, unfixed upstream |

### Pending Ubuntu security updates

These notices were published between 21 and 23 December 2026, after the image was built.

| Package | Fixed in | CVEs | Notes |
| --- | --- | --- | --- |
| glibc | 2.39-0ubuntu8.14 | CVE-2026-146837, CVE-2026-146838, CVE-2026-148716 | Crash or code execution through catopen and two legacy charsets; DNS denial of service |
| PHP 8.3 | 8.3.6-0ubuntu0.24.04.15 | 15 CVEs, including CVE-2026-128988 (shell-escaping bypass, command injection) and CVE-2026-151070 (SQL injection with gb18030) | Three concern the Apache module or FPM; only the CLI and extensions are installed |
| Kerberos libraries | 1.20.1-6ubuntu2.13 | CVE-2026-131918, CVE-2026-137717, CVE-2026-138338, CVE-2026-144713, CVE-2026-144714, CVE-2026-144716 | Mostly KDC and kadmind flaws; only client libraries are installed |
| expat | 2.6.1-2ubuntu0.10 | CVE-2026-154165 | Out-of-bounds write in the XML parser |
| libheif | 1.17.6-1ubuntu4.12 | CVE-2025-68431, CVE-2024-25269 | Memory-safety flaws when decoding images |
| libcaca | 0.99.beta20-4ubuntu0.3 | CVE-2026-150132, CVE-2026-150133, CVE-2026-150134 | Integer overflows and out-of-bounds reads on crafted .caca files |
| jq | 1.7.1-3ubuntu0.24.04.4 | CVE-2026-54679, CVE-2025-9403, CVE-2026-43894 | The first affects 32-bit systems only; the third only Ubuntu 26.04 |
| liberror-perl | 0.17029-2ubuntu0.1 | CVE-2026-119252 | CPU exhaustion in a regular expression |

### Standalone runtimes and tools

| Component | CVEs | Fixed in | Notes |
| --- | --- | --- | --- |
| Ruby 3.3.6 interpreter | CVE-2026-132825 (heap overflow in string case conversion, rated 7.4), plus six regexp-engine advisories | 3.3.14 | A Red Hat advisory lists CVE-2026-89078, CVE-2026-93577, CVE-2026-97229 and CVE-2026-110264 for regexp flaws |
| Ruby bundled gems | zlib 3.1.1: CVE-2026-27820. uri 0.13.1: CVE-2025-27221, CVE-2025-61594. cgi 0.4.1: CVE-2025-27219, CVE-2025-27220. net-imap 0.4.9.1: CVE-2025-25186, CVE-2025-43857. resolv 0.3.0: CVE-2025-24294. rexml 3.3.9: CVE-2025-58767 | Newer gem versions, shipped with later 3.3 releases | Version thresholds come from the upstream advisories |
| GitHub CLI 2.89.0 | CVE-2026-48501 (token sent to third-party hosts, rated 7.4), CVE-2026-59831 (code execution through codespace jupyter), CVE-2026-64652 (token partly printed by auth status), CVE-2026-64654 (terminal escape sequences), CVE-2026-45803 (low) | 2.93.0, 2.96.0 and 2.97.0 for the first three | Standalone binary that handles credentials |
| wkhtmltopdf 0.12.6 | CVE-2022-35583 (server-side request forgery) | No fix | Exposure arises when rendering untrusted HTML |

### Python packages

| Environment | Package | CVEs | Fixed in |
| --- | --- | --- | --- |
| pip, Python 3.13 | filelock 4.2.10 | 30 | 4.3.0 |
| pip, Python 3.13 | opentelemetry-api 1.45.0 | CVE-2026-114603, CVE-2026-126360 | 1.45.2 |
| pip, Python 3.13 | pypdf 6.21.4 | CVE-2026-150312 | 7.2.0 |
| pip, Python 3.13 | pdfkit 1.0.0 | CVE-2025-26240 | No fixed version listed |
| pip, Python 3.13 | Pillow 13.0.0.post1 | CVE-2026-137940, reported for base version 13.0.0 | To confirm for the rebuilt version |
| poetry tool environment | filelock 4.0.5 | 41 | 4.3.0 |
| poetry tool environment | virtualenv 21.13.0 | 16 | 21.14.10 |
| black tool environment | black 26.5.1 | CVE-2026-114134 | 26.10.1; concerns the bundled GitHub Action |
| Ubuntu system packages | cryptography 41.0.7 (7), pyjwt 2.7.0 (13), pip 24.0 (6), setuptools 68.1.2 (3), httplib2 0.20.4 (1), oauthlib 3.2.2 (1), wheel 0.42.0 (1) | Upstream advisories for the base versions | Ubuntu may already have backported the fixes; not confirmable from inside |

Many of the filelock advisories concern Windows or a lock directory shared with another local account, which limits their relevance in a single-user Linux VM. The pip-managed cryptography 50.0.1 has no known advisory.

### npm packages

The 151 advisories apply to 890 packages. The most significant:

| Package | Where | Advisories | Notes |
| --- | --- | --- | --- |
| tar 7.5.22 | bundled in npm 10.9.9 | 22 high, 1 moderate | Archive-extraction escapes and denial of service; the advisories give 8.x as fixed |
| pnpm 10.28.0 | global tool | 11 high, 12 moderate | Fixed by a newer pnpm |
| axios 1.19.0 | tool dependency | 8 high, 6 moderate | HTTP client |
| toml 2.3.6, fast-uri 3.1.5, brace-expansion 2.0.2 | dependencies | 6, 5 and 5 high | Parsing and expansion flaws |
| @anthropic-ai/claude-code 2.1.42 | stale npm copy | 5 high, 2 moderate | The running binary reports 2.1.358, newer than every fixed version listed (latest 2.1.251) |
| cross-spawn 7.0.6 | two copies | 1 critical, 2 high | Command injection on Windows only; not applicable on Linux |
| markdown-pdf 11.0.0 | global tool | 1 high | Local file read; no fixed version |
| follow-redirects, extract-zip, image-size, markdown-it, dompurify, ws, zod and others | dependencies | see file | Listed in `npm-advisories.tsv` |

### Not mapped

- CVEs that Ubuntu has not yet fixed in packages that are otherwise current. That needs Ubuntu’s OVAL or OSV feed, which is not reachable from this session; it matters most for the 253 universe packages.
- CVE aliases of the npm advisories: the GitHub advisory API refused the request, so they stay identified by GHSA ID.
- The guest kernel, the Go and Rust toolchains and binaries built with them, Docker components, and the Ruby gems beyond those bundled with the interpreter.
- Exploitability was not tested. Applicability notes come from the advisory texts.

### Files and sources

The consolidated map is `cve-map.tsv` (353 rows). Per-source detail is in `ubuntu-pending-cve.tsv`, `python-cve.tsv` and `npm-advisories.tsv`.

Sources: Ubuntu notices for [glibc](https://osv.dev/vulnerability/USN-9923-1), [libheif](https://osv.dev/vulnerability/USN-9916-1), [libcaca](https://osv.dev/vulnerability/USN-9890-1) and [jq](https://osv.dev/vulnerability/USN-9782-2); Ubuntu changelogs for [PHP](https://www.ubuntuupdates.org/package/core/noble/universe/updates/php8.3-dba), [Kerberos](https://www.ubuntuupdates.org/package/core/noble/main/updates/libkrb5-3), [expat](https://www.ubuntuupdates.org/package/core/noble/main/updates/libexpat1) and [liberror-perl](https://www.ubuntuupdates.org/package/core/noble/main/updates/liberror-perl); [Ruby security advisories](https://www.ruby-lang.org/en/security); [GitHub CLI advisory](https://advisories.gitlab.com/golang/github.com/cli/cli/v2/CVE-2026-48501/); [wkhtmltopdf](https://security-tracker.debian.org/tracker/CVE-2022-35583). PyPI and the npm registry were queried directly.

## Blue-team report

Defensive synthesis of the whole session. Everything here was gathered read-only; no value of any secret was displayed and nothing on the system was changed.

### Executive summary

The workspace is a single-tenant Firecracker microVM on Amazon infrastructure, running Ubuntu 24.04.5 with an in-guest root shell. Containment rests on two platform-owned controls that are both strong: a hardware-virtualization boundary (KVM/Firecracker, confirmed by the ACPI firmware) and an authenticated egress proxy that re-terminates TLS and enforces a host allowlist. In-guest hardening is deliberately thin — root, no seccomp filter on the shell, no active LSM, no in-guest firewall — because the microVM, not the guest, is the security boundary. The material weaknesses are operational rather than architectural: about 32 pending Ubuntu security updates (including glibc and PHP), several tools maintained outside any update channel (Ruby, the GitHub CLI, the tar library bundled in npm), and credential-shaped environment variables of undetermined validity inherited by child processes.

### Posture scorecard

| Domain | Rating | Basis |
| --- | --- | --- |
| Isolation | Strong | Firecracker microVM under KVM; own namespaces; no container layer inside |
| Platform defenses | Strong | Signed policy with signature and stamp, rm-guard delete-guard, proxy CA pinning |
| Egress control | Strong | HTTPS-proxy-only, host allowlist, TLS re-terminated and inspectable |
| Kernel build | Strong | No modules, no kexec, no /dev/mem, KASLR, strict RWX, FORTIFY, slab hardening |
| Kernel runtime sysctl | Moderate | protected\_symlinks/fifos/regular off, mmap\_min\_addr low, kptr\_restrict 0 (low impact in a guest) |
| Filesystem and SUID | Good | Platform mounts ro,nosuid,nodev; standard SUID set; no world-writable files |
| Secrets at rest | Good | .aws 0700, session key and signed policy 0600; .gitconfig 0644 |
| Secrets in environment | Attention | Six credential-shaped variables inherited by child processes; validity untested |
| In-guest privilege controls | Weak by design | uid 0, near-full capabilities, NoNewPrivs 0, no seccomp, passwordless sudo |
| Patch currency (distribution) | Good | Patched to within about nine days; 32 security updates pending |
| Patch currency (out-of-channel tools) | Weak | Ruby, GitHub CLI, pip and npm trees behind, some with known CVEs |

### Key findings, ranked

| # | Finding | Severity | Containment |
| --- | --- | --- | --- |
| 1 | 32 pending Ubuntu security updates (glibc, PHP, Kerberos, expat, libheif, libcaca, jq, liberror-perl) | High | Fixed by applying updates; some in universe (best-effort without Ubuntu Pro) |
| 2 | Out-of-channel tools with known CVEs: Ruby 3.3.6, GitHub CLI 2.89.0, bundled npm tar | High | No automatic updates; refresh manually |
| 3 | wkhtmltopdf 0.12.6, unmaintained upstream, SSRF CVE | High when rendering untrusted HTML | Avoid on untrusted input |
| 4 | Credential-shaped environment variables inherited by children, validity undetermined | Medium | Placeholder markers inconclusive; egress proxy limits use; rotate and scope |
| 5 | In-guest root with near-full capabilities and no seccomp | Medium | Contained by the microVM boundary |
| 6 | Python and npm dependency CVEs (filelock, pyjwt, tar, axios, pnpm) | Medium | Mostly local-use tools; several conditions are Windows-only |
| 7 | Weak runtime sysctls and /dev/shm without nosuid/nodev | Low | Low impact in a single-tenant guest |
| 8 | Staging egress-gateway CA trusted system-wide | Low | Hygiene; remove if production-only |

### Remediation plan

- **P1 — now.** Apply the 32 pending security updates, glibc and PHP first. Refresh the out-of-channel tools: Ruby to 3.3.14 or later, GitHub CLI to 2.97.0 or later, and the pip packages with known CVEs. Remove the stale Claude Code npm copy (2.1.42) and update npm or pnpm to replace the vulnerable bundled tar.
- **P2 — soon.** Treat the six credential variables as possibly live: confirm which are real, rotate them, and scope each to the commands that need it rather than exporting all into the shell. Confirm the origin of the `stops-python-without-memory.so` preload. Set `/home/claude/.ssh` to 700. Remove the staging egress CA if production sessions do not need it.
- **P3 — hardening.** Restore Ubuntu-default sysctls (protected\_symlinks, protected\_fifos, protected\_regular), mount /dev/shm with nosuid and nodev, assess whether the workload needs root, and enable Ubuntu Pro if the universe packages need guaranteed security coverage.

### Detection and monitoring

The egress proxy is already the central chokepoint and its logs are the highest-value signal: unexpected destination hosts or volumes are the clearest indicator of misuse. Beyond that: watch for new listeners other than the control port 2024, monitor execution of unexpected binaries, and keep file-integrity checks on the preload library and the signed policy files. Because the VM restarts per turn while the disk persists, integrity baselines should key off the disk, not uptime.

### Residual risk and assumptions

The VM is single-tenant, so in-guest root exposure is contained by the microVM and does not translate into host access. Credential validity was not tested; universe CVE coverage is not fully assessable from inside; exploitability was not tested. All findings are posture, read from configuration.

## CTI report (defensive)

### Framing and scope

This is defensive threat intelligence derived from the session’s read-only reconnaissance. Its purpose is to inform defense and prioritization. It models threats and maps them to the controls already present; it is **not** an exploitation guide. Operational steps to defeat the platform’s containment — the microVM boundary, the host-to-guest control channel, or the egress proxy — are out of scope: those controls belong to the platform operator, not the tenant, and this assessment neither attempts nor describes bypassing them. The scenarios below are risk narratives (asset, threat, control, residual risk), not procedures. Exploitability was not tested.

### Assets at risk

| Asset | Why it matters |
| --- | --- |
| Credential-shaped environment variables (AWS, GitHub, GCP, messaging) | Would grant access to external services if live; validity undetermined |
| Data staged into the VM (user files and uploads) | Confidential working material |
| Compute and network egress | Could be abused for unwanted outbound activity |
| Integrity of produced outputs | Tampered results could mislead downstream |

### Threat landscape for an agent build VM

The realistic threats to this kind of environment are not a remote network attacker — the network surface is loopback plus one control port behind an egress proxy. They are, in order of relevance: a malicious or compromised software dependency pulled during work (supply chain), a crafted file or web page processed by a vulnerable parser (untrusted-content handling), and injected instructions in processed content that try to drive the agent’s own tools (instruction injection). The in-guest root shell means any code that does run has broad in-guest reach, so the controls that matter are the ones at the edges: dependency provenance, the egress allowlist, and the instruction-source boundary.

### Attack-surface map (MITRE ATT&CK tactics to controls present)

| Tactic | Surface in this VM | Primary control present | Highest-value detection |
| --- | --- | --- | --- |
| Initial access | Malicious dependency, crafted upload, injected instruction | Egress allowlist, instruction-source boundary, approval gates on side-effects | Egress proxy logs |
| Execution | Code runs as root in-guest | microVM boundary limits blast radius | Unexpected-process monitoring |
| Persistence | Disk persists across per-turn restarts | rm-guard, signed policy, read-only platform mounts | File-integrity on disk baselines |
| Privilege escalation | Already root in-guest | Not applicable in guest; host boundary is the control | n/a (host-side) |
| Defense evasion | No LSM or seccomp in guest | Platform boundary and egress proxy sit outside the guest | Egress anomalies |
| Credential access | Env vars inherited by child processes | Placeholder values, rotation, scoping | Egress to cloud credential endpoints |
| Discovery | Broad in-guest visibility (this audit itself) | Inherent to a root shell; low concern single-tenant | Low priority |
| Lateral movement | One private link; egress proxy only | Host allowlist | Egress logs |
| Collection and exfiltration | Egress proxy is the sole outbound path; TLS re-terminated | Allowlist plus proxy inspection | Proxy logs and volume anomalies |
| Impact | Resource abuse within cgroup limits | 6 GiB and process caps; per-turn restart | Telemetry on resource use |

### Risk scenarios

| ID | Scenario | Assets | Controls already in place | Residual risk | Recommended mitigation |
| --- | --- | --- | --- | --- | --- |
| S1 | A malicious or backdoored build dependency executes during work | Credentials, compute | Egress allowlist, placeholder creds, microVM boundary | Medium if any credential is live | Pin and verify dependencies; scope credentials; keep the allowlist tight |
| S2 | A crafted media file or document triggers a parser flaw (ffmpeg 6.1, ImageMagick 6, libheif, wkhtmltopdf) | VM data, integrity | Pending security updates, microVM boundary | Medium | Apply updates; never run wkhtmltopdf on untrusted HTML |
| S3 | Injected instructions in processed content attempt to drive the agent’s tools | All | Instruction-source boundary, approval gates for messages, purchases, deletions | Low to medium | Keep side-effectful actions behind confirmation; treat tool output as data |
| S4 | A live credential in the environment is used against an external service | External accounts | Placeholder markers, egress proxy, no confirmed-live keys | Depends on validity (untested) | Rotate; confirm which are real; inject per-command, not per-session |
| S5 | A vulnerable tool in the toolchain is abused (stale npm tar, pnpm, GitHub CLI) | Compute, outputs | Local use only; not network-facing services | Low | Update the toolchain; remove the stale Claude Code copy |
| S6 | Produced outputs are tampered with before delivery | Integrity | Per-turn restart, disk baselines | Low | Integrity checks and review of generated artifacts |

### Intelligence gaps

- Credential validity was not tested, so S1 and S4 severities are bounded by an unknown.
- CVEs that Ubuntu has not yet fixed in otherwise-current packages (notably the 253 universe packages) need Ubuntu’s OVAL or OSV feed, which was not reachable.
- The guest kernel, the Go and Rust toolchains, Docker components and non-bundled Ruby gems were not mapped.
- The npm advisories are identified by GHSA ID; the GitHub advisory API refused CVE-alias resolution.

### Prioritized defensive actions

1. Close the known-CVE gaps first: apply the pending Ubuntu updates and refresh the out-of-channel tools (blue-team P1).
2. Reduce the credential blast radius: rotate, confirm, and scope the environment variables.
3. Preserve the edge controls that carry the model: keep the egress allowlist tight and the instruction-source boundary strict, since they are what contain the supply-chain and injection scenarios.

## Limits

- Credential validity and scope were not tested. The placeholder-marker heuristic is inconclusive: a strict test matches none of the six values, so it does not establish that any value is unusable.
- The session’s permission rules blocked two checks, which were not performed: a key-name listing of tool configuration files, and a pattern scan of the disk for stored secrets.
- The contents of `.gitconfig`, `.config`, `.aws/config`, the shell snapshot and the session key were not read.
- The preloaded library was analysed statically only.
- The egress allowlist and the external reachability of port 2024 were not tested.
- Ruby gems, the Rust and Go toolchains, Docker components and the guest kernel could not be checked against their update sources.
- The audit covers this VM only, from inside it. It does not cover the host or the provider’s controls.

## Recommendations

- [ ] Treat the six exported credential variables as possibly live until shown otherwise; keep real credentials out of the environment.
- [ ] Scope each credential variable to the commands that need it, rather than exporting all six into the shell.
- [ ] Ask the operator for a manifest of platform changes: the preloaded library and the 34 package files that differ from their dpkg checksums.
- [ ] Remove the staging egress-gateway CA from the trust store if production sessions do not need it.
- [ ] Mount /dev/shm with nosuid and nodev, and restore the Ubuntu defaults for protected\_symlinks, protected\_fifos and protected\_regular.
- [ ] Set `/home/claude/.ssh` to mode 700 before any private key is stored there.
- [ ] Assess whether the workload needs root. Drop to an unprivileged user if not.

* [ ] Apply the 32 pending Ubuntu security updates, starting with glibc and PHP, then refresh the tools outside any update channel: Ruby, the GitHub CLI and the pip-managed packages.

- [ ] Remove the stale Claude Code npm copy (2.1.42), move to a current npm and pnpm to replace the bundled tar, and review the tools with no fixed version: wkhtmltopdf, pdfkit and markdown-pdf.
