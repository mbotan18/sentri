# sentri
**The smallest possible container runtime crafted from scratch in Go — Linux namespaces, cgroups v2, and filesystem isolation — plus an embedded syscall-based anomaly detection system that monitors how each image behaves normally and alerts any deviation in real-time.** 

Almost all "build your own Docker" tools are focused only on isolation. `sentri` goes further and provides a security mechanism *inside* the runtime itself: it audits all syscalls made by containers, learns their profiles per image, and detects anomalies at run-time when containers start deviating from their profiles — a dedicated, small-footprint intrusion-detection system similar to [Falco](https://falco.org/). > ⚠️ 

**Linux + root required.** `sentri` relies on `clone()` namespace options, cgroups > v2, `pivot_root`, and `ptrace` — all Linux-specific kernel interfaces. It is **not > portable** to macOS or Windows. You should run it on a Linux host, virtual or > cloud machine with the proper permissions, **as root / with `sudo`** (operations with > namespaces and cgroups require `CAP_SYS_ADMIN`). Syscall decoding works only on > **x86-64 (amd64)** platforms.

---

## Demo — catching a simulated compromise


https://github.com/user-attachments/assets/81330a24-d4e7-4c19-8713-2d5462a9a52e



The scenario: train the base from the benign "app" and then test two workloads on-the-fly under live monitoring: **the same benign app** (no alerts) and the **malicious workload**, which calls home and manipulates a file. Identical runtime, but different outcome for each:
*(Bold-red alert lines are how they appear in an actual terminal. This excerpt
is exemplary only — substitute with your actual output if you prefer so.)*


```text
$ sudo ./sentri run --monitor webapp /bin/sh /normal.sh
[sentri] monitoring against baseline "webapp" (26 known syscalls)
app: healthy
✓ no anomalies — behaviour matched baseline "webapp"

$ sudo ./sentri run --monitor webapp /bin/sh /payload.sh
[sentri] monitoring against baseline "webapp" (26 known syscalls)
🚨 ANOMALY  syscall=socket   pid=8821  container=1a2b3c4d  reason=never-seen-in-baseline(webapp)
🚨 ANOMALY  syscall=connect  pid=8821  container=1a2b3c4d  reason=never-seen-in-baseline(webapp)
🚨 ANOMALY  syscall=chmod    pid=8823  container=1a2b3c4d  reason=never-seen-in-baseline(webapp)  path="/tmp/work"
payload: done
✗ 3 anomalous syscall(s) across 3 type(s): [chmod connect socket]
```

*(Bold-red alert lines are how they appear in an actual terminal. This excerpt
is exemplary only — substitute with your actual output if you prefer so.)* ---

## Demonstrations of
- **OS and kernel concepts:** namespaces, cgroups v2, `pivot_root`, `ptrace` — all used in low-level syscalls, without containers libraries. 
- **Security engineering point-of-view:** behavioral baseline and anomaly detection, implemented right into the runtime, and not added onto.
 **Good engineering practice:** comments are generous in order to explain and defend. (See the bottom of this README for details on that.)

It is a **demonstration of understanding, not a hardened production sandbox.**

---

## Architecture

```mermaid
flowchart TD
    U["user"] -->|"run / train / monitor"| CLI["CLI - main.go, cmd/"]
    CLI --> ISO
    subgraph ISO["Isolation - isolation/"]
      NS["namespaces: PID, UTS, mount"]
      FS["filesystem: pivot_root to Alpine rootfs"]
      CG["cgroups v2: cpu.max, memory.max"]
    end
    ISO --> CON["Container process - PID 1"]
    CON --> TR["ptrace tracer - monitor/tracer"]
    TR -->|"--trace"| LOG["trace.jsonl - syscall log"]
    LOG --> LEARN["baseline learner - sentri train"]
    LEARN --> PROF["baselines/IMAGE.json - normal profile"]
    TR -->|"--monitor"| DET["anomaly detector - monitor/detector"]
    PROF -->|"compare"| DET
    DET --> ALERT["real-time alerts"]
```

| Component | Package / file | Responsibility |
|-----------|----------------|----------------|
| CLI | `main.go`, `cmd/` | Parse `run` / `train`; dispatch the internal `child` re-exec |
| Namespaces | `isolation/namespaces.go` | Clone the container into new PID/UTS/mount namespaces |
| Filesystem | `isolation/filesystem.go` | `pivot_root` onto the Alpine rootfs; mount `/proc` |
| Cgroups | `isolation/cgroups.go` | Create/limit/clean up a cgroup v2 cgroup |
| Tracer | `monitor/tracer_linux_amd64.go` | `ptrace` loop → a stream of `SyscallEvent`s |
| Learner | `monitor/baseline.go` | Aggregate a trace into a per-image profile (JSON) |
| Detector | `monitor/detector.go` | Compare live syscalls to the baseline; alert |

---

## How the anomaly detection works (plain language)

There are two types of security detection techniques. **Signature-based** detection technique involves searching for known bad signatures (malware hash, exploit signature), which is highly accurate but cannot detect any new threat. **Anomaly-based** (behavior-based) detection technique involves learning the definition of normal and checking anything abnormal — such threats can be detected but require the right definition of normality.

`sentri` is an anomaly detection technique working on the **syscall** level:

1. **Learning stage:** `sentri train <image>` executes the known-good workload, tracks all syscalls, and records the syscalls made by the image and their frequency, producing the normality profile of the image (`baselines/<image>.json`). 
2. **Detection stage:** `sentri run --monitor <image>` executes a live container, traces all its syscalls and, for each syscall, asks whether it is part of the normality of this particular image and alerts if it is not.

The insight here is that whenever there is a compromise, it is something *new done at the syscall level*, that is, an otherwise benign file processing application suddenly starting a network connection (`socket/connect`), changing file permissions (`chmod`) or debugging (`ptrace`) is performing new syscalls that its behavioral baseline had never seen before. 

**Connection to the SIEM/IDS work.** This is the same idea underlying the anomaly-based IDS and UEBA within a SOC: define a behavior baseline and flag when it deviates. The "log source" in our case is the kernel syscall stream and the "baseline" is image-based rather than host/user based.
<!-- Personalise: cite your SIEM/IPS home-lab and/or dissertation n-gram work here. -->

---

## Quick start

**1. Build** (on the Linux box):
```bash
go build -o sentri .
```

**2. Get a root filesystem into `./rootfs`** — `sentri` doesn't implement an image
registry (out of scope); you populate `./rootfs` once with a minimal Alpine
rootfs, and every run pivots into it:
```bash
# downloads the current stable Alpine minirootfs and extracts it into ./rootfs
BASE=https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64
FILE=$(curl -s "$BASE/" | grep -o 'alpine-minirootfs-[0-9.]*-x86_64.tar.gz' | sort -u | head -1)
curl -LO "$BASE/$FILE"
sudo tar -xzf "$FILE" -C rootfs        # sudo preserves root file ownership
cat rootfs/etc/os-release              # sanity check → "Alpine Linux"
```
*(`rootfs/` is git-ignored — large and easy to re-fetch, so it's never committed.)*

**3. Run an isolated shell:**
```bash
sudo ./sentri run /bin/sh
# inside: PID 1, own hostname, Alpine filesystem, own process tree
```

**4. Try the security layer** (the demo):
```bash
sudo cp demo/normal_workload.sh rootfs/normal.sh
sudo cp demo/compromised_payload/payload.sh rootfs/payload.sh
sudo ./sentri train webapp /bin/sh /normal.sh          # learn "normal"
sudo ./sentri run --monitor webapp /bin/sh /normal.sh  # → no anomalies
sudo ./sentri run --monitor webapp /bin/sh /payload.sh # → real-time alerts
```

---

## Commands

```text
sentri run   [--memory <size>] [--cpus <n>] [--trace] [--monitor <image>] [command...]
sentri train <image> [command...]
```

| Flag | Effect |
|------|--------|
| `--memory 100m` | Cap container memory (cgroup `memory.max`); OOM-kills past it |
| `--cpus 0.5` | Cap CPU to half a core (cgroup `cpu.max`) |
| `--trace` | Log every syscall to `trace.jsonl` (JSON lines) |
| `--monitor <image>` | Live anomaly detection against `<image>`'s baseline |

Flags go **before** the command. Default command is `/bin/sh`.

---

## Implementation notes

### Namespaces - isolating *visibility*: 
`sentri run` clones the container into three namespaces: **PID** (`CLONE_NEWPID` - shell is PID 1 and can't see any host processes), **UTS** (`CLONE_NEWUTS` - own hostname), and **mount** (`CLONE_NEWNS` - own mount table). Since Go runtime is multithreaded and can't enter namespaces safely inside the process, `sentri` re-executes itself (`/proc/self/exe`) as a hidden `child` that is inserted by the kernel into the new namespaces - the same "re-exec" pattern as used by Docker libcontainer.

### `pivot_root`, not `chroot`: 
isolating the filesystem `chroot(2)` only affects path resolution and does not detach the process from the host system, hence a root process may easily break out of it (holding directory file descriptor out of the new root, `chdir("..")` to the parent directory, `chroot(".")` back to the host). `pivot_root(2)` combined with the mount namespace allows for switching the root **mount**, thus making `sentri` **unmount the old host root** (`MNT_DETACH`) - the host filesystem will no longer be accessible from the namespace. See [`isolation/filesystem.go`](isolation/filesystem.go).

### Cgroups v2 — restricting *usage* Namespaces confine what a process can *access*, but cgroups confine what it can *consume*. `sentri` creates the cgroup hierarchy under `/sys/fs/cgroup/sentri/<id>`, hands off `cpu`+`memory` controllers, sets `memory.max`/`cpu.max`, and places the container into that cgroup **at clone time atomically** (`CLONE_INTO_CGROUP`) so that it is constrained since its very first instructions. The cgroup gets destroyed upon termination (along with retries for `cgroup.kill` to get around kernel’s asynchronous release `EBUSY` bug). See [`isolation/cgroups.go`](isolation/cgroups.go).

### `ptrace`, not `seccomp` — syscall tracing `ptrace(PTRACE_SYSCALL)` intercepts **all** syscalls with their arguments and can read memory from the tracee process (thus interpreting syscalls like `openat("/etc/os-release")`) – exactly what a *learning and detection* tool requires. seccomp+BPF is lower-overhead and can block, but the filter cannot dereference pointers. The production version is the hybrid (seccomp `RET_TRACE` and fast path to `ptrace`). Overhead: ~2× wall-time for a syscall-intensive workload (two context switches per syscall). Tracer is a single locked OS thread running in a loop, following `fork`/`vfork`/`clone` children and detecting a syscall entry based on `-ENOSYS` kernel sentinel. See implementation in [`monitor/tracer_linux_amd64.go`](monitor/tracer_linux_amd64.go).

### Baseline — per-syscall frequency profile The baseline is a syscall name → count (and counts) mapping, indexed by image. It's order-insensitive, small, incremental, and directly answers the detector's question ("seen before?"). A sequence/ **bigram** model (ordered pairs — finds unusual **ordering**) is a planned future extension deliberately omitted from MVP. See [`monitor/baseline.go`](monitor/baseline.go). 

### Anomaly rule — specified exactly A syscall is reported **if and only if the syscall name was never seen before in the baseline for this image** ("unknown-syscall" rule). No threshold, no black magic: a system mirroring training receives no alarms; an attack executing something unseen gets detected. Alarms are deduplicated to one row per unique syscall. Frequency/rate-based rules are supported but not included to minimize false positives. See [`monitor/detector.go`](monitor/detector.go).

---

## Testing

The kernel-specific components (namespaces, cgroups, ptrace) can be validated via containerization testing by actually running containers and checking for observable results (PID 1 in there, host name isolation, limits enforced, alarms triggered). The **pure logic** – basic aggregation and anomaly scoring – is tested with synthetic syscall logs properly through unit tests:

```bash
go test ./monitor
```

---

## Limitations and what this is *not*

These points will clarify what to expect. This was done intentionally – any other assumptions would have been a red flag right there.

- **It’s not a production sandbox.** It runs as **root with capabilities** and full syscall interface. Real hardening requires a **user namespace** (thus container-root is not equal to host-root), capability dropping and seccomp allowlist – features which `sentri` doesn’t support.
- **Detection vs Prevention.** `sentri` *detects* anomalous syscalls but doesn't *prevents* them. Blocking is seccomp enforcement – a logical next step, which is currently not supported.
- **`ptrace` carries a penalty.** 2x overhead on syscall-heavy applications, and ptrace-based tracing methods have known bypasses; `sentri` uses it just for monitoring.
- **Trade-offs in baseline are inevitable.** Profile quality depends on training workload: too narrow – behavior that is normal for the application but not covered in the training dataset may appear to be anomalous (false positives); too broad – anomalies will blend with the normal behavior (false negatives). And unknown syscall rule cannot detect attacks which reorder or overload the existing normal syscalls either.
- **Not designed for networking or container images.** No bridges or veth; no registry client. Both considered non-goals.
- **Only linux/amd64 supported.** Syscalls depend on system architecture.

---

## Project status

Built milestone by milestone against [`docs/spec.md`](docs/spec.md):

- [x] **M1** — Process isolation via namespaces (PID, UTS, mount)
- [x] **M2** — Filesystem isolation (`pivot_root` onto Alpine rootfs)
- [x] **M3** — Resource limiting via cgroups v2 (CPU + memory)
- [x] **M4** — Syscall tracing (`ptrace`, JSON-lines log)
- [x] **M5** — Baseline learner (`sentri train`)
- [x] **M6** — Real-time anomaly detection (`sentri run --monitor`) + demo
- [x] **M7** — Documentation and polish
**Potential future features to consider include:** seccomp filtering for blocking behavior, a sequence-based baseline, user namespace isolation with dropped capabilities, network namespace support, and webhooks for notifications.
