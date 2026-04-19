# android-ebpf

eBPF programs and small Android NDK utilities used to build, load, attach, and sample custom BPF workloads on **AOSP-style Android** (for example Pixel-class devices). BPF sources live under `src/`; companion binaries under `jni/` read pinned maps and attach tracepoints where the platform bpfloader does not.

## Layout

| Path | Purpose |
|------|---------|
| `src/*.c` | BPF programs (`clang --target=bpf`). |
| `jni/` | NDK sources: loader helpers (`bpf_prog_loader.h`, `bpf_util.h`, …) and one executable per experiment (`monitor_*.cpp`, `monitor.cpp`). |
| `Makefile` | Host-side BPF build (not `ndk-build`). |
| `scripts/` | Shell collectors and Python analysis helpers for experiments. |

BPF objects produced at the repository root include programs such as `file_ops`, `page_order`, `page_latency`, `net_bg`, `net_ip`, `coalesce`, `coalesce_syscall`, and `example` (see `src/` and matching `jni/monitor_*.cpp`).

## Prerequisites

- **Android NDK** (defaults expect r27c at `$HOME/android-ndk-r27c`; override with `NDK=…`).
- **Header/tree dependency checkout** used as include roots for BPF compilation (defaults to `$HOME/android-ebpf-deps`; override with `DEPS=…`). This should match the Android/Bionic/kernel UAPI layout your `Makefile` expects.
- A device or environment where **BPF and tracing** are available and your programs can be loaded per your workflow (often root / developer images; specifics depend on your kernel and policy).

On Windows, use **WSL2** (or similar) so paths and the NDK Linux prebuilt toolchain match the `Makefile` (`toolchains/llvm/prebuilt/linux-x86_64/bin/clang`).

## Building BPF objects (host)

From this directory:

```bash
make              # builds *.o from src/*.c
make clean        # removes matching *.o and *.d files
```

Override locations when needed:

```bash
make NDK=/path/to/ndk DEPS=/path/to/android-ebpf-deps
```

## Building Android executables (`ndk-build`)

Targets **arm64-v8a**, **API 24+** (`jni/Application.mk`). From this directory:

```bash
$NDK/ndk-build -C jni
```

Artifacts appear under `libs/` (ignored by git). Install the binary you need onto the device (for example with `adb push`) according to your test procedure.

## Scripts

`scripts/` contains data-collection shell scripts (`collect_*.sh`, `diagnose_cgroup_v2.sh`, …) and Python notebooks-style analyzers (`analyze_*.py`). Run them from a suitable Python environment when analyzing captured runs.
