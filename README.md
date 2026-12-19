# AID Core

[![CI](https://github.com/RolleXXX404/aid-core/actions/workflows/ci.yml/badge.svg)](https://github.com/RolleXXX404/aid-core/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Architecture: AArch64](https://img.shields.io/badge/architecture-AArch64%20%7C%20ARMv8%2B-green.svg)](https://developer.arm.com/architectures/arm-architecture/a-profile)
[![Rust edition: 2024](https://img.shields.io/badge/Rust-edition%202024-orange.svg)](https://www.rust-lang.org/)

**A capability-based, event-driven microkernel for AArch64, written in Rust.** AID explores asynchronous request/completion rings, userspace drivers, per-CPU execution, and hardware-aware resource management.

[English](README.md) · [Русский](README.ru.md)

> **Project status: experimental.** AID is an active systems-research and operating-system development project. It is not a production-ready desktop or mobile operating system.

## Why AID exists

AID is being designed from the ground up for modern ARM systems. Its central ideas are:

- **Capability-based authority:** access to kernel objects is mediated by explicit capabilities rather than ambient global authority.
- **A small privileged core:** drivers and system services are intended to run in EL0 where practical.
- **Asynchronous interfaces:** request/completion rings are a primary I/O interface; synchronous calls remain available for suitable fast paths.
- **Per-CPU organisation:** scheduling and selected runtime structures are organised around individual processing elements.
- **Hardware-aware design:** platform information, CPU topology, interrupts, memory translation, and DMA isolation are treated as first-class concerns.
- **Built-in diagnostics:** snapshots, logs, and per-CPU tracing are part of the development workflow.

These are design goals and implementation choices, not a claim that every planned protection or subsystem is complete. See the [architecture design](AID-Kernel-Design.md) for details and status.

## Current status

The project README and research notes report the following development results. They are project-maintainer-reported measurements and test counts; this page does not claim an independent reproduction of them.

### Reported measurements on Orange Pi 6 Plus

| Measurement | Reported result | Context |
|---|---:|---|
| IPC call/reply round trip | 437 ns | Cortex-A720 at 1.5 GHz |
| System call | 240 ns | Fast path without capability transfer |
| Batched ring operation | 162 ns | SQ/CQ batch submission |
| Call with capability transfer | 1.58 µs | Up to four capabilities |
| Interrupt / ping to 11 other CPUs | 2 µs / 8 µs | GICv3 / ITS path |
| Early MMU milestone | 0.25 s | After kernel entry, under the documented setup |
| Online CPUs | 12 / 12 | Orange Pi 6 Plus, CIX P1 |

These are **absolute measurements**, not a comparison with Linux or seL4. A same-device, same-method comparison is still required before making comparative performance claims. The measurement methodology is documented in [AID Labs — research programme](AID%20Labs/AID_kernel_research_program.md).

### Reported QEMU and development checks

- A QEMU integration matrix covers CPU models, GIC versions, EL1/EL2 paths, SMP configurations, page granules, UEFI/DT/ACPI, SMMU/PCIe/virtio, terminal paths, and selected failure cases. The matrix is run through the scheduled/manual CI job.
- 532 userspace ABI checks are reported for the `init` test path, with syscall fuzzing in the run.
- 520+ host unit tests are reported.
- The workspace is reported to have no third-party Cargo dependencies.
- The project tracks `unsafe` usage and documents safety invariants in source comments.

The CI workflow runs the regular check/build job for relevant pushes and pull requests. The longer QEMU integration job is configured for scheduled and manual runs; do not assume the full QEMU matrix runs on every pull request. See [CI workflow](.github/workflows/ci.yml).

### What is available to try

- QEMU build and boot workflows through `cargo aidctl`.
- UEFI boot path through `aid-boot`.
- A service-mode userspace environment with `init`, `tty`, `shell`, and `mon` components.
- A [screen terminal](docs/adr/069-screen-terminal.md) in QEMU with English and Russian layouts, a shell and a kernel log. It accepts input from virtio-input or a [USB HID keyboard](docs/adr/070-usb-keyboard.md).
- Kernel diagnostics, logging, and tracing interfaces.
- A real-hardware development path documented for Orange Pi 6 Plus.

Support varies by device and configuration. The existence of a driver, protocol, or architecture design entry does not imply support on every physical device.

## Architecture at a glance

```mermaid
graph TB
    subgraph EL0["EL0 — userspace"]
        APP[Applications]
        SVC[System services]
        DRV[Userspace drivers]
    end
    TRUST["Trust boundary"]
    subgraph KERNEL["AID Nucleus — privileged core"]
        CAP[Capabilities]
        IPC[IPC and request/completion rings]
        VM[Memory and address spaces]
        SCH[Per-CPU scheduling]
        IRQ[Interrupts and timers]
        DMA[SMMU and DMA control]
        OBS[Diagnostics and tracing]
    end
    APP --> SVC
    SVC --> DRV
    SVC --> TRUST
    DRV --> TRUST
    TRUST --> KERNEL
```

The diagram is conceptual. The authoritative design, ABI, architectural decisions, and implementation status are maintained in [AID-Kernel-Design.md](AID-Kernel-Design.md).

## Quick start

The workspace is developed with a pinned Rust toolchain in CI. The current CI workflow uses Rust `1.99.1` with Clippy and the AArch64 kernel/UEFI targets.

Install the targets and QEMU (Debian/Ubuntu example):

```sh
rustup toolchain install 1.99.1 --profile minimal --component clippy \
  --target aarch64-unknown-none-softfloat --target aarch64-unknown-uefi
rustup default 1.99.1
sudo apt install qemu-system-arm qemu-efi-aarch64
```

Then use the repository's Cargo alias:

```sh
# Check the local development environment
cargo aidctl doctor

# Host tests, Clippy, unsafe audit, and project checks
cargo aidctl check

# Build and boot the default QEMU configuration
cargo aidctl run

# Select a CPU model and run selected self-tests
cargo aidctl run --cpu cortex-a76 --selftest brk,panic

# Run the full build/test workflow (may take considerably longer)
cargo aidctl run all
```

For the UEFI/board image path:

```sh
cargo aidctl run --uefi --cpu max --level a2
cargo aidctl esp --level a2
```

`cargo aidctl` is an alias configured in `.cargo/config.toml` for `cargo run -p aidctl --`. For the exact supported arguments and platform-specific setup, consult the tool's help and the [research programme](AID%20Labs/AID_kernel_research_program.md). The commands above have not been executed as part of this documentation update.

To test the screen terminal in QEMU with EDK2, choose a keyboard.

| Device | Command | Screenshot directory |
|---|---|---|
| virtio-input | `cargo aidctl run --keyboard --cpu max --smp 2` | `target/aidctl/screen/` |
| USB HID via NEC xHCI and SMMUv3 | `cargo aidctl run --usb-keyboard --smp 2` | `target/aidctl/screen-usb/` |

The test sends keystrokes and checks the rendered pixels. Add `--append aid.tty=uart,vcon,screen` to exercise the screen, UART and virtio-console together. USB input on the Orange Pi 6 Plus still requires support for its controller and testing on the board.

## Architecture and contributor documentation

Start with the [English architecture overview](ARCHITECTURE.en.md). The detailed [AID-Kernel-Design.md](AID-Kernel-Design.md) is currently maintained in Russian and remains the detailed design reference. The [contributor task list](CONTRIBUTOR_TASKS.md) contains candidate work items; they are not claims of confirmed bugs or already-open issues. The [repository visibility checklist](PROJECT_VISIBILITY.md) lists GitHub settings that must be applied manually.

- [Contributing guide](CONTRIBUTING.md)
- [Community guide](COMMUNITY.md)
- [Support](SUPPORT.md)
- [Repository visibility checklist](PROJECT_VISIBILITY.md)

## Repository map

```text
abi/                  Kernel/userspace ABI definitions
boot/                 UEFI loader and ACPI-to-DT bridge
kernel/nucleus/       Privileged AID kernel
kernel/               Reusable kernel-support crates
user/                 EL0 programs, services, and drivers
tools/aidctl/         Build, run, test, and diagnostic tool
tools/mutfuzz/        Parser mutation fuzzing tool
AID Labs/             Research programme, experiments, audits, and hardware notes
AID-Kernel-Design.md  Main architecture and design document
SECURITY.md           Vulnerability reporting policy
```

The exact crate list and subsystem boundaries may evolve. Prefer the workspace manifests and source tree over this abbreviated map when navigating code.

## Roadmap

The [roadmap](AID-Kernel-Design.md) records that M0–M3 met their exit criteria. M3 still has open work, including PCIe support, the device manager and writable FAT32. Initial M4 work covers CPU calibration. Terminal stages E0–E4 are implemented and E5 runs in QEMU. Current research topics include the following.

1. Reducing the boot path to the documented time target and removing avoidable serial-console work from the critical path.
2. Repeating hardware measurements with PMU-based distributions (including median and p99) and documenting a fair same-device comparison.
3. Enabling and negatively testing hardware memory protections in stages: PAN, PAC/BTI, and MTE.
4. Extending PCIe, SMMU, and userspace device support, then building persistent storage and the native filesystem.
5. Developing energy and frequency management and bringing USB keyboard input to the Orange Pi 6 Plus.

These are roadmap items, not claims that the features are already complete. The [architecture design](AID-Kernel-Design.md) and [research programme](AID%20Labs/AID_kernel_research_program.md) are the detailed references.

## Security

AID is security-oriented, but it is still experimental. Do not treat the current design or feature list as a security certification. Hardware protections are enabled incrementally, and the threat model and implementation status are documented in the architecture document.

Please report suspected vulnerabilities privately according to [SECURITY.md](SECURITY.md). Do not publish exploit details in a public issue before coordinated disclosure.

## Contributing

Contributions are welcome in documentation, QEMU verification, hardware compatibility reports, tests, architecture review, and code. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and read the [community guide](COMMUNITY.md) before opening a pull request.

AID is an evolving architecture. Changes to kernel invariants, ABI, capability semantics, memory ordering, or subsystem boundaries should begin with a design discussion rather than an implementation-only pull request.

## License

The project code is licensed under [Apache-2.0](LICENSE); attribution information is in [NOTICE](NOTICE). The console font has a separate [SIL Open Font License 1.1](kernel/fbcon/FONT-LICENSE.txt) license. Check the relevant file-level license notice before redistributing individual assets.

---

AID is an independent systems-research project. The goal is to explore a coherent computing system from the ground up—not to claim superiority over existing operating systems without reproducible evidence.
