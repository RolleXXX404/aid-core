# AID Core architecture overview

[English](ARCHITECTURE.en.md) · [Русский](ARCHITECTURE.md)

Use this overview to find the code behind an AID boot or IPC request. The [design reference in Russian](AID-Kernel-Design.md) defines the ABI and tracks implementation status. The [documentation index](docs/README.md) links to individual decisions and test commands.

## System layers

```mermaid
graph TB
    subgraph EL0["EL0 — Userspace"]
        APP["Applications, load, optional WASI host"]
        SVCS["Services<br/>init, supervisor, devmgr, tty, shell, mon, pcid, block, fs"]
        DRV["Drivers<br/>virtio, PL011, xHCI"]
    end
    TRUST["Trust boundary"]
    subgraph KERNEL["AID Nucleus — privileged core"]
        CAP[Capabilities and revocation]
        IPC[IPC and request/completion rings]
        MEM[Memory objects, pools and address spaces]
        SCHED[Per-CPU EEVDF scheduling]
        HWG[HwGraph: platform topology and features]
        IRQ[GIC, ITS, timers and IPI]
        SMMU[SMMUv3 and DMA domains]
        TRACE[Per-CPU tracing]
        DIAG[Snapshots, logs and diagnostics]
        ARCH[AArch64 entry, exceptions, MMU and PSCI]
    end
    APP --> SVCS
    SVCS --> DRV
    SVCS --> TRUST
    DRV --> TRUST
    TRUST --> KERNEL
```

The diagram is conceptual. Actual privilege level and service placement are determined by the boot configuration and implemented subsystem.

## Design principles

### Explicit authority

Kernel objects are accessed through capabilities held in a process CSpace. A capability carries rights; operations validate those rights rather than relying on ambient global names. The design includes slot generations and revocation chains to address stale handles and delegated authority. Rights are intended to be attenuated when authority is delegated.

### Event-driven execution and IPC

AID uses message-based IPC and shared request/completion rings as core interfaces. Synchronous fast paths exist for suitable cases, but the architecture is designed to support asynchronous work and explicit completion. Cross-CPU paths and ordinary paths may have different costs and scheduling behaviour; consult the design document before assuming a single universal execution path.

```mermaid
sequenceDiagram
    participant Client as Client (EL0)
    participant Kernel as Nucleus
    participant Server as Server (EL0)
    Client->>Kernel: IPC call / ring request
    Note over Kernel: Validate capability and request
    alt Eligible synchronous fast path
        Kernel->>Server: Switch to server thread using the client scheduling context (same CPU)
        Server->>Kernel: IPC_REPLY_RECV
        Kernel->>Client: Return result
    else Queued / asynchronous path
        Kernel->>Server: Queue or signal work
        Server->>Kernel: Completion / reply
        Kernel->>Client: Completion notification
    end
```

On the [direct path](kernel/nucleus/src/ipc/fast.rs) the server is already waiting on the same CPU. The message fits in registers and carries no capabilities. In a chain A → B → C with two local scheduling-context transfers, C replies to B while spending A's budget. AID accounts EL0 execution time to the thread that ran. [ADR 123](docs/adr/123-scheduling-account.md) describes the budget rules and checks for stale bindings.

### Per-CPU organisation

With `aid.sched=baseline`, the [kernel](kernel/nucleus/src/sched.rs) reports eligible CPUs to the [placement policy](kernel/sched/src/placement.rs). An available CPU requested by the scheduling context takes priority. Otherwise the policy prefers CPUs without ring polling and then the fewest assigned threads, including sleeping threads. A thread stays on its home CPU, which runs a local EEVDF queue. Migration, placement by measured CPU class, QoS policy and energy modelling are M4 goals.

The `runtime` records break down time spent in EL0, the kernel, IRQ handlers, active polling and WFI. The `latency` records cover queue depth, waits and wakeups. At shutdown the [collector](kernel/nucleus/src/sched/metrics/report.rs) samples all CPUs before printing. The `runtime-window` record reports how long sampling took. See [ADR 125](docs/adr/125-measurements.md) and [ADR 135](docs/adr/135-runtime-window.md) for the measurement boundaries.

### Memory and resource accounting

The memory model uses explicit memory objects and pools with accounting. Processes and services receive bounded resources through the system's object and capability model. Memory mappings, page-table resources, pinning, and device access are treated as lifecycle-managed resources rather than untracked global allocations.

### Devices and DMA

Drivers run in EL0. The kernel controls interrupt routing, memory translation and DMA isolation. On GICv3 the CPU receiving a [driver SPI](kernel/nucleus/src/irq/spi.rs) completes it locally after confirming the mask. The owner re-enables the line through `IRQ_ACK`. The `service-uart-rearm` and `kvm-uart-rearm` tests exercise repeated PL011 input while the second terminal runs a memory workload. See [ADR 136](docs/adr/136-level-spi.md) and the [hardware requirements](docs/adr/124-board-capture.md).

### Platform model and boot

AID targets AArch64 (ARMv8-A and later). The platform model collects CPU topology, architectural features, memory, interrupt controllers, timers, IOMMU information, and relevant errata. The UEFI path uses `aid-boot`, transfers boot information to the kernel, and supports ACPI-to-DT conversion where required by the platform. Firmware and board-specific behaviour can differ substantially.

## Current implementation and limits

Start an interactive UART session with `cargo aidctl console`. The [screen terminal](docs/adr/069-screen-terminal.md) and [USB keyboard](docs/adr/070-usb-keyboard.md) have their own QEMU tests. [KVM](docs/adr/072-kvm-its.md) runs the host CPU at EL1 and exercises interrupt delivery from PCIe devices.

In [service mode](docs/adr/080-device-services.md), `devmgr` selects devices and transfers their handles to `supervisor`. The supervisor starts drivers and manages terminal sessions. Init retains references to direct DMA queues while recovering the service tree.

The [file service](docs/adr/067-files.md) can mount a RAM filesystem or a partition formatted with [FAT32 or exFAT](docs/adr/082-writable-fat.md). Writes require a partition that supports cache flushes. The [Rust port](docs/adr/083-aid-std.md) routes `std::fs` through `aidfs-client` using the directory granted at process start. A [user-space pager](docs/adr/068-pager.md) brings pages into a process on demand. [Read-only views on RAM, FAT32 and exFAT](docs/adr/118-file-views.md) also work on writable volumes: affected clean pages are evicted before a write, and the next access after the operation completes observes updated contents. Writable mappings and private copy-on-write views are not part of this interface. With `aid.ramfs=uart` the supervisor starts a [private RAM filesystem](docs/adr/084-session-files.md) for each UART shell session and removes it on exit.

The optional [WASI Preview 1 host](docs/adr/127-wasm-host.md) runs a module with Wasmi in a separate EL0 process and memory pool. Its file tests use private directories on the AID file service. The [load program](user/load/) provides CPU and memory workloads for the two-terminal tests.

The [M3-R report](AID%20Labs/M3-R-итоги.md) covers QEMU TCG, KVM and Linux observations. See the [board log](AID%20Labs/Запуск-на-плате.md) for the configurations tested on physical hardware.

## Further reading

- [Project overview and quick start](README.md)
- [Russian architecture and design reference](AID-Kernel-Design.md)
- [Russian architecture diagrams](ARCHITECTURE.md)
- [AID Labs research programme](AID%20Labs/AID_kernel_research_program.md)
- [Hardware bring-up log for Orange Pi 6 Plus](AID%20Labs/Запуск-на-плате.md)
- [Contributing guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
