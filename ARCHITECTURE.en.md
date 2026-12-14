# AID Core architecture overview

[English](ARCHITECTURE.en.md) · [Русский](ARCHITECTURE.md)

This page is an English-language orientation to the current AID architecture. It is a summary, not a normative specification. The detailed design, ABI requirements, ADR history, and implementation status remain in the Russian-language [AID-Kernel-Design.md](AID-Kernel-Design.md), which is the project's current design reference.

## System layers

```mermaid
graph TB
    subgraph EL0["EL0 — Userspace"]
        APP[Applications]
        SVCS[System services\n(init, tty, shell, mon, pcid…)]
        DRV[Userspace drivers\n(virtio, UART, PCIe, NVMe…)]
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
        Kernel->>Server: Switch to server context
        Server->>Kernel: Reply
        Kernel->>Client: Return result
    else Queued / asynchronous path
        Kernel->>Server: Queue or signal work
        Server->>Kernel: Completion / reply
        Kernel->>Client: Completion notification
    end
```

This is a conceptual interaction diagram, not a complete ABI or a timing guarantee.

### Per-CPU organisation

Scheduling and selected runtime structures are organised around CPU-local state. The architecture aims to reduce unnecessary global coordination, while preserving explicit synchronization for operations such as revocation, object teardown, and cross-CPU requests. It does not claim that all shared state or all global synchronization have been eliminated.

### Memory and resource accounting

The memory model uses explicit memory objects and pools with accounting. Processes and services receive bounded resources through the system's object and capability model. Memory mappings, page-table resources, pinning, and device access are treated as lifecycle-managed resources rather than untracked global allocations.

### Devices and DMA

Drivers are intended to run in EL0 where practical. The privileged core remains responsible for mechanisms needed to protect the system, including interrupt routing, memory translation, and DMA isolation. SMMUv3 support and its platform constraints are described in the design document and hardware notes; the presence of SMMU code does not imply support for every SoC or device.

### Platform model and boot

AID targets AArch64 (ARMv8-A and later). The platform model collects CPU topology, architectural features, memory, interrupt controllers, timers, IOMMU information, and relevant errata. The UEFI path uses `aid-boot`, transfers boot information to the kernel, and supports ACPI-to-DT conversion where required by the platform. Firmware and board-specific behaviour can differ substantially.

## Current implementation and limits

The repository currently documents a working QEMU path and development on Orange Pi 6 Plus. The README reports 12 online CPU cores on that board, a service-mode userspace environment, a diagnostic monitor, and QEMU/ABI test counts. These are project-reported results; check the current README, CI, and hardware log for the exact test context.

The architecture document is still a draft and the operating system is experimental. Some security features, platform drivers, persistent storage, user-facing services, and power-management work remain staged or planned. Do not treat this overview as a production-readiness or security-certification statement.

## Further reading

- [Project overview and quick start](README.md)
- [Russian architecture and design reference](AID-Kernel-Design.md)
- [Russian architecture diagrams](ARCHITECTURE.md)
- [AID Labs research programme](AID%20Labs/AID_kernel_research_program.md)
- [Hardware bring-up log for Orange Pi 6 Plus](AID%20Labs/Запуск-на-плате.md)
- [Contributing guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
