# ![AID Core · AArch64 microkernel in Rust](docs/assets/aid-core.svg)

[![M3-R CI](https://github.com/RolleXXX404/aid-core/actions/workflows/ci.yml/badge.svg?branch=stabilize%2Fm3-r)](https://github.com/RolleXXX404/aid-core/actions/workflows/ci.yml?query=branch%3Astabilize%2Fm3-r)
[![Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-187975)](LICENSE)

**English** · [Русский](README.ru.md) · [Architecture](ARCHITECTURE.en.md) · [Documentation](docs/README.md) · [Contributing](CONTRIBUTING.md)

**AID Core is an experimental AArch64 microkernel written in Rust.** The kernel schedules threads, manages memory and delivers events. Programs in user space run the terminal, drive devices and serve files. Each program receives explicit handles to the resources it can use.

Try it in QEMU. Start a shell, inspect the CPUs and interrupt a running program, all from one terminal.

## Boot to a shell

On Debian or Ubuntu, start with [rustup](https://rustup.rs/). The commands below use the Rust version pinned in [CI](.github/workflows/ci.yml) for this shell session.

```sh
sudo apt install git build-essential \
  qemu-system-arm qemu-efi-aarch64 \
  binutils-multiarch
git clone --branch stabilize/m3-r https://github.com/RolleXXX404/aid-core.git
cd aid-core
rustup toolchain install 1.99.1 \
  --profile minimal --component clippy \
  --target aarch64-unknown-none-softfloat \
  --target aarch64-unknown-uefi
export RUSTUP_TOOLCHAIN=1.99.1
cargo aidctl console
```

Wait for `aid>`. The command names are in English and the current console messages are in Russian.

| At the prompt | What to look for |
| --- | --- |
| `help` | Available commands and shortcuts |
| `cores` and `cpu` | Online CPUs, idle time and context switches |
| `mem` and `proc` | Memory pools, processes and threads |
| `run hog cpu` | Press **Ctrl+C** to interrupt the guest program and return to the shell |
| `poweroff` | Shut down the guest and return to the host |

On a Linux AArch64 host with access to `/dev/kvm`, use `cargo aidctl console --kvm --smp 4`. Over SSH, allocate a terminal with `ssh -t`. To exit QEMU directly, press **Ctrl+A**, then **x**.

### Try the session filesystem

Start `cargo aidctl console --append aid.ramfs=uart` to give the shell
[a temporary directory](docs/adr/084-session-files.md). At `aid>`, enter

```text
fs mkdir notes
fs write notes/demo Hello
fs append notes/demo ' from AID'
fs cat notes/demo
```

The shell prints `Hello from AID`. Run `fs help` for the command list.
Exiting the session removes the directory and all its files.

## See the screen terminal

![AID shell showing four virtual CPUs, uptime and memory pools on the QEMU framebuffer](docs/assets/terminal.png)

*QEMU virt with KVM, four vCPUs and a virtio keyboard. The shell and the kernel log share the framebuffer. Alt+F1 and Alt+F2 switch views. Ctrl+Space switches between English and Russian.*

`cargo aidctl run --keyboard --cpu max --smp 2` types into the guest and checks the pixels in `target/aidctl/screen/`. Use `--usb-keyboard` in place of `--keyboard` to exercise USB HID, PCIe xHCI and SMMUv3. Those frames go to `target/aidctl/screen-usb/`.

## Follow a request through the code

| Start here | Then look at |
| --- | --- |
| [UEFI loader](boot/aid-boot/) | [ACPI to Device Tree](boot/aid-acpidt/) and [CPU topology](kernel/hwgraph/) |
| [System calls](abi/) | [Capability checks](kernel/cap/), [IPC and scheduling](kernel/nucleus/src/) |
| [Device manager](user/devmgr/) | [Service supervisor](user/supervisor/) and [startup](user/init/src/bootstrap.rs) |
| [Keyboard input](user/kbd/) | [Terminal sessions](user/term/src/session.rs), [shell](user/shell/) and [monitor](user/mon/) |
| [File service](user/fs/) | [Block service](user/block/), [virtio-blk](user/vblk/) and [demand paging](docs/adr/068-pager.md) |

The [M0–M3 roadmap](AID-Kernel-Design.md#22-дорожная-карта) tracks the tested configurations. The file service reads and writes RAM files, [FAT32 and exFAT](docs/adr/082-writable-fat.md). [Read-only mappings](docs/adr/118-file-views.md) reflect completed writes and truncation. The Rust port supports [`std::fs` within a granted directory](docs/adr/083-aid-std.md), [threads and TLS](docs/adr/088-std-threads.md), and [standard streams](docs/adr/089-std-io.md).

In QEMU, [PCIe switches and multifunction devices](docs/adr/079-pci-topology.md) work behind root ports with ACS and SMMUv3. Each isolation group allows one active claim. [Device management and process supervision](docs/adr/080-device-services.md) run in separate EL0 processes.

### On hardware

In the [December 28 Orange Pi 6 Plus test](AID%20Labs/Запуск-на-плате.md#одиннадцатый-запуск-28-декабря-2026-года), the M3-R A2 release (`79b78ca9ab`) brought all 12 CPUs online with 16 KiB pages. Seven kernel self-tests and 565 `init` checks passed. Same-core IPC averaged 591 ns per round trip with profiling enabled. All 17 QR pages were recovered from HDMI video. The PCI inventory was incomplete, so the kernel left ECAM untouched. On-board USB input and NVMe I/O still need separate hardware tests.

See the [board checklist](AID%20Labs/Запуск-на-плате.md#6-памятка-пользователю) for the A2 release profile, USB media and HDMI recording instructions. The [preflight review](AID%20Labs/Сверка-M0-M3-2026-12-24.md) separates QEMU coverage from observations still needed on Sky1.

## Verify a change

The [M3-R report](AID%20Labs/M3-R-итоги.md) lists the tested revision,
results and limits of hardware coverage. The [experiment log](AID%20Labs/M3-R.md)
records baseline measurements and reproduced failures.
The [testing guide](docs/README.md#testing) covers
archiving and comparing runs. To test the optional [WASI Preview 1
host](docs/adr/127-wasm-host.md), install clang and lld, then run
`python3 tools/aidwasm.py --test`. The default build has no Wasmi dependency.

| Command | Scope |
| --- | --- |
| `cargo aidctl doctor` | Check the host tools and optional diagnostics |
| `cargo aidctl check` | Host tests, Clippy, structural checks and the unsafe code audit |
| `cargo aidctl run` | Automated boot and ABI checks, ending with `@aid:done status=ok` |
| `cargo aidctl test integ` | Full TCG matrix across CPU models, boot paths, devices and failure cases |
| `cargo aidctl test kvm` | Seven AArch64 KVM cases: FAT32, exFAT, mixed load, UART interrupt delivery, MSI and DMA, virtio and USB keyboards. Requires EDK2. |
| `cargo aidctl record full -- run all` | Save the unfiltered TCG matrix, host checks and debug builds of all four ISA levels |
| `cargo aidctl verify full --suite all --require-clean` | Check the archive against the current clean commit, including coverage and skips |

[CI](.github/workflows/ci.yml) runs fast checks for pushes, pull requests and merge groups. The full TCG, WASI and SDK jobs run on a schedule or by manual dispatch. The [testing guide](docs/README.md#testing) covers separate KVM and release runs and [how to verify an A2 image](docs/adr/124-board-capture.md#проверка-образа-а2) in QEMU. Use a fresh label for every archive.

## Get involved

Read the [contributor guide](CONTRIBUTING.md), explore [starter tasks](CONTRIBUTOR_TASKS.md) or [report a hardware result](https://github.com/RolleXXX404/aid-core/issues/new/choose). Please [report security issues privately](SECURITY.md).

[Community](COMMUNITY.md) · [Support](SUPPORT.md) · [Apache 2.0](LICENSE) · [Attribution](NOTICE) · [Console font under OFL 1.1](kernel/fbcon/FONT-LICENSE.txt)
