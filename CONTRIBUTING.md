# Contributing to AID

[English](CONTRIBUTING.md) · [Русский](CONTRIBUTING.ru.md)

Thank you for your interest in AID. Contributions of code, tests, documentation, hardware reports, and careful architecture reviews are welcome.

AID is experimental and its architecture is still evolving. A small, well-scoped and reproducible contribution is more useful than a large change that silently alters kernel invariants.

## Before you start

1. Read the [README](README.md) and [architecture design](AID-Kernel-Design.md).
2. Check existing issues and pull requests before starting overlapping work.
3. For changes to ABI, capability semantics, memory ordering, scheduler invariants, interrupt handling, or trust boundaries, open a design discussion/issue first.
4. Never include secrets, private keys, credentials, device-owner data, or sensitive logs in an issue or pull request.

## Development environment

The CI workflow currently pins Rust `1.99.1`, installs Clippy, and adds the AArch64 kernel and UEFI targets. A Debian/Ubuntu setup is shown below; use the repository CI workflow as the source of truth if these instructions and CI diverge.

```sh
rustup toolchain install 1.99.1 --profile minimal --component clippy \
  --target aarch64-unknown-none-softfloat --target aarch64-unknown-uefi
export RUSTUP_TOOLCHAIN=1.99.1
sudo apt install build-essential qemu-system-arm qemu-efi-aarch64 binutils-multiarch
```

The repository defines the `cargo aidctl` alias in `.cargo/config.toml`.

## Build and test

Start with the checks used by the project:

```sh
cargo aidctl doctor
cargo aidctl check
python3 -B -m unittest discover -s tools
```

The fast CI job also builds debug and release images and runs
`python3 tools/aidwasm.py --check` with clang and lld. Wasmi has
its own workspace and lockfile. To reproduce the build comparisons,
set `CARGO_INCREMENTAL=0` before building either revision.

To build and boot the default QEMU configuration:

```sh
cargo aidctl run
```

To run a selected CPU model and self-tests:

```sh
cargo aidctl run --cpu cortex-a76 --selftest brk,panic
```

Use `cargo aidctl console` for a live shell. Run the full TCG matrix with the command below. The [testing guide](docs/README.md#testing) covers selecting cases, decoding QR logs and running the separate KVM suite.

```sh
cargo aidctl test integ
```

The complete workflow is available as:

```sh
cargo aidctl run all
```

The `qemu` job runs on a schedule or by manual dispatch. To report a
milestone result, [record and verify the complete suite](docs/README.md#m3-r-acceptance--приёмка-m3-r)
on a clean commit. Inspect `data["test integ"]` in the saved report.
Give filtered or repeated cases separately, including any failures.

For board-specific testing, first read the relevant instructions in `AID Labs/` and state the exact board, firmware, boot method, image level, and configuration used.

## Code and documentation guidelines

- Keep changes focused. Split unrelated refactors from functional changes.
- Preserve the dependency direction and crate boundaries documented by the project.
- Do not introduce `unsafe` without a compelling reason, a documented safety argument, and review of the affected invariants.
- Do not weaken capability checks, memory isolation, DMA restrictions, or validation of untrusted input for convenience.
- Treat concurrency, cancellation, teardown, resource reuse, and error paths as first-class behavior.
- Add or update tests when behavior changes. For concurrency-sensitive changes, describe the interleavings and invariants the tests cover.
- Update the architecture document or relevant ADR when an accepted design decision changes.
- Keep comments focused on invariants and reasons, not on restating the code.
- Do not add performance claims without a reproducible procedure, environment details, repeated measurements, and relevant distributions.

## Pull request checklist

Before requesting review:

- [ ] The change has a clear scope and rationale.
- [ ] Relevant tests were added or updated.
- [ ] `cargo aidctl check` passes, or any failure is explained with evidence.
- [ ] The relevant QEMU or hardware test was run when applicable; environment and command are recorded.
- [ ] Documentation and ADRs are updated where needed.
- [ ] No generated artifacts, credentials, private logs, or unrelated files are included.
- [ ] New dependencies are justified and discussed before being introduced.

A green CI run does not replace review of kernel safety and concurrency invariants.

## Reporting a bug

Use the GitHub bug report form. Include the commit, target (QEMU model or physical board), exact command/configuration, reproduction steps, expected and observed behavior, and relevant sanitized logs. For suspected security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Good first contributions

Useful entry points include documentation improvements, reproducing the documented QEMU workflow on another host, checking links and build instructions, reviewing hardware compatibility notes, and adding focused tests to an existing subsystem. A task should be agreed with the maintainer before substantial implementation begins.

## License

By submitting a contribution, you agree that it may be distributed under the repository's applicable license. The project is currently licensed under Apache-2.0; individual assets may carry separate notices. Do not submit material whose licensing or provenance you cannot establish.
