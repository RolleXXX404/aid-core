# AID community

[English](COMMUNITY.md) · [Русский](COMMUNITY.ru.md)

AID is developed in the open. The project welcomes people interested in operating systems, microkernels, Rust, AArch64, embedded platforms, systems security, testing, and technical documentation.

## Ways to participate

- **Try it:** follow the [README](README.md) and report whether the documented QEMU workflow works on your host.
- **Review the design:** read [AID-Kernel-Design.md](AID-Kernel-Design.md) and ask focused questions about specific invariants or trade-offs.
- **Test hardware:** report the exact board, SoC, firmware, boot path, image level, and working/unsupported devices.
- **Improve documentation:** clarify build steps, explain an existing subsystem, fix stale references, or translate material.
- **Contribute code:** start with a scoped issue and discuss architectural impact before changing kernel invariants.
- **Improve tests:** add regression cases, strengthen parsers, and document reproducible concurrency or failure scenarios.

## Where to communicate

- Use [GitHub Issues](https://github.com/RolleXXX404/aid-core/issues) for reproducible bugs, actionable tasks, and concrete documentation corrections.
- Use [Pull Requests](https://github.com/RolleXXX404/aid-core/pulls) for reviewed changes.
- If GitHub Discussions is enabled for this repository, use it for open-ended architecture questions and community introductions. If it is not enabled, open a focused issue labelled as a design question or contact the maintainer through the repository.
- For suspected vulnerabilities, use the private process in [SECURITY.md](SECURITY.md), never a public issue.

## Contribution areas

| Area | Useful contributions |
|---|---|
| Kernel and architecture | Invariant reviews, scheduler/IPC/VM analysis, narrowly scoped fixes |
| Rust and `no_std` | API review, safe abstractions, build and lint improvements |
| AArch64 and hardware | QEMU coverage, board bring-up reports, firmware/platform compatibility |
| Security | Threat-model review, boundary analysis, regression tests; report vulnerabilities privately |
| Testing and tooling | Reproducible tests, fuzzing improvements, `aidctl` usability |
| Documentation | English/Russian translation, diagrams, tutorials, troubleshooting |

## Communication principles

Technical disagreement is welcome. Keep it evidence-based and respectful; critique designs and code, not contributors. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Language

English is the default language for new public documentation and cross-community discussions. Russian documentation is maintained alongside English where practical. You do not need to be fluent in both languages to contribute.

## For maintainers

Suggested GitHub labels: `good first issue`, `help wanted`, `documentation`, `kernel`, `architecture`, `memory-management`, `scheduler`, `security`, `hardware`, and `testing`. Create these labels in repository settings before assigning them to issues.
