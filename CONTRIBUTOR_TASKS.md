# Suggested first contribution tasks

[English](CONTRIBUTOR_TASKS.md) · [Русский](CONTRIBUTOR_TASKS.ru.md)

This is a proposed starter backlog, not a list of confirmed bugs or already-open GitHub issues. The maintainer should verify each task against the current branch before opening it publicly.

## Beginner

### 1. Reproduce the QEMU quick start on a second host
- **Area:** documentation / testing
- **Relevant files:** `README.md`, `tools/aidctl/`
- **Result:** a sanitized report with host OS, Rust version, QEMU version, exact commands, and outcome.
- **Acceptance:** a maintainer can reproduce the report; any documentation mismatch is linked to a precise line.

### 2. Review and improve the English architecture overview
- **Area:** documentation
- **Relevant files:** `ARCHITECTURE.en.md`, `ARCHITECTURE.md`, `AID-Kernel-Design.md`
- **Result:** corrections to terminology and diagrams, with references to the Russian design source.
- **Acceptance:** every technical correction is traceable to an existing design section or implementation path.

### 3. Add a troubleshooting entry for one reproducible setup issue
- **Area:** documentation
- **Relevant files:** `README.md`, `SUPPORT.md`, `tools/aidctl/`
- **Result:** one concise troubleshooting section for a verified issue.
- **Acceptance:** the issue is reproducible and the proposed resolution is tested or clearly labelled as a diagnostic step.

### 4. Review GitHub issue forms
- **Area:** community / tooling
- **Relevant files:** `.github/ISSUE_TEMPLATE/`
- **Result:** usability feedback and narrowly scoped improvements to forms.
- **Acceptance:** YAML parses, required fields are useful, and no secret or vulnerability details are requested publicly.

## Intermediate

### 5. Add a Markdown-link validation check
- **Area:** CI / documentation
- **Relevant files:** `.github/workflows/ci.yml`, documentation files
- **Result:** CI checks local Markdown links without requiring network access.
- **Acceptance:** broken relative links fail the check; external links are not made a flaky CI dependency; CI security conventions are preserved.

### 6. Add a structured `aidctl doctor` documentation reference
- **Area:** tooling / documentation
- **Relevant files:** `tools/aidctl/src/doctor.rs`, `tools/aidctl/src/main.rs`, `README.md`
- **Result:** documented diagnostics and exit-code meanings backed by actual implementation.
- **Acceptance:** all listed checks and exit semantics match the implementation.

### 7. Reproduce one hardware bring-up step on a documented board
- **Area:** AArch64 / hardware
- **Relevant files:** `AID Labs/Запуск-на-плате.md`, `boot/`, `kernel/`
- **Result:** a sanitized compatibility report for one exact board/firmware combination.
- **Acceptance:** report includes exact commit, firmware, boot method, logs, working and untested components.

## Advanced

### 8. Review capability revocation invariants
- **Area:** kernel / security
- **Relevant files:** `kernel/cap/`, `kernel/nucleus/src/cap.rs`, `AID-Kernel-Design.md`
- **Result:** an evidence-based review of stale handles, delegated rights, revocation ordering, and object teardown.
- **Acceptance:** findings reference code and invariants; suspected exploitable vulnerabilities are reported privately.

### 9. Review lifecycle and teardown race coverage
- **Area:** kernel / concurrency
- **Relevant files:** `kernel/nucleus/src/process.rs`, `kernel/nucleus/src/wait.rs`, `kernel/nucleus/src/ring.rs`, relevant tests
- **Result:** identify missing interleavings and propose focused regression tests.
- **Acceptance:** test cases state the interleaving, expected invariant, and reproducible failure condition if one exists.

### 10. Review SMMU/DMA failure handling
- **Area:** hardware / security
- **Relevant files:** `kernel/nucleus/src/smmu.rs`, `kernel/nucleus/src/dma.rs`, `AID-Kernel-Design.md`
- **Result:** map queue errors, domain lifecycle, and failure containment to tests and documented platform constraints.
- **Acceptance:** review distinguishes implemented behaviour from unsupported hardware paths; no safety claim is made without evidence.

## Before opening these tasks

Check the current source, existing issues, and active roadmap. Do not mark an item `good first issue` or `help wanted` until the maintainer has confirmed scope and is available to review a contribution.
