# AID Core

[![CI](https://github.com/RolleXXX404/aid-core/actions/workflows/ci.yml/badge.svg)](https://github.com/RolleXXX404/aid-core/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.99%2B-orange.svg)](https://www.rust-lang.org)
[![Architecture](https://img.shields.io/badge/arch-AArch64%20(ARMv8%2B)-green.svg)](https://developer.arm.com/architectures/arm-architecture/a-profile)
[![Языки: Rust / Assembly](https://img.shields.io/badge/language-Rust%2FAssembly-informational.svg)](#языки)

> **Capability-based event-driven microkernel for ARMv8+, measured on real hardware.**
>
> Асинхронное ядро с capability-моделью, кольцами как основным интерфейсом, драйверами в EL0 и измеряемой производительностью на железе (Orange Pi 6 Plus, 12 ядер CIX P1).

---

## Ключевые метрики (на железе, release-сборка)

| Метрика | Значение | Условия |
|---|---|---|
| **Круг IPC «вызов + ответ»** | **437 нс** (≈ 656 тактов) | Cortex-A720 @ 1.5 GHz, Orange Pi 6 Plus |
| **Системный вызов** | 240 нс | быстрый путь, без capability |
| **Операция кольца (в пакете)** | 162 нс | SQ/CQ, batch submit |
| **Вызов с capability** | 1.58 мкс | перенос до 4 capabilities |
| **Прерывание / пинг 11 ЦП-ядер** | 2 мкс / 8 мкс | GICv3, ITS |
| **Ранний MMU после входа в ядро** | **0.25 с** | identity map, вся RAM, DTB, UART |
| **ЦП-ядра в работе** | 12 из 12 | классы измерены самим ядром (PMU) |

> ⚠️ Это **абсолютные** цифры. Сравнение с Linux/seL4 на той же плате — в планах (см. [дорожную карту](#дорожная-карта)). Способ замера описан в [программе исследований](AID%20Labs/AID_kernel_research_program.md).

---

## Архитектура в двух словах

```mermaid
graph TB
    subgraph EL0["EL0 — Пользовательское пространство"]
        APP["Приложения"]
        SVCS["Системные сервисы\n(init, tty, shell, mon, pcid…)"]
        DRV["Драйверы\n(virtio, UART, PCIe, NVMe…)"]
    end

    TRUST["────────────────── Граница доверия ──────────────────"]

    subgraph KERNEL["EL2/EL1 — Ядро AID (Nucleus)"]
        CAP["Capabilities\n(CSpace, отзыватели, бэджи)"]
        IPC["IPC и кольца\n(быстрый путь, LINK/UNDO/DRAIN)"]
        MEM["Память\n(пулы, квоты, W^X, возврат таблиц)"]
        SCHED["Планировщик\n(EEVDF, гетерогенность, QoS)"]
        HWG["HwGraph\n(топология, классы ЦП, эрраты)"]
        IRQ["Прерывания\n(GICv2/v3, ITS, таймеры, IPI)"]
        SMMU["SMMUv3 / DMA\n(домены, MSI, PCIe)"]
        TRACE["Трассировка\n(perfetto-совместимая)"]
        DIAG["Диагностика\n(снимок, клог, QR-журнал)"]
        ARCH["Архитектурный слой AArch64\n(включение MMU, векторы, PSCI)"]
        PLAT["Платформа\n(ACPI/DT → FDT, GIC, PSCI)"]
    end

    EL0 --> TRUST
    TRUST --> KERNEL

    style EL0 fill:#e8f5e9,stroke:#2e7d32
    style KERNEL fill:#fff3e0,stroke:#ef6c00
    style TRUST fill:#fce4ec,stroke:#c2185b
```

Зависимости идут только вниз: `abi → core → platform → arch`. Логика (CSpace, EEVDF, buddy, таблицы страниц, очередь таймеров, MPSC) вынесена в крейты **без `unsafe`** и тестируется на хосте; в ядре остаются привязки к железу и `unsafe`-обёртки.

**[Полная архитектурная диаграмма с потоками данных →](ARCHITECTURE.md)**

---

## Why not Linux / seL4?

| Аспект | Linux | seL4 | **AID Core** |
|---|---|---|---|
| **Модель прав** | Ambient authority (UID/GID, capabilities — надстройка) | Capability-based (формально верифицировано) | **Capability-based из корня**, CSpace с поколениями слотов, бэджи, отзыватели с цепочками делегирования |
| **Интерфейс** | Синхронные syscalls, `ioctl`, `fork/exec` | Синхронный IPC (endpoint/reply) | **Асинхронность по умолчанию**: кольца SQ/CQ + быстрый синхронный путь как частный случай |
| **Планирование** | CFS/EEVDF, глобальные очереди | Приоритетный, нет гетерогенности | **EEVDF на ЦП-ядро**, вес = измеренная емкость (PMU), NUMA/кэш-аффинити из HwGraph |
| **Драйверы** | В ядре (монолит) или модули | В пользовательском режиме (но минимально) | **Все драйверы в EL0**, SMMUv3 программирует ядро, DMA по умолчанию заблокирован |
| **Железо** | Декларации (DT/ACPI), платформенно-зависимый код | Абстрагировано, ограниченная поддержка ARM | **HwGraph** — единый граф: топология, классы ЦП **по замеряемым данным**, эрраты по MIDR, FEAT_* |
| **Безопасность памяти** | C, ~70% уязвимостей — memory safety | C + формальная верификация (изоляция) | **Rust edition 2024**, `unsafe` 1.6% строк (бюджет 5%), `#![forbid(unsafe_code)]` везде кроме 25 модулей |
| **Наблюдаемость** | perf, tracepoints, eBPF (последующее) | Минимально | **Встроена с дня 0**: per-core трассировка, счётчики без RMW, снимок состояния, QR-журнал на плате |
| **Энергия** | Не ресурс первого класса | Нет | **Энергия = ресурс первого класса** (P7): модель, учёт, планирование в джоулях |
| **Виртуализация** | KVM (отдельный модуль) | Нет (наводится отдельно) | **EL2 нативно**: VM и Realm (Arm CCA) — часть архитектуры |
| **Загрузка** | GRUB/UEFI, initramfs | Различные | **UEFI-приложение `aid-boot`**, ACPI→DT мост, BootInfo, QR-журнал без UART |
| **Совместимость** | POSIX, Linux ABI | Минимальная | **Не-цель**: POSIX — библиотека над ядром, Linux — лёгкая VM (P1) |

**Коротко:** AID не пытается быть «лучше Linux» или «как seL4, но проще». Это **новая архитектура** для железа 2020-х: гетерогенные многоядерники, NVMe/микросекунды, DMA-угрозы, энергозависимость, Spectre/MTE/PAC — где старые абстракции (`fork`, `ioctl`, ambient authority, синхронность по умолчанию) становятся **лиабилити** (обязательством, а не активом).

---

## Состояние: что работает

### На реальном железе (Orange Pi 6 Plus, CIX P1: 4×A520 + 8×A720)

- Ядро загружается через UEFI (`aid-boot`), строит HwGraph из ACPI/DT
- 12 ЦП-ядер в работе, классы измерены самим ядром (PMU + проверка правдоподобия)
- Журнал с платы снимается **QR-кодами** с экрана (ОЗУ обнуляется при сбросе) — 8 запусков подряд, контрольные суммы сходятся
- Оболочка на UART, монитор системы, терминальный стек (Э0–Э4)

### В QEMU (CI)

- **52 кейса** матрицы: CPU cortex-a53…max, GICv2/v3, EL1/EL2, до 64 ЦП-ядер, 4K/16K гранулы, UEFI DT/ACPI, SMMU/PCIe/virtio, QR-журнал, паника/стек/W^X
- **532 проверки ABI** из EL0 в `init`; фаззер системных вызовов в каждом прогоне
- **520+ модульных тестов** хоста; clippy ядра/хоста/загрузчика — без замечаний

### Дисциплина

- **0 внешних зависимостей** — весь workspace из своих крейтов
- `unsafe` — только в 25 модулях ядра (**1.6%** строк, бюджет 5%), у каждого блока `// SAFETY:`; остальные модули — `#![forbid(unsafe_code)]`
- **60+ ADR** — журнал решений с отвергнутыми альтернативами и разделами «не достигнуто»
- Мутационное тестирование (тест обязан ловить сломанную строку), мутационный фаззер всех разборщиков недоверенного ввода (DT, ACPI, ELF, пакет, BootInfo, журнал, трассировка)
- Воспроизводимый образ, `SECURITY.md`, CI на каждый push

---

## Быстрый старт

```sh
# Один раз: цель ядра
rustup target add aarch64-unknown-none-softfloat aarch64-unknown-uefi

# QEMU (Debian/Ubuntu/WSL)
sudo apt install qemu-system-arm qemu-efi-aarch64

# В Termux / proot-Debian
pkg install qemu-system-aarch64-headless

# Проверка окружения
cargo aidctl doctor

# Быстрая проверка: тесты, clippy, unsafe-audit
cargo aidctl check

# Сборка и запуск в QEMU (cortex-a53, 4 ЦП, EL2)
cargo aidctl run

# С конкретным CPU и самопроверками
cargo aidctl run --cpu cortex-a76 --selftest brk,panic

# Полный прогон (только по команде — идёт долго)
cargo aidctl run all

# Путь платы: UEFI + aid-boot
cargo aidctl run --uefi --cpu max --level a2

# Каталог ESP для настоящей платы (Orange Pi 6 Plus)
cargo aidctl esp --level a2   # → target/aidctl/esp-board/
```

`cargo aidctl` — псевдоним из `.cargo/config.toml` для `cargo run -p aidctl --`.

Параметры ядра: `aid.kaslr=0`, `aid.granule=4k|16k`, `aid.selftest=…`, `aid.halt=1`, `aid.smmu=off`, `aid.init=service` (оболочка вместо проверок).

---

## Устройство репозитория

```
kernel/nucleus/     ядро (bin): вход и векторы на asm, PSCI, консоль, опрос ЦП-ядер, паника
  src/arch/         boot.S, vectors.S, системные регистры, исключения, PSCI, включение MMU
  src/mm/           физическая карта, таблицы страниц, KASLR, переход в верхнюю половину
  src/irq/          GICv2/v3, диспетчер IRQ, таймеры, IPI, ITS (LPI/MSI)
  src/              cap, thread, process, sched, schedctx, ipc, wait, notify, channel,
                    ring, vm, dev, smmu, dma, pcie, port, pool, trace, diag, klog, …
kernel/             вспомогательные крейты БЕЗ unsafe (тестируются на хосте):
  mm/               гранулы, дескрипторы, таблицы страниц, buddy, пулы, PageTree
  cap/              права, дескрипторы, CSpace, отзыватели, IndexGuard
  sched/            полоса EEVDF, интрузивная очередь сущностей
  hwgraph/          модель железа: ID-регистры, FEAT_*, кэши, уровни ISA, классы по замерам
  fdt/ elf/         разбор DTB и ELF без выделения памяти, с проверками
  time/ sync/       очередь таймеров с допуском; почтовый ящик ЦП-ядра (MPSC)
  trace/ diag/      формат буферов трассировки; раскладка снимка и представления
  fbcon/ qr/        журнал на экране (шрифт 8×16); QR-кодировщик (сверен с segno)
  bootpkg/ bootinfo/ загрузочный пакет и блок передачи от загрузчика
boot/aid-boot/      загрузчик UEFI: ядро, пакет и параметры с тома, BootInfo, переход в ядро
boot/aid-acpidt/    мост ACPI → DT (статические таблицы → минимальный FDT)
abi/                ABI ядра для ядра и программ: номера вызовов, ошибки, права, протоколы
user/               программы EL0:
  init/             первая программа: проверяет ядро из EL0, событийный супервизор службы
  sys/ launch/      aid-sys (вызовы, IPC, сеанс, io); aid-launch (сборка процессов в EL0)
  tty/ term/        сервер терминалов; дисциплина строки, редактор, ANSI, ключи, сеанс
  shell/ mon/       оболочка (run, конвейер, история, Tab); монитор состояния
  vcon/ vblk/ uart/ драйверы virtio-console, virtio-blk, PL011 в EL0
  pcid/ virtq/      сервис шины PCI; теневой учёт дескрипторов virtqueue
  echo/ probe/ shm/ chan/ ringcheck/ hog/ fuzz/  проверочные программы и фаззер
tools/aidctl/       отладочная утилита (без внешних зависимостей)
tools/mutfuzz/      мутационный фаззер разборщиков
AID Labs/           программа исследований, аудит, журнал запусков на плате, концепты
```

Машинные строки ядра (разбирает `aidctl`): `@aid:boot`, `@aid:platform`, `@aid:cpu`, `@aid:hw`, `@aid:features`, `@aid:selftest`, `@aid:init`, `@aid:proc-spawn`, `@aid:proc-exit`, `@aid:proc-terminate`, `@aid:caps`, `@aid:sched`, `@aid:smmu`, `@aid:stack`, `@aid:calib`, `@aid:class`, `@aid:pools`, `@aid:ipc`, `@aid:trace`, `@aid:diag`, `@aid:qr`, `@aid:panic`, `@aid:bt`, `@aid:done`.

---

## Документы

| Документ | Что в нём |
|---|---|
| [`AID-Kernel-Design.md`](AID-Kernel-Design.md) | источник истины: архитектура, ABI, журнал решений (ADR) |
| [`CLAUDE.md`](CLAUDE.md) | правила для агента и инварианты кода по темам |
| [`SECURITY.md`](SECURITY.md) | как сообщить об уязвимости, сроки ответа и раскрытия |
| [`AID Labs/AID_kernel_research_program.md`](AID%20Labs/AID_kernel_research_program.md) | исследовательская программа: гипотезы, замеры, журнал H1–H24 |
| [`AID Labs/Запуск-на-плате.md`](AID%20Labs/Запуск-на-плате.md) | журнал восьми запусков на Orange Pi 6 Plus |
| [`AID Labs/Концепт-TTY-и-монитора.md`](AID%20Labs/Концепт-TTY-и-монитора.md) | терминал, монитор, оболочка (этапы Э0–Э6) |
| [`AID Labs/AIDFS-концепт.md`](AID%20Labs/AIDFS-концепт.md) | концепт родной файловой системы (0.3) |
| [`AID Labs/Аудит-ядра-2026-10-25.md`](AID%20Labs/Аудит-ядра-2026-10-25.md) | аудит ядра: находки и статус |
| [`AID Labs/Уроки-OpenSSF-LFD121.md`](AID%20Labs/Уроки-OpenSSF-LFD121.md) | уроки LFD121: что есть, пробелы и путь |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | диаграммы архитектуры (Mermaid) |

---

## Дорожная карта

Вехи M0 «Искра» → M1 «Каркас» → M2 «Нерв» → M3 «Ткань» выполнены по критериям выхода; терминал Э0–Э4 (ADR 059–063) сделан; M4 «Разум» начат (калибровка классов ЦП-ядер).

**Ближайшее (по порядку):**

1. **Загрузка до init за 100 мс** — убрать UART из критического пути.
2. **Замеры на плате в тактах PMU** (медиана/p99): IPC, переключение контекста, пробуждение, кольцо без входа; **сравнение с Linux производителя на той же плате**.
3. **Аппаратная защита памяти (P8)**: PAN → PAC/BTI → MTE, каждая с заказанным нарушением.
4. **PCIe, SMMU, NVMe в EL0 (M-d)** → журнал между сеансами → AIDFS.
5. **Энергия и частоты (P7, SCMI)**: энергомодель, учёт, внешний замер.
6. **Терминал Э5**: экран и клавиатура (`fbterm` в EL0), цвет и атрибуты.

Для каждого пункта в [программе исследований](AID%20Labs/AID_kernel_research_program.md) записан конкретный способ проверки и критерий отказа.

---

## Безопасность

Нашли уязвимость — следуйте [`SECURITY.md`](SECURITY.md) (сроки ответа и раскрытия).  
Модель угроз включает скомпрометированный драйвер и вредоносное устройство: драйверы в EL0, SMMU по умолчанию блокирует DMA, журнал защищён от подделки машинных строк.

---

## Языки

| Язык | Доля | Где используется |
|---|---|---|
| **Rust** | **99.8%** | Весь код: ядро, крейты, загрузчик, программы EL0, инструменты |
| **Assembly (AArch64)** | **0.2%** | `boot.S`, `vectors.S`, `mem.S` — вход, векторы исключений, `memcpy`/`memset` |

SPDX-идентификаторы в исходниках: `Apache-2.0` для кода, `OFL-1.1` для шрифта консоли.

---

## Лицензия

Код AID Core — под [Apache License 2.0](LICENSE): свобода использовать, улучшать и встраивать, явный патентный грант и защита от патентных исков, отказ от ответственности. Атрибуция — в [NOTICE](NOTICE).

Шрифт консоли (`kernel/fbcon/src/font.rs`, подмножество GNU Unifont) — под [SIL Open Font License 1.1](kernel/fbcon/FONT-LICENSE.txt), отдельно от кода.

---

*AID — исследовательский проект. Ядро уже не макет, но «системой, в которой работают» (накопитель, сеть, файловая система) ещё предстоит стать. Честный список того, что доказано и что ещё доказать — в [программе исследований](AID%20Labs/AID_kernel_research_program.md).*