# AID Core documentation · Документация

[English quick start](../README.md) · [Запуск на русском](../README.ru.md) · [CI](../.github/workflows/ci.yml)

## Reading guide · С чего начать

| Topic | English | Русский |
| --- | --- | --- |
| System design | [Architecture overview](../ARCHITECTURE.en.md) | [Схемы](../ARCHITECTURE.md) · [Проект ядра](../AID-Kernel-Design.md) |
| First change | [Contributing](../CONTRIBUTING.md) · [Starter tasks](../CONTRIBUTOR_TASKS.md) | [Участие](../CONTRIBUTING.ru.md) · [Первые задачи](../CONTRIBUTOR_TASKS.ru.md) |
| Help | [Support](../SUPPORT.md) · [Community](../COMMUNITY.md) | [Помощь](../SUPPORT.ru.md) · [Сообщество](../COMMUNITY.ru.md) |
| Reporting a vulnerability | [Private reporting](../SECURITY.md) | [Закрытое сообщение](../SECURITY.ru.md) |

The [design reference](../AID-Kernel-Design.md) is maintained in Russian. It covers the ABI, invariants and [roadmap](../AID-Kernel-Design.md#22-дорожная-карта). The [board log](../AID%20Labs/Запуск-на-плате.md) records physical hardware tests separately from QEMU runs.

[Программа исследований](../AID%20Labs/AID_kernel_research_program.md) описывает методику измерений. [Журнал запуска на плате](../AID%20Labs/Запуск-на-плате.md) содержит результаты на Orange Pi 6 Plus. [Концепция терминала](../AID%20Labs/Концепт-TTY-и-монитора.md) описывает протоколы устройств и сеансов.

[M0–M3 preflight review · Сверка перед запуском](../AID%20Labs/Сверка-M0-M3-2026-12-24.md) · [Orange Pi 6 Plus · Инструкция](../AID%20Labs/Запуск-на-плате.md#6-памятка-пользователю)

## Testing

Run commands from the repository root. `console` gives you a live UART. `run --service` supplies a script and checks its output. Use `test integ` for TCG and `test kvm` for a separate set of AArch64 host tests.

Запускайте команды из корня репозитория. Команда `console` открывает оболочку, а `run --service` автоматически вводит команды и проверяет ответы. Для проверки отдельного случая задайте `AIDCTL_CASES` только для одной команды.

```sh
cargo aidctl help
cargo aidctl doctor
cargo aidctl check
cargo aidctl run --service --smp 2
AIDCTL_CASES=service-uart,service-sak cargo aidctl test integ
```

| Goal · Задача | Command · Команда |
| --- | --- |
| Live UART · Оболочка | `cargo aidctl console` |
| UEFI and ACPI · Загрузка по ACPI | `cargo aidctl run --acpi --cpu max --smp 2` |
| [Shell files · Файлы сеанса](adr/084-session-files.md) | `AIDCTL_CASES=service-files,service-files-uefi,service-files-sak,service-files-stop,service-files-three cargo aidctl test integ` |
| [Rust std · Файлы, потоки и терминал](adr/089-std-io.md) | `python3 tools/aidstd.py --test` |
| [Wasmi · Пример WASI в EL0](adr/127-wasm-host.md) | `python3 tools/aidwasm.py --test --record wasm-tcg` |
| WASI with KVM · WASI на KVM | `python3 tools/aidwasm.py --test --kvm --record wasm-kvm` |
| [File views · Отображения файлов](adr/118-file-views.md) | `AID_MEDIA_CHECK=1 AIDCTL_CASES=fat32-write,exfat-write cargo aidctl test integ` |
| [VM and process exit · Память и завершение процессов](adr/112-process-reclaim.md) | `AIDCTL_CASES=vm-steps-4k,vm-steps-16k,terminate-blocked cargo aidctl test integ` |
| [IRQ routing · Перенос векторов](adr/114-irq-vector-route.md) | `AIDCTL_CASES=pci-msix,its-second,gicv2m-edu-4k,gicv2m-msix-16k,gicv2m-blocked cargo aidctl test integ` |
| DMA and MSI · Доставка прерываний | `AIDCTL_CASES=smmu-edu cargo aidctl test integ` |
| Four PCIe roots · Четыре корня PCIe | `AIDCTL_CASES=uefi-acpi-pci-roots,service-usb-pci-roots cargo aidctl test integ` |
| PCIe root ports · Устройства за корневыми портами | `AIDCTL_CASES=pci-port-pair,pci-port-nvme,uefi-acpi-pci-high-bus,service-usb-pci-port cargo aidctl test integ` |
| Screen and USB · Экран и USB | `cargo aidctl run --usb-keyboard --smp 2` |
| KVM on AArch64 · KVM на AArch64 | `cargo aidctl test kvm` |
| Full TCG matrix · Полная матрица TCG | `cargo aidctl test integ` |
| Mixed load · Два терминала, файлы, ЦП и память | `AIDCTL_CASES=service-mixed cargo aidctl test integ` |
| [PL011 and GICv3 · Повторный приём UART](adr/136-level-spi.md) | `AIDCTL_CASES=service-uart-rearm,service-uart-queue cargo aidctl test integ` |
| Latency distributions · Гистограммы задержек | `cargo aidctl run --smp 4 --append 'aid.sched=baseline aid.profile=1'` |
| Perfetto · Хвост самописца | `cargo aidctl run --append aid.trace_tail=128` → `cargo aidctl trace` |

### Measurements · Измерения

Each label creates a new archive in `target/aidctl/runs`. `compare` requires matching machine, compiler, profile, options and environment. `verify` checks the source manifest and the complete named suite. Keep raw logs, images and board dumps outside Git.

Для каждой серии нужна новая метка. Команды `record`, `compare`, `verify` и `host` используют Python 3 и стандартную библиотеку. Исходники во время серии должны быть неизменны. Для сравнения двух ревизий используйте одинаковую команду и конфигурацию, обе серии поместите в `target/aidctl/runs`. Значение границ интервалов и процентилей описано в [ADR 125](adr/125-measurements.md).

В CI для воспроизводимости установлено `CARGO_INCREMENTAL=0`.
Перед локальной приёмкой установите то же значение в окружении
команд сборки, SDK, WASI и измерений. `compare` учитывает также
`CI` и переопределения `incremental` и `codegen-units` для dev и
release. У обычного локального запуска и у запуска с `CI=true`
значения по умолчанию у Cargo могут различаться.

Начиная с формата 2, в архиве UEFI `configuration.edk2` содержит путь и SHA-256
использованной прошивки, `samples[].binaries["aid-boot.efi"]` —
SHA-256 загрузчика AID. У двух сравниваемых серий прошивка должна
совпадать. Если она изменилась на том же пути, начните новую пару
серий в одинаковом окружении.

Формат 3 сохраняет `source_root`. При переносе архива `verify` и
`compare` повторно извлекают параметры каждой машины из её отчёта.
Наличие исходного каталога сборки на новом хосте не требуется.

`AID_QEMU` задаёт исполняемый файл QEMU, `AID_QEMU_EFI` — файл
прошивки EDK2 для `virt`. Например, для проверки в отдельной сборке
можно передать `AID_QEMU=/opt/qemu/bin/qemu-system-aarch64` и
`AID_QEMU_EFI=/opt/qemu/share/QEMU_EFI.fd` перед командой.
При ошибке в явном пути прошивки запуск UEFI отклоняется. Если
переменная не задана, действуют стандартные пути Debian и Fedora.

При параллельной установке нескольких версий QEMU укажите также
`QEMU_MODULE_DIR` из той же сборки, что и `AID_QEMU`. Например, для
распакованных пакетов Debian arm64 это `…/usr/lib/aarch64-linux-gnu/qemu`.
В `cargo aidctl doctor` должна быть доступна модель `virtio-gpu-device`.
При `AID-ENV-0014` проверьте, что вывод
`"$AID_QEMU" -machine virt -device virtio-gpu-device,help` содержит
заголовок `virtio-gpu-device options:`. QEMU 10 может вернуть код 0
и при отсутствии модели.

```sh
export CARGO_INCREMENTAL=0
cargo aidctl record before --repeat 3 -- lab bench --debug
cargo aidctl record after --repeat 3 -- lab bench --debug
cargo aidctl compare before after
cargo aidctl record full -- run all
cargo aidctl verify full --suite all
cargo aidctl --json diag target/aidctl/runs/full/001/report.json > target/aidctl/full-diag.json
cmp target/aidctl/full-diag.json target/aidctl/last-report.json
fsck.fat -n target/aidctl/probe-fat32.img
fsck.exfat -n target/aidctl/probe-exfat.img
cargo aidctl record kvm -- test kvm
cargo aidctl verify kvm --suite kvm
cargo aidctl record kvm-release -- test kvm --release
cargo aidctl verify kvm-release --suite kvm-release
cargo aidctl record release -- build --release --level all
cargo aidctl verify release --suite release
```

For acceptance on a committed revision, add `--require-clean` to each
`verify`. It checks Git status at both ends of the run and again when
you verify the archive. Snapshots without `.git` still support ordinary
`verify` by source hashes.

Для приёмки на одном коммите добавьте `--require-clean` к каждой
команде `verify`. Сверяются исходники, SHA коммита и чистота дерева
при записи и проверке. Для [образа A2 с QR и журналом на ESP](adr/124-board-capture.md#проверка-образа-а2)
служит `verify МЕТКА --suite a2 --image ФАЙЛ --require-clean`.

Для отдельной выгрузки с платы используйте `record board09 -- board путь/к/AID --log LOG-QR.TXT` и `host linux09 --board target/aidctl/runs/board09/001/report.json` после `cargo aidctl`. [ADR 124](adr/124-board-capture.md) описывает сопоставление разных загрузок и границы проверки устройств.

The KVM tests require read and write access to `/dev/kvm` in the current session, GICv3 with ITS and AArch64 EDK2. QEMU runs at EL1 with `-cpu host`. For CPU models and instruction counting use TCG.

Для KVM нужны права чтения и записи `/dev/kvm` в текущем сеансе, GICv3 с ITS и EDK2 для AArch64. После смены групп откройте новый сеанс SSH. Для выбора модели ЦП и подсчёта инструкций используйте TCG.

В `test kvm` семь сценариев: два раздела FAT32 и exFAT с серией
`virtio-rng`, совместная работа терминалов и вычислений, повторные
запросы по UART, SMMU и MSI, экран с virtio-input, USB HID через ACPI.
У двух дисковых сценариев, `kvm-mixed` и `kvm-uart-rearm` включён
`aid.profile=1`. Для серии в
release используйте `--repeat N` перед `-- test kvm --release`.
`verify --suite kvm-release` не примет отладочную сборку и наоборот.

### M3-R acceptance · Приёмка M3-R

Use the same clean Git revision for all suites. Leave `AIDCTL_CASES`
unset. Each `record` checks that the JSON written to the archive and
the current `last-report.json` are byte-for-byte identical. Use
different checkouts for concurrent jobs. Only the AArch64 Linux KVM
tests need access to `/dev/kvm`. The [M3-R log](../AID%20Labs/M3-R.md)
describes the hardware scope and timing methodology.

Для итоговой сверки на чистом коммите нужны все команды, перечисленные
выше для `full`, `kvm`, `kvm-release` и `release`, с `--require-clean`
на каждом `verify`. Дополнительные серии для той же ревизии:

```sh
python3 -B -m unittest discover -s tools
python3 tools/aidstd.py --toolchain nightly-2026-12-13 --test --record sdk
cargo aidctl verify sdk --suite sdk --require-clean
python3 tools/aidwasm.py --test --record wasm
cargo aidctl verify wasm --suite wasm --require-clean
python3 tools/aidwasm.py --test --kvm --record wasm-kvm
cargo aidctl verify wasm-kvm --suite wasm-kvm --require-clean
AID_MEDIA_CHECK=1 cargo test -p aid-storage --test media -- --nocapture
cargo aidctl record stress -- fuzz --kvm --smp 4 --seed 11628427005311 --time 15 --threads 4
cargo aidctl record capture -- run --release --kvm --smp 4 --append 'aid.profile=1 aid.trace_tail=128'
cargo aidctl record perfetto -- trace target/aidctl/runs/capture/001/report.json
cargo aidctl record bench --repeat 3 -- lab bench
cargo aidctl record profile --repeat 3 -- lab bench --profile
cargo aidctl record debug --repeat 3 -- lab bench --debug
for event in ipc ipccap ring ringipc sys; do
  cargo aidctl record "trace-$event" -- lab trace "$event" || exit 1
done
for level in a0 a1 a2 a3; do
  cargo aidctl record "isa-$level" -- run --release --level "$level" --cpu max --smp 4 \
    --append 'aid.sched=baseline aid.profile=1 aid.ipc_trace=1' || exit 1
done
cargo aidctl record debug-a3 -- run --level a3 --cpu max --smp 4 \
  --append 'aid.sched=baseline aid.profile=1 aid.ipc_trace=1'
```

Для повтора `fuzz` используйте зерно из `@fuzz-start` и те же
`--time`, `--iters`, `--threads`. Время указывается в целых секундах
и ограничивает длительность работы. Точное число вызовов зависит от
сценария. `--threads 0` запускает проверку 400 кодов выхода, значения
1…4 добавляют рабочие потоки к главному. Программа устанавливает
младший бит зерна в 1. `aidctl` проверяет параметры до сборки и
сверяет с ними сообщения гостя. При `AID-RUN-0017` проверьте
итоговые счётчики той же загрузки (`cargo aidctl explain AID-RUN-0017`).

Файлы `probe-fat32.img` и `probe-exfat.img` проверяйте сразу после
полной матрицы `full`, до следующей команды, меняющей диск стенда.
Для отдельной загрузки A3 нужны MOPS и HBC у модели `max`.
На каждом из четырёх уровней подтвердите профиль, уровень в `boot`,
`init exit=0`, возврат средств и прохождение проверок `@first-peer`
и `@ipc-trace`. SHA-256 ядра и пакета берутся из `samples[].binaries`
и должны совпасть с соответствующей сборкой `release` или `full`.

Для SDK нужен `rust-src` соответствующего nightly. Внешняя проверка
томов требует `dosfstools` и `exfatprogs`. Самопроверка `init`
намеренно переполняет поток трассировки: `AID-TRC-0001` при разборе
`capture` должен объясняться счётчиком `dropped`, при `gaps=0`
и `malformed=0`. Для всех пяти окон требуется `complete=true`.
Проверка двух независимых сборок образа A2, QR и повторного входа
в UEFI описана в [ADR 124](adr/124-board-capture.md#проверка-образа-а2).
Сверить оба каталога `cargo aidctl compare-esp ПЕРВЫЙ ВТОРОЙ` и
побайтно сравнить собранные `board.img`. Результат загрузки AID
на физической плате учитывается отдельно.

`cargo aidctl diag ЖУРНАЛ` показывает таблицы. В режиме `--json`
команда выводит один объект JSON, совпадающий с сохранённым отчётом.
В `data.summaries` и `data.records` — число сводок и записей.
Сверяйте `data.bad` отдельно: оборванный журнал может содержать
как пригодные записи, так и неразобранные строки.

### QR tests · Журнал с экрана

The [CI setup](../.github/workflows/ci.yml) uses Pillow and zxing-cpp for the QR tests. These commands install the decoder in a dedicated environment on Debian.

Для декодирования журнала из снимков в Debian установите зависимости в отдельное окружение.

```sh
sudo apt install python3-pil python3-venv ffmpeg
python3 -m venv --system-site-packages target/qr-env
target/qr-env/bin/python -m pip install zxing-cpp==3.1.1
export AIDCTL_PYTHON="$PWD/target/qr-env/bin/python"
cargo aidctl doctor
```

For a video, use `cargo aidctl qr boot.mp4 --out LOG-QR.TXT`. If the recording contains more than one complete run, select the hexadecimal session number from the display with `--session`. Keep the recovered files together for `cargo aidctl board path/to/AID --log LOG-QR.TXT`.

Для видео нужен ffmpeg. Команда `cargo aidctl qr boot.mp4 --out LOG-QR.TXT` собирает страницы без каталога временных кадров. Если найдены два полных журнала, укажите номер с экрана через `--session`. Сопоставьте файлы той же загрузки командой `cargo aidctl board путь/к/AID --log LOG-QR.TXT`.

Each test run replaces `target/aidctl/last-report.json`. Save a copy before the next command. For milestone acceptance, use the unfiltered `cargo aidctl run all`, verify that the `test integ` subreport exists, every required case has `ok: true`, no case has `skipped: true`, and there is no `AID-TST-0015` warning. Exit code 0 alone does not establish full coverage. KVM, the SDK and performance benchmarks are separate runs. See the [milestone rules](../AID-Kernel-Design.md#22-дорожная-карта).

Каждый прогон перезаписывает `target/aidctl/last-report.json`. Сохраните отчёт перед следующей командой. Для приёмки вехи запустите `cargo aidctl run all` без `AIDCTL_CASES`, убедитесь в наличии вложенного отчёта `test integ`: все необходимые сценарии с `ok: true`, нет `skipped: true` и `AID-TST-0015`. Нулевого кода выхода недостаточно. KVM, SDK и бенчмарки — отдельные прогоны. См. [правила вех](../AID-Kernel-Design.md#22-дорожная-карта).

## Architecture decisions · Архитектурные решения

[The decision log in section 23](../AID-Kernel-Design.md#23-журнал-архитектурных-решений-adr) includes the earlier decisions. Полный журнал решений ведётся в разделе 23. Historical ADRs describe the accepted solution at their date; follow notes and later ADRs for superseding changes. Датированные ADR сохраняют исходное решение; актуальные изменения описаны последующими ADR и пометками в начале документов.

| ADR | English | Русский |
| --- | --- | --- |
| [064](adr/064-acpi-devices.md) | Devices and NUMA from ACPI | Устройства и NUMA из ACPI |
| [065](adr/065-virtio-el0.md) | Virtio drivers in user space | Драйверы virtio в EL0 |
| [066](adr/066-block-service.md) | Block service and partitions | Блочный сервис и разделы |
| [067](adr/067-files.md) | Files, directories and FAT32 | Файлы, каталоги и FAT32 |
| [068](adr/068-pager.md) | User-space pager | Пейджер в EL0 |
| [069](adr/069-screen-terminal.md) | Screen terminal | Экранный терминал |
| [070](adr/070-usb-keyboard.md) | USB keyboard over xHCI | USB-клавиатура через xHCI |
| [071](adr/071-pci-windows.md) | PCIe memory windows | Окна памяти PCIe |
| [072](adr/072-kvm-its.md) | ITS command queue on KVM | Очередь команд ITS на KVM |
| [073](adr/073-uart-backpressure.md) | UART input when the channel fills | Ввод UART при заполнении канала |
| [074](adr/074-cix-acpi.md) | CIX PCIe roots and firmware memory | Корни PCIe и память прошивки CIX |
| [075](adr/075-pci-roots.md) | Enumerating multiple PCIe roots | Обход нескольких корней PCIe |
| [076](adr/076-pci-ports.md) | PCIe root ports and forwarding windows | Корневые порты PCIe и окна пересылки |
| [077](adr/077-msix-lpi.md) | MSI-X and per-CPU ITS collections | MSI-X и коллекции ITS для отдельных ЦП-ядер |
| [078](adr/078-smp-publication.md) | Boot state publication and two-phase CPU bring-up | Публикация состояния и две фазы запуска ЦП-ядер |
| [079](adr/079-pci-topology.md) | PCIe switches and isolation groups | Коммутаторы PCIe и группы изоляции |
| [080](adr/080-device-services.md) | Device manager and service supervisor | Менеджер устройств и надзор за службами |
| [081](adr/081-dma-faults.md) | DMA fault delivery and recovery | Доставка отказов DMA и восстановление |
| [082](adr/082-writable-fat.md) | FAT32 and exFAT read/write volumes | Чтение и запись FAT32 и exFAT |
| [083](adr/083-aid-std.md) | Rust std and directory access in EL0 | Rust std и доступ к файлам из EL0 |
| [084](adr/084-session-files.md) | Per-session RAM filesystem | Файлы сеанса оболочки |
| [085](adr/085-file-aliases.md) | File references and rights by node | Учёт ссылок и прав по узлам тома |
| [086](adr/086-uart-rx-burst.md) | UART input across multiple FIFO reads | Повторное чтение FIFO после полной порции ввода PL011 |
| [087](adr/087-ram-index.md) | Compact frame metadata for sparse banks | Индекс кадров по банкам ОЗУ |
| [088](adr/088-std-threads.md) | Rust threads, TLS and process memory | Потоки Rust и память процесса |
| [089](adr/089-std-io.md) | Rust standard streams and terminal sessions | Стандартный ввод-вывод Rust и терминал |
| [090](adr/090-serror.md) | Asynchronous system errors at the EL0 boundary | Ошибки SError при входе из EL0 |
| [091](adr/091-platform.md) | UEFI platform snapshot and offline replay | Снимок UEFI и разбор на хосте |
| [092](adr/092-early-watchdog.md) | Early SBSA watchdog on Sky1 | Ранний сторож SBSA на Sky1 |
| [093](adr/093-uart-output.md) | Deferred PL011 transmission | Очередь передачи PL011 |
| [094](adr/094-its-routing.md) | Multiple GICv3 ITS controllers | Выбор контроллера ITS по маршруту |
| [095](adr/095-sky1-usb.md) | On-board USB controllers on Sky1 | Статусы встроенных xHCI на Sky1 |
| [096](adr/096-calculated-resources.md) | Calculated ACPI resources | Вычисляемые ресурсы DSDT |
| [097](adr/097-smmu-start.md) | SMMU queue ownership on startup failure | Владение очередями при отказе запуска SMMU |
| [098](adr/098-irq-publication.md) | IRQ registration and MMIO bounds | Публикация IRQ и границы MMIO |
| [099](adr/099-cpu-publication.md) | CPU table publication and SGI wakeups | Публикация таблицы ЦП-ядер и ожидание SGI |
| [100](adr/100-smmu-routing.md) | Independent SMMUv3 controllers | Независимые контроллеры SMMUv3 |
| [101](adr/101-esp-image.md) | Reproducible ESP and FAT32 disk image | Воспроизводимая ESP и образ FAT32 |
| [102](adr/102-standalone.md) | Standalone boot and init failure reporting | Загрузка с внешнего носителя и результат init |
| [103](adr/103-firmware-streams.md) | Firmware-owned stream and memory reservations | Потоки SMMU и память прошивки |
| [104](adr/104-user-control-block.md) | Per-thread user control block | Страница управления потока |
| [105](adr/105-extended-ipc.md) | Extended IPC messages and ring buffers | Длинные сообщения IPC в UCB и кольцах |
| [106](adr/106-observe-pci.md) | Read-only PCIe handoff check | Сверка PCIe без изменения конфигурации |
| [107](adr/107-keyboard-leds.md) | Keyboard indicators over virtio-input statusq | Индикаторы клавиатуры virtio-input |
| [108](adr/108-combining-marks.md) | Combining marks in the console and terminal | Составные знаки на экране |
| [109](adr/109-driver-sdk.md) | Driver SDK and ring event loop | Библиотека драйверов и обработка событий через кольцо |
| [110](adr/110-vm-continuations.md) | Scheduling large memory operations | Продолжения операций над регионами памяти |
| [111](adr/111-qr-recordings.md) | Streaming QR log recovery and session selection | Восстановление журнала с записи загрузки |
| [112](adr/112-process-reclaim.md) | Scheduling region teardown on process exit | Снятие регионов после ухода последнего потока |
| [113](adr/113-kernel-inventory.md) | Verifying the kernel source inventory against Cargo | Границы отчёта о размере ядра |
| [114](adr/114-irq-vector-route.md) | Moving a PCIe interrupt between ITS collections | Перенос назначенного вектора PCIe |
| [115](adr/115-smmu-page-size.md) | Matching SMMU translation tables to physical frames | Размер кадра ядра и гранула домена SMMU |
| [116](adr/116-vm-smp-checks.md) | Reclaiming large processes and testing preemption at scale | Разбор большого процесса и проверка вытеснения на SMP |
| [117](adr/117-gicv2m.md) | Delivering MSI and MSI-X through GICv2m | MSI и MSI-X через GICv2m |
| [118](adr/118-file-views.md) | Keeping read-only mappings coherent with file updates | Обновление окон чтения на изменяемом томе |
| [119](adr/119-boot-stack.md) | Initializing the boot stack before entering Rust | Разметка стека BSP до входа в Rust |
| [120](adr/120-esp-log-disk.md) | Reading the last boot log from a FAT32 disk after reset | Проверка журнала после сброса на образе FAT32 |
| [121](adr/121-board-sessions.md) | Checking CPU identities and separating board captures across resets | Сверка MPIDR и разделение снимков платы при сбросе |
| [122](adr/122-m3r-boundaries.md) | Kernel review threshold and baseline placement | Порог ревизии ядра и исходная политика размещения |
| [123](adr/123-scheduling-account.md) | Nested IPC, budget ownership and replenishment | Вложенный IPC, владение бюджетом и пополнение |
| [124](adr/124-board-capture.md) | PCI capture, offline replay and Linux observations | Снимок PCI, повтор и сопоставление с Linux |
| [125](adr/125-measurements.md) | CPU accounting, traces and reproducible runs | Учёт времени, трассы и серии измерений |
| [126](adr/126-spawn-event.md) | Process announcement before Runnable | Публикация запуска до исполнения потока |
| [127](adr/127-wasm-host.md) | Optional Wasmi host and WASI Preview 1 | Хост Wasmi и профиль WASI Preview 1 |
| [128](adr/128-ring-reservations.md) | Completion reservations and cancellation | Резерв CQ и отмена при постановке |
| [129](adr/129-edge-completion.md) | Edge-triggered SPIs and virtio progress | Фронтовые SPI и проверка прогресса virtio |
| [130](adr/130-termination-observer.md) | Final packet and observer lifetime | Последний пакет наблюдателя |
| [131](adr/131-measured-paths.md) | Measured VM, IPC and scheduling changes | Изменения VM, IPC и планировщика по замерам |
| [132](adr/132-frame-zero.md) | Zeroing fresh frames and populating regions | Обнуление выделенного кадра и заполнение региона |
| [133](adr/133-decommit-range.md) | Protecting the full range during decommit | Защита диапазона при возврате страниц |
| [134](adr/134-msix-delivery.md) | Validating MSI-X delivery across a route change | Проверка переноса при ожидающем прерывании |
| [135](adr/135-runtime-window.md) | Capturing CPU counters before printing the report | Сбор показаний ЦП до печати отчёта |
| [136](adr/136-level-spi.md) | Completing level-triggered SPIs on GICv3 | Локальное завершение уровневой SPI и повторный ввод с PL011 |
