# M3-R. Журнал стабилизации

Работа начата 26 декабря 2026 года. Критерии приёмки — раздел 22
[проекта ядра](../AID-Kernel-Design.md#22-дорожная-карта). Статус до
завершения проверок: **M4 закрыта для перехода**. Временные журналы,
снимки исходников и полные JSON лежат в `target/m3r/` на машине испытаний;
в Git они не включаются. Ниже приведены условия повторения, включая
неудачные прогоны. Время KVM относится к гостю под Linux.

## R0. Исходное состояние

В распакованной копии отсутствовал `.git`. Сверены пути, содержимое
всех 518 файлов и хеш дерева Git `ca4416718589240358c4a42593b38f495b66475e`.
Это `029271e23f08f4e0363bcae946bce5f2f9e3bf10`, слияние PR № 1.
От `3600c16` из плана отличаются десять файлов документации и комментариев
к ABI. SHA-256 списка `sha256sum` по компонентам пути (`sorted(Path)`), без `.git`
и `target`: `76af84a42af02dde40ea415feb0931e6a12273302f976fbd7f60a994658de9be`.
Сохранены `r0/original.tar`, `r0/manifest.sha256`, сведения CI `r0/ci`.

GitHub API 26 декабря: открытых Issues и PR нет. В
[push 3600c16](https://github.com/RolleXXX404/aid-core/actions/runs/51609175341)
и [push 029271e](https://github.com/RolleXXX404/aid-core/actions/runs/51934938464)
`check` прошёл, `qemu` пропущен. В
[плановой задаче 21 декабря](https://github.com/RolleXXX404/aid-core/actions/runs/50778897500)
на `2711b0a` упал шаг `cargo aidctl test integ`. Публичный API вернул
401 на скачивание артефакта и 403 на журнал задачи. Причина того запуска
по одному коду завершения неизвестна.

Хост: CIX Phecda Board, BIOS 1.4, AArch64, 12 ЦП, Ubuntu 26.10,
Linux 7.3-15-cix, QEMU 11.0.3, AAVMF, Rust 1.99.1 с Clippy,
`aarch64-unknown-none-softfloat`, `aarch64-unknown-uefi`.
Профиль dev с `opt-level=1` и проверками для Nucleus. Для QR:
`python3 -m venv --system-site-packages target/qr-env`, в этом окружении
установлен `zxing-cpp==3.1.1`, `AIDCTL_PYTHON` указывает на его Python.
Первый `check` не смог запустить два теста из-за отсутствующего
интерпретатора по указанному пути. Повтор: **777 тестов**, Clippy и
проверки структуры без замечаний. Начальный `unsafe` — 750/49 026 строк.

| Отдельная проверка на исходной версии | Результат | JSON в `r0/` |
|---|---|---|
| `cargo aidctl run --kvm --smp 4` | EL1, A0, `init exit=0`, пик стека 24 976 байт | `kvm-host.json` |
| `cargo aidctl test integ` без фильтра | 117 разных имён, 116 успешных, 0 пропусков, один отказ `pci-port-no-acs`, 2345 с | `matrix.json` |
| `cargo aidctl test kvm` без фильтра | 3/3: SMMU, экран и клавиатура, USB через ACPI | `kvm.json` |
| `python3 tools/aidstd.py --toolchain nightly-2026-12-13 --test` | `fat32-write`, `exfat-write`, `service-std` прошли. Нужен `rust-src` выбранного nightly | `sdk-pinned.json` |
| `cargo aidctl lab bench --debug` | A0, один Cortex-A53, 512 МиБ, TCG `-icount shift=0`, `init exit=0` | `debug-icount.json` |

Счёт инструкций гостя в последней строке: `ipc=14357`, `ipcx=14385`,
`ipccap=47805`, `ringipc=87176`, пакеты **из 32**: `ring32=286038`,
`sys32=146783`, `fixed32=290614`. Разовая длительность KVM при параллельных
проверках не годится для выводов об ускорении. В `*.env.json` сохранены
команды, время и показания датчиков до и после.

В `pci-port-no-acs` QEMU завершился до входа в ядро: у `pcie-root-port`
исчез параметр `disable-acs`. В QEMU [10](https://github.com/qemu/qemu/blob/v10.0.0/hw/pci-bridge/pcie_root_port.c)
он был, в [11](https://github.com/qemu/qemu/blob/v11.0.3/hw/pci-bridge/pcie_root_port.c)
отсутствует. Для воспроизведения отрицательного случая выбран
[IOH3420](https://github.com/qemu/qemu/blob/v11.0.3/hw/pci-bridge/ioh3420.c)
без ACS. Адрес порта, дочерний `edu`, SMMU, условия отказа и проверка
освобождения устройств сохранены. Дополнительно `init` читает ECAM и
проверяет модель моста и его расширенные возможности.
Отдельный запуск после правки: `pci-port-no-acs,pci-port-pair` прошли,
подтверждение в `r0/ioh3420.json`. Исходный результат 116/117 сохранён.

### `service-intr`

На исходной версии в серии из 12 отдельных прогонов
`AIDCTL_CASES=service-intr cargo aidctl test integ` четвёртый потерял
`KEY UP mods=0` при успешном выключении. В журнале `tty` сообщил о
переполнении. В одном проходе `user/tty` возможны `KLINES` и `INPUT`
до `settle`: `REDRAW` только поставлен в ожидание, а код считал
`wait.any()` доказательством переполнения. Модель повторяет отказ без
таймингов. При реальной очереди на одно сообщение исходная версия также
отправляла `INTR` прежде более раннего `REDRAW`.

Теперь перед `KEY` и `TAB` автомат пытается выдать отложенное управление.
При заполнении сохраняется счётчик потерь. В `SERVICE_INTR` запрещены обе
диагностики отброшенного ввода; маркер стрелки, порядок нажатий, коды и
источник завершения процессов сохранены. Проверены все разбиения
`ESC [ A Ctrl+C`, вывод другого клиента, повторный `KLINES`, вместимость
один и повтор после `WRITABLE`. Оба новых теста падали до правки и
прошли после (`cargo test -p aid-term redraw`). Серия после исправления:
**32/32**. Отдельно прошли `service-uart`, `service-intr`, `service-sak`,
`service-redraw`, `service-pipe`, `service-edit`. Модель
`cargo test -p aid-term session_survives_random_events` прошла с
`AID_MUTFUZZ_ITERS=300000` и `AID_MUTFUZZ_SEED=17`, `419`, `20261226`.

## R1. Проверки границ модулей

Для каждого шага выполнялся `cargo aidctl check`. Фильтрованные наборы
ниже повторяются как `AIDCTL_CASES=имена cargo aidctl test integ`.
Манифесты отдельных снимков — `r1/<этап>/source.sha256`. Политику
размещения и порог ревизии описывает [ADR 122](../docs/adr/122-m3r-boundaries.md).

| Этап | Что проверено |
|---|---|
| `threshold`, `placement` | Порог 70 000/70 001 и 5 % `unsafe`; для 1–5 ЦП перебраны доступность, опрос, нагрузка, привязка и равенства. Прошли `a53-el2-classic,mpidr-2-clusters,terminate-blocked,smp-late-core`. |
| `ipc` | Передача прав, быстрый путь, доставка кольцам, опрос, сроки заявок, бюджет и снятие потока. Общая смена владельца сущности EEVDF. Прошли `a53-el2-classic,terminate-blocked,service-intr,service-sak`. `ipc` и `ipcx` под `-icount` совпали с R0. |
| `vm` | Отображения, оплата и возврат страниц, снятие регионов и передача дерева TTBR0. Прошли `vm-steps-4k,vm-steps-16k,terminate-blocked,a53-64-cores`. |
| `io`, `io2` | Первый `check` выявил устаревшие пути включения модулей регистров в тесты хоста. После перевода на `mod.rs` тест вызывает зарегистрированный обработчик, проверяет пару счётчик/адрес и отсутствие повторной доставки. Из SMMU убрана обратная зависимость от DMA, снятие домена и его повтор используют общий порядок. Прошли `smmu-edu,smmu-shared-sid,smmu-small-page,smmu-page-mismatch,smmu-init-abort,smmu-init-hold,pci-msix,its-second,gicv2m-blocked,uefi-usb-dma-watch,service-files` и 3 сценария `test kvm`. |
| `dispatch` | Разбор ABI, операции CSpace и закрепление ссылок, процессы и потоки, регионы, запуск, каналы, устройства, подача заявок, зарегистрированные объекты и IPC кольца. Прошли `a53-el2-classic,terminate-blocked,vm-steps-16k,fat32-write,exfat-write,service-files,service-intr` и `lab bench --debug`. |
