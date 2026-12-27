# ![AID Core · Микроядро AArch64 на Rust](docs/assets/aid-core.svg)

[![CI для M3-R](https://github.com/RolleXXX404/aid-core/actions/workflows/ci.yml/badge.svg?branch=stabilize%2Fm3-r)](https://github.com/RolleXXX404/aid-core/actions/workflows/ci.yml?query=branch%3Astabilize%2Fm3-r)
[![Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-187975)](LICENSE)

[English](README.md) · **Русский** · [Архитектура](ARCHITECTURE.md) · [Документация](docs/README.md) · [Участие](CONTRIBUTING.ru.md)

**AID Core — экспериментальное микроядро для AArch64 на Rust.** Ядро планирует потоки, управляет памятью и доставляет события. Терминал, драйверы устройств и файловый сервис работают в пользовательском пространстве. Каждая программа получает дескрипторы с явными правами на ресурсы.

В QEMU можно запустить оболочку, посмотреть загрузку процессоров и прервать работающую программу прямо в своём терминале.

## Запуск оболочки

Для Debian или Ubuntu понадобится [rustup](https://rustup.rs/). Команды ниже выбирают версию Rust из [CI](.github/workflows/ci.yml) на время текущего сеанса.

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

Дождитесь приглашения `aid>`. Команды вводятся на английском, сообщения выводятся на русском.

| Команда в AID | Что проверить |
| --- | --- |
| `help` | Список команд и сочетания клавиш |
| `cores` и `cpu` | Активные ядра, время простоя и переключения потоков |
| `mem` и `proc` | Пулы памяти, процессы и потоки |
| `run hog cpu` | Нажмите **Ctrl+C**, чтобы прервать программу в гостевой системе |
| `poweroff` | Выключить гостевую систему и вернуться на хост |

На Linux AArch64 с доступом к `/dev/kvm` запустите `cargo aidctl console --kvm --smp 4`. Для сеанса через SSH выделите терминал ключом `ssh -t`. Чтобы выйти из QEMU напрямую, нажмите **Ctrl+A**, затем **x**.

### Файлы сеанса

Команда `cargo aidctl console --append aid.ramfs=uart` выдаёт оболочке
[временный каталог](docs/adr/084-session-files.md). Введите в `aid>`

```text
fs mkdir записи
fs write записи/итог Привет
fs append записи/итог ' из AID'
fs cat записи/итог
```

На экране появится `Привет из AID`. Список операций выводит `fs help`.
При выходе из сеанса каталог и все его файлы удаляются.

## Экранный терминал

![Оболочка AID на экране QEMU показывает четыре виртуальных ядра, время работы и пулы памяти](docs/assets/terminal.png)

*QEMU virt с KVM, четырьмя виртуальными ядрами и клавиатурой virtio. Alt+F1 открывает оболочку, Alt+F2 показывает журнал ядра. Ctrl+Пробел переключает русскую и английскую раскладки.*

Команда `cargo aidctl run --keyboard --cpu max --smp 2` имитирует нажатия клавиш и сверяет пиксели на снимках в `target/aidctl/screen/`. Для проверки USB HID через PCIe xHCI и SMMUv3 замените `--keyboard` на `--usb-keyboard`. Снимки появятся в `target/aidctl/screen-usb/`.

## Как устроена система

| С чего начать | Куда смотреть дальше |
| --- | --- |
| [Загрузчик UEFI](boot/aid-boot/) | [Перевод ACPI в Device Tree](boot/aid-acpidt/) и [топология процессоров](kernel/hwgraph/) |
| [Системные вызовы](abi/) | [Проверка прав](kernel/cap/), [IPC и планировщик](kernel/nucleus/src/) |
| [Менеджер устройств](user/devmgr/) | [Супервизор](user/supervisor/) и [запуск служб](user/init/src/bootstrap.rs) |
| [Ввод с клавиатуры](user/kbd/) | [Сеансы терминала](user/term/src/session.rs), [оболочка](user/shell/) и [монитор](user/mon/) |
| [Файловый сервис](user/fs/) | [Блочный сервис](user/block/), [virtio-blk](user/vblk/) и [подкачка по запросу](docs/adr/068-pager.md) |

Проверки M0–M3 перечислены в [дорожной карте](AID-Kernel-Design.md#22-дорожная-карта). Файловый сервис поддерживает чтение и запись на RAM-ФС, [FAT32 и exFAT](docs/adr/082-writable-fat.md). [Окна чтения](docs/adr/118-file-views.md) отражают завершённую запись и усечение файла. Порт Rust поддерживает [`std::fs` в выданном каталоге](docs/adr/083-aid-std.md), [потоки и TLS](docs/adr/088-std-threads.md), [стандартный ввод и вывод](docs/adr/089-std-io.md).

В QEMU за корневыми портами PCIe с ACS и SMMUv3 работают [коммутаторы и многофункциональные устройства](docs/adr/079-pci-topology.md). В каждой группе изоляции одновременно доступна одна функция. [Менеджер устройств и супервизор](docs/adr/080-device-services.md) работают в отдельных процессах EL0.

### Запуск на плате

В [испытании Orange Pi 6 Plus 28 декабря](AID%20Labs/Запуск-на-плате.md#одиннадцатый-запуск-28-декабря-2026-года) сборка M3-R A2 release (`79b78ca9ab`) подняла все 12 ядер на страницах 16 КиБ. Прошли семь самопроверок ядра и 565 проверок `init`. Круг IPC на одном ядре при включённом профилировании занял в среднем 591 нс. Из видео HDMI восстановлены все 17 страниц QR. Из-за неполного перечня PCI ядро не читало ECAM. Ввод через встроенный USB и работа с NVMe требуют отдельных испытаний на плате.

Для следующего запуска откройте [памятку по A2 release](AID%20Labs/Запуск-на-плате.md#6-памятка-пользователю). В ней описаны подготовка носителя и запись QR с HDMI. В [сверке M0–M3](AID%20Labs/Сверка-M0-M3-2026-12-24.md) указано, какие сведения нужны с реальной платы Sky1.

## Проверка изменений

[Итоги M3-R](AID%20Labs/M3-R-итоги.md) содержат проверенную ревизию,
результаты и ограничения аппаратной проверки. В [журнале](AID%20Labs/M3-R.md)
собраны исходные измерения и разбор отказов. В [руководстве](docs/README.md#testing) есть
команды сохранения серий и проверки матрицы. Для дополнительного
[хоста WASI Preview 1](docs/adr/127-wasm-host.md) нужны clang и lld:
`python3 tools/aidwasm.py --test`. Штатная сборка обходится без Wasmi.

| Команда | Что проверяет |
| --- | --- |
| `cargo aidctl doctor` | Инструменты хоста и средства диагностики |
| `cargo aidctl check` | Модульные тесты, Clippy, структуру проекта и использование `unsafe` |
| `cargo aidctl run` | Автоматическую загрузку и ABI до строки `@aid:done status=ok` |
| `cargo aidctl test integ` | Полную матрицу TCG с разными моделями ЦП, способами загрузки, устройствами и сценариями отказов |
| `cargo aidctl test kvm` | Семь сценариев AArch64 с KVM и EDK2: FAT32, exFAT, смешанная нагрузка, повторная доставка прерываний UART, MSI и DMA, клавиатуры virtio и USB |
| `cargo aidctl record full -- run all` | Сохраняет полную матрицу TCG, проверки хоста и отладочные сборки четырёх уровней ISA |
| `cargo aidctl verify full --suite all --require-clean` | Сверяет архив с текущим чистым коммитом, проверяет состав матрицы и пропуски |

[CI](.github/workflows/ci.yml) выполняет быстрые проверки для push, PR и группы слияния. Полная матрица TCG, WASI и SDK запускаются по расписанию или вручную. В [руководстве](docs/README.md#testing) описаны отдельные проверки KVM, release и [сверка образа A2](docs/adr/124-board-capture.md#проверка-образа-а2) в QEMU. Для каждого архива нужна новая метка.

## Участие в проекте

Начните с [руководства для участников](CONTRIBUTING.ru.md), выберите [первую задачу](CONTRIBUTOR_TASKS.ru.md) или [расскажите о запуске на своей плате](https://github.com/RolleXXX404/aid-core/issues/new/choose). Для сообщений об уязвимостях используйте [закрытый канал](SECURITY.ru.md).

[Сообщество](COMMUNITY.ru.md) · [Помощь](SUPPORT.ru.md) · [Apache 2.0](LICENSE) · [Авторство](NOTICE) · [Шрифт консоли под OFL 1.1](kernel/fbcon/FONT-LICENSE.txt)
