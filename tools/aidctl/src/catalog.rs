// SPDX-License-Identifier: Apache-2.0
//! Каталог кодов находок: `aidctl explain <код>`.

pub struct Entry {
    pub code: &'static str,
    pub title: &'static str,
    /// Почему это важно.
    pub why: &'static str,
    /// Как исправить.
    pub fix: &'static str,
}

pub fn lookup(code: &str) -> Option<&'static Entry> {
    CATALOG.iter().find(|e| e.code.eq_ignore_ascii_case(code))
}

pub const CATALOG: &[Entry] = &[
    Entry {
        code: "AID-RUN-0017",
        title: "итоги освобождения ресурсов при выходе init не сошлись",
        why: "К выходу init возвращаются квоты и кадры, освобождаются устройства и объекты. Остаются корневой пул, буфер самописца и один вектор только при подтверждённой самопроверке IRQ с its=held.",
        fix: "Сверить caps, sched, proc, vm, pools, ipc, objs и devices.claimed в одной загрузке. Для its_held проверить строку selftest name=irq. Проверить пропуски и повторы итоговых строк.",
    },
    Entry {
        code: "AID-RUN-0016",
        title: "несогласованная история дочернего процесса",
        why: "Запуск должен предшествовать выходу, выход — повторному занятию слота. При завершении проверяется возврат страниц.",
        fix: "Сверить proc-create, proc-spawn и proc-exit одного pid. Повторить spawn-order и terminate-blocked с несколькими ЦП.",
    },
    Entry {
        code: "AID-RUN-0015",
        title: "несогласованные показатели работы ЦП",
        why: "Каждой загрузке соответствуют политика, режим измерений, счётчики трассы и таймеров. Суммы интервалов runtime и переключений сверяются с итогом, для каждого ЦП нужен latency.",
        fix: "Сверить cmdline, policy, trace-clock, trace-stats и профиль. Проверить переходы EL0, IRQ, WFI и опроса, счётчик прямых передач IPC и резервы таймеров. При reboot проверить каждый журнал отдельно.",
    },
    Entry {
        code: "AID-TRC-0001",
        title: "в трассе есть потери или разрывы",
        why: "При заполнении потока его seq не растёт, а хвост самописца может быть прочитан не полностью.",
        fix: "Проверить trace-window, trace.loss, trace.gap и trace.incomplete. Сравнивать только непрерывные участки одной загрузки.",
    },
    Entry {
        code: "AID-ENV-0001",
        title: "rustc не найден или старше 1.88",
        why: "Ядро использует edition 2024, const-операнды в global_asm! и offset_of! вложенных полей.",
        fix: "rustup update stable",
    },
    Entry {
        code: "AID-ENV-0002",
        title: "нет цели aarch64-unknown-none-softfloat",
        why: "Ядро собирается без std и без FP-регистров именно под эту цель (раздел 21.2).",
        fix: "rustup target add aarch64-unknown-none-softfloat",
    },
    Entry {
        code: "AID-ENV-0003",
        title: "не найден qemu-system-aarch64",
        why: "Без QEMU нельзя запустить ядро и интеграционные тесты: проверяются только сборка и модульные тесты.",
        fix: "Debian/proot: sudo apt install qemu-system-arm (в пакете есть qemu-system-aarch64). \
              Termux: pkg install qemu-system-aarch64-headless.",
    },
    Entry {
        code: "AID-ENV-0004",
        title: "не найден gdb",
        why: "aidctl gdb подключает отладчик к QEMU; на aarch64-хосте подходит обычный gdb.",
        fix: "sudo apt install gdb",
    },
    Entry {
        code: "AID-ENV-0005",
        title: "не найден addr2line",
        why: "Без него бэктрейсы паник остаются голыми адресами.",
        fix: "sudo apt install binutils",
    },
    Entry {
        code: "AID-ENV-0006",
        title: "мало свободной памяти",
        why: "На телефоне при нехватке памяти сборка может упасть или зависнуть; aidctl ограничивает cargo до -j2.",
        fix: "Закрыть тяжёлые приложения; не включать LTO в отладочных сборках.",
    },
    Entry {
        code: "AID-ENV-0007",
        title: "старая версия QEMU",
        why: "До 7.2 в QEMU нет части моделей ЦП (cortex-a76, neoverse-n2) и кластеров в -smp.",
        fix: "Обновить QEMU (Debian trixie и новее).",
    },
    Entry {
        code: "AID-ENV-0008",
        title: "запуск внутри proot",
        why: "KVM в proot недоступен: QEMU работает в режиме TCG, тесты медленнее (раздел 21.5).",
        fix: "Ничего делать не нужно; полную матрицу удобнее гонять на CI.",
    },
    Entry {
        code: "AID-ENV-0009",
        title: "нет прошивки UEFI для QEMU",
        why: "Путь UEFI (run --uefi, кейс матрицы uefi-dt) загружает ядро через EDK2 и aid-boot, как на плате (раздел 5.1).",
        fix: "Проверить AID_QEMU_EFI, если она задана. Укажите файл QEMU_EFI.fd. \
              Debian/Ubuntu: sudo apt install qemu-efi-aarch64. Fedora: sudo dnf install edk2-aarch64. \
              При явном выборе автоматической подстановки другой прошивки нет.",
    },
    Entry {
        code: "AID-ENV-0010",
        title: "нет цели aarch64-unknown-uefi",
        why: "Загрузчик aid-boot — UEFI-приложение; rustc собирает его под отдельную цель.",
        fix: "rustup target add aarch64-unknown-uefi",
    },
    Entry {
        code: "AID-ENV-0011",
        title: "не созданы файлы консоли или образ диска",
        why: "Без них машина идёт без virtio-console или virtio-blk, init пропускает проверки сервисов, и прогон позеленел бы без них (S10).",
        fix: "Проверить место и права в target/aidctl (vcon.in, vcon.out, vblk.img).",
    },
    Entry {
        code: "AID-ENV-0013",
        title: "нет доступа к KVM на хосте AArch64",
        why: "Режим --kvm требует права открывать /dev/kvm на чтение и запись. Доступ локального пользователя иногда действует только при активном сеансе.",
        fix: "Проверить наличие устройства и права текущего сеанса. После смены групп войти заново. Для запуска в TCG убрать --kvm и --cpu host.",
    },
    Entry {
        code: "AID-ENV-0014",
        title: "нет модели virtio-gpu-device",
        why: "Для двух сценариев TCG требуется virtio-gpu. В сборках с модулями исполняемый файл QEMU и модуль устройства должны быть одной сборки.",
        fix: "Проверить вывод qemu-system-aarch64 -machine virt -device virtio-gpu-device,help. \
              Для отдельного AID_QEMU задать QEMU_MODULE_DIR из того же комплекта. В Debian модуль поставляет qemu-system-common.",
    },
    Entry {
        code: "AID-BLD-0001",
        title: "сборка не удалась",
        why: "cargo вернул ошибку; в находке — первые строки с ошибками.",
        fix: "Исправить ошибки компиляции; полный вывод: cargo build -p aid-nucleus --target aarch64-unknown-none-softfloat.",
    },
    Entry {
        code: "AID-BLD-0002",
        title: "ELF ядра не годится",
        why: "Ожидается AArch64 static-PIE (ET_DYN) с загружаемым сегментом по адресу 0 и без PT_INTERP.",
        fix: "Проверить kernel/nucleus/linker.ld и флаги в .cargo/config.toml.",
    },
    Entry {
        code: "AID-BLD-0003",
        title: "испорчен заголовок arm64 Image",
        why: "Загрузчики (QEMU, U-Boot booti) ищут магию ARM\\x64 по смещению 0x38 и image_size по смещению 0x10.",
        fix: "Заголовок — первые 64 байта boot.S (.text.head); он должен идти первым в linker.ld.",
    },
    Entry {
        code: "AID-BLD-0004",
        title: "недопустимые динамические релокации",
        why: "boot.S применяет только R_AARCH64_RELATIVE; на любой другой релокации ядро встанет в WFE до консоли.",
        fix: "Найти символ через readelf -r: обычно это внешний символ, TLS или ifunc. В ядре таких быть не должно.",
    },
    Entry {
        code: "AID-BLD-0005",
        title: "предупреждения компилятора или clippy",
        why: "В ядре предупреждения считаются ошибками (раздел 21.3).",
        fix: "Исправить замечания из находки; полный вывод — cargo build/clippy (для ядра с --target aarch64-unknown-none-softfloat).",
    },
    Entry {
        code: "AID-BLD-0007",
        title: "в собранном образе локальные пути",
        why: "Пути каталога проекта или домашнего каталога в образе (места паник, отладочные сведения) делают сборку невоспроизводимой из другого каталога и выдают раскладку машины сборки; воспроизводимый образ — основа измеряемой загрузки (M5) и сверки образа платы с CI. kbuild переназначает пути (--remap-path-prefix: домашний каталог → ~, корень → ., исходники Rust → /rustc/<хэш>).",
        fix: "Найти источник строки (strings -a target/aid/aid-a0.img | grep …): обычно — флаги сборки мимо kbuild::rustflags_config или env!/file! с абсолютным путём.",
    },
    Entry {
        code: "AID-BLD-0006",
        title: "загрузчик aid-boot не собрался",
        why: "cargo вернул ошибку при сборке UEFI-приложения aid-boot (boot/aid-boot).",
        fix: "Полный вывод: cargo build -p aid-boot --target aarch64-unknown-uefi.",
    },
    Entry {
        code: "AID-UNS-0005",
        title: "модуль ядра без #![forbid(unsafe_code)]",
        why: "unsafe в ядре разрешён только перечисленным модулям (раздел 15.4); остальные закрыты запретом, чтобы unsafe не расползался.",
        fix: "Добавить #![forbid(unsafe_code)] в начало модуля или — если unsafe там действительно нужен — вынести его в безопасную обёртку; \
              расширять список NUCLEUS_UNSAFE в tools/aidctl/src/audit.rs — только с обоснованием.",
    },
    Entry {
        code: "AID-TST-0001",
        title: "модульные тесты упали",
        why: "Логика hwgraph/fdt/aidctl проверяется на хосте до запуска ядра.",
        fix: "cargo test -p aid-hwgraph -p aid-fdt -p aidctl",
    },
    Entry {
        code: "AID-TST-0002",
        title: "ожидание интеграционного теста не выполнено",
        why: "Ядро загрузилось, но сообщило не то, что ожидает кейс (режим, EL, число ЦП-ядер, уровень ISA).",
        fix: "Сравнить строки @aid: в логе кейса с ожиданиями в tools/aidctl/src/matrix.rs.",
    },
    Entry {
        code: "AID-TST-0003",
        title: "самопроверка ядра провалилась",
        why: "Например, brk не вернулся через вектор исключений: сломаны vectors.S или диспетчер.",
        fix: "Запустить: cargo aidctl run --selftest brk и посмотреть лог.",
    },
    Entry {
        code: "AID-TST-0004",
        title: "кейс пропущен: модели ЦП нет в этой QEMU",
        why: "Матрица включает модели, которых нет в старых версиях QEMU.",
        fix: "Обновить QEMU или игнорировать.",
    },
    Entry {
        code: "AID-TST-0006",
        title: "DMA некогерентного устройства прошёл",
        why: "Запуск с aid.coherent=off: ядро обязано отказывать в DMA (DMA_ADDR, домены, право DMA), и драйверы консоли и диска не должны запуститься (ADR 041). Но в консоль что-то выведено или образ диска записан.",
        fix: "Проверить dev::dma_direct и dev::claim в ядре, признак DEVICE_INFO и ветки «некогерентн» в user/init.",
    },
    Entry {
        code: "AID-TST-0005",
        title: "запись virtio-blk не дошла до образа диска",
        why: "После FLUSH в target/aidctl/vblk.img ожидаются два узора от init. Один записан через vblk напрямую, второй через раздел сервиса block. Проверяются также соседи записи в разделе.",
        fix: "Сверить журнал init, block и vblk. Проверить перенос сектора в user/storage/src/block.rs и запросы в user/init/src/block.rs.",
    },
    Entry {
        code: "AID-TST-0007",
        title: "кейс пропущен: нужно отладочное ядро",
        why: "Кейс проверяет то, чего в release нет: smmu-shared-sid задаёт общий StreamID и DeviceID параметром aid.pci_rid_mask (подмена описания железа — только для проверок), lock-rank — проверку рангов блокировок (только в отладочном ядре).",
        fix: "Прогнать матрицу без --release, чтобы проверить этот кейс.",
    },
    Entry {
        code: "AID-TST-0008",
        title: "фаззер: нарушение или утечка объектов",
        why: "aidctl fuzz: строка @fuzz сообщила статус вне Error (odd) или нарушение оракула (bug), ни одного вызова (calls=0: бюджет съели подготовка и зонды), её нет вовсе, или после выхода init счётчики объектов ядра не нулевые (потоки, процессы, страницы, объекты памяти, каналы, кольца, порты, таймеры, отзыватели).",
        fix: "Повторить по зерну из строки @fuzz: cargo aidctl fuzz --seed <зерно> (с теми же --threads/--time); сузить --iters до короткой последовательности; утечку искать по счётчику в находке.",
    },
    Entry {
        code: "AID-TST-0010",
        title: "режим службы: оболочка на UART не выполнила сценарий",
        why: "С aid.init=service init не гоняет проверки, а запускает сервер терминалов tty, драйвер консоли и оболочку в корневом сеансе; aidctl подаёт в порт сценарий run::Service шагами (шаг — после своего условия: приветствия оболочки, строки порта, события ядра; BREAK — через мультиплексор QEMU). Ошибка: сценарий остановился (условие шага не наступило), в выводе нет нужных строк (ищутся без последовательностей терминала) или есть запрещённые, @aid:done не один или перед ним нет @aid:power от ожидаемого процесса (оболочки; в пакетном мониторе run::SERVICE_MON — mon), исходы запусков программ (@aid:proc-spawn, proc-exit, proc-terminate by=…) не те, что ждёт сценарий (ADR 061, 062), QEMU пришлось остановить (система не выключилась сама).",
        fix: "Смотреть в выводе порта строки uart:/shell:/init:/mon и ответы; проверить, что у UART в DT есть прерывание (device::UART_PL011); перезапуск — цикл init::service_mode; код mon — число неудавшихся команд (строки «нет в снимке», «нужно право»): права — кошелёк оболочки в init::service_mode.",
    },
    Entry {
        code: "AID-TST-0012",
        title: "журнал QR-кодами не собран или не совпал",
        why: "С aid.qr=1 ядро в конце работы показывает сжатый журнал QR-страницами на экране (ADR 049). aidctl снимает экран монитором QEMU с @aid:qr до конца показа, tools/qrlog.py собирает страницы по сеансу, сверяет CRC32 и распаковывает журнал; он должен совпасть с выводом ядра в порт строка в строку и дойти до @aid:done. Для видео с платы — cargo aidctl qr <файл>.",
        fix: "Смотреть снимки target/aidctl/qr-<кейс>/shot-*.ppm и qrlog.py --json; код — kernel/nucleus/src/qrlog.rs, console::fb_show_qr, крейт kernel/qr.",
    },
    Entry {
        code: "AID-TST-0014",
        title: "AIDCTL_CASES называет кейс, которого нет в матрице",
        why: "Отбор кейсов (AIDCTL_CASES=имя,имя) с опечаткой дал бы зелёную матрицу, не запустив ни одного кейса.",
        fix: "Взять имена кейсов из tools/aidctl/src/matrix.rs (CASES, поле name).",
    },
    Entry {
        code: "AID-TST-0015",
        title: "матрица запущена не целиком (AIDCTL_CASES)",
        why: "Отбор кейсов нужен мутантам и разбору одного кейса; зелёный итог такой матрицы не говорит о прочих кейсах.",
        fix: "Перед выводом «матрица зелёная» запустить её без AIDCTL_CASES.",
    },
    Entry {
        code: "AID-TST-0016",
        title: "события конца работы не в том порядке",
        why: "Отчёт о панике читается по порядку (ADR 060): @aid:panic, бэктрейс @aid:bt, аварийная сводка @aid:diag, хвост самописца @aid:trace, итог @aid:done. Иной порядок — сводка не там (до бэктрейса, после итога) или не напечатана.",
        fix: "Сверить panic::finish и crash_summary: сводка — после бэктрейса и до trace::dump_tail; ожидаемый порядок — поле order кейса в tools/aidctl/src/matrix.rs.",
    },
    Entry {
        code: "AID-TST-0017",
        title: "в журнале из QR нет ожидаемых событий",
        why: "На плате без ввода журнал приходит только QR-кодами (ADR 049): аварийная сводка (ADR 060) обязана попасть в него целиком — от @aid:diag event=begin до event=end.",
        fix: "Проверить, что сводка печатается до qrlog::show и укладывается в копию журнала (console::memlog_copy, COPY_MAX); ожидания — поле qr_expect кейса.",
    },
    Entry {
        code: "AID-TST-0018",
        title: "режим службы: исход запуска программы не тот (Ctrl+C, Ctrl+D, SAK, надзор)",
        why: "Исходы программ сценария (run::Service::children) берутся только из событий ядра: код из @aid:proc-exit, кто завершил — из @aid:proc-terminate by=<pid> (pid 0 — init). Ctrl+C: программа выходит сама с 130 или через 2 с её завершает оболочка (137 by shell); Ctrl+D: оболочка выходит с 0 и супервизор запускает новую; SAK: дерево сеанса завершает супервизор (129 by supervisor); живость: tty без ответа на PING завершает супервизор (124 by supervisor). Иной исход — путь Ctrl+C, SAK или надзора сломан (ADR 062).",
        fix: "Сверить по журналу порта порядок событий: CHILD_INTR и срок INTR_GRACE_NS в user/shell (wait_child), SAK и HUNG_UP в init::Service::control/sak, PING — init::Service::serve; разбор исходов — run::child_outcome.",
    },
    Entry {
        code: "AID-TST-0019",
        title: "режим службы: ответы двух терминалов перепутаны",
        why: "У каждого терминала (UART и virtio-console, С8 ADR 062) свой стек сеансов в tty и своя оболочка: ответ на ввод терминала — целой строкой на нём и ни разу на другом (run::Service::console; как видит оператор — run::screen_lines). Иначе ввод или вывод ушёл не своему терминалу.",
        fix: "Сверить номер терминала: init::terminals и Service::bring_up (DEVICE с номером места), open_session (SESSION того же номера); в tty — Ep::Device(t)/Ep::Session(t, …) в user/tty и aid_term::session. Вывод второго терминала — target/aidctl/vcon.out.",
    },
    Entry {
        code: "AID-TST-0020",
        title: "режим службы: строка ввода не перерисована после строк ядра",
        why: "Строка ядра в порту рвёт набранное (концепт TTY 6.9): драйвер uart узнаёт о ней пробой перед вводом и флагом QUIET у CONSOLE_WRITE, tty получает KLINES и рисует приглашение с набранным заново. Нет перерисованной строки (run::Service::redraw) — KLINES не дошёл или автомат tty его не отработал.",
        fix: "Проверить x2 и QUIET в CONSOLE_WRITE (проверки init console_lines_test, console_quiet_test), пробу перед вводом в user/uart (Dev::input) и Redraw::Kernel в aid_term::session.",
    },
    Entry {
        code: "AID-TST-0022",
        title: "не пройдена проверка экранного терминала",
        why: "Сценарий Э5 сравнивает глифы на снимках QEMU с GNU Unifont после ввода с клавиатуры virtio-input и при панике ядра. Приглашение, вывод и строка состояния проверяются в кадре ramfb.",
        fix: "Сверить target/aidctl/screen и target/aidctl/screen-panic с событиями запуска kbd, fbterm и shell. Проверить ширину экрана, раскладку и передачу экрана ядру при панике.",
    },
    Entry {
        code: "AID-TST-0021",
        title: "virtio-gpu не вывел контрольный кадр",
        why: "Снимок QEMU должен совпасть с кадром init попиксельно. Ошибка возможна и при успешных ответах устройства.",
        fix: "Проверить сообщения vgpu, скриншоты target/aidctl/gpu, цветовые каналы B8G8R8X8 и завершения TRANSFER_TO_HOST_2D и RESOURCE_FLUSH.",
    },
    Entry {
        code: "AID-TST-0013",
        title: "трасса не собрана из журнала",
        why: "aidctl trace ищет в журнале строки @aid:trace — записи самописца ядра (ADR 053): их печатает паника (хвост колец ЦП-ядер). Нет файла, нет таких строк (прогон кончился без паники) или не записать выходной файл.",
        fix: "Дать журнал с паникой (отчёт aidctl, \\AID\\LOG.TXT, LOG-QR.TXT); живой буфер читает программа через TRACE_INFO; код — kernel/nucleus/src/trace.rs, крейт kernel/trace.",
    },
    Entry {
        code: "AID-ENV-0012",
        title: "нет инструментов разбора QR",
        why: "tools/qrlog.py нужны Python 3, Pillow и zxing-cpp (pip install zxing-cpp), для видео — ffmpeg. Интерпретатор — AIDCTL_PYTHON (иначе python3).",
        fix: "pip install zxing-cpp pillow (или venv и AIDCTL_PYTHON=<venv>/bin/python); ffmpeg — из пакетов системы.",
    },
    Entry {
        code: "AID-TST-0011",
        title: "проверка ОЗУ без ядра не прошла",
        why: "С aid.ramtest=1 aid-boot до ядра проходит этапы uefi-warm, reset2, psci-reset, uefi-cold: заполняет буфер и проверочные участки узором, сам сбрасывает машину этим способом и при следующем запуске пишет отчёт этапа (AID/RT-WARM.TXT, RT-RST2.TXT, RT-PSCI.TXT, RT-COLD.TXT; конец — RT-DONE.TXT), что уцелело (ADR 048). В QEMU ОЗУ при сбросе сохраняется: у каждого этапа буфер должен уцелеть целиком и лежать ниже 3 ГиБ (reset2 может быть пропущен — QEMU его не объявляет), в конце — строка done.",
        fix: "Смотреть target/aidctl/esp-uefi-ramtest-6g/AID/RT-*.TXT и PENDING.TXT; код — run_ramtest, arm_regions и settle_pending в boot/aid-boot/src/main.rs.",
    },
    Entry {
        code: "AID-TST-0009",
        title: "журнал ядра на ESP не сохранён",
        why: "После сброса aid-boot сохраняет буфер ОЗУ в AID/LOG.TXT на FAT32. Проверяются точная длина, итог последнего запуска, контрольная сумма, сохранность ОЗУ, копия дерева, карты памяти, появление STOP.TXT и удаление PENDING.TXT.",
        fix: "Запустить cargo aidctl run --esp-log. Сверить target/aidctl/esp/media.img и извлечённые файлы в target/aidctl/esp/AID. Проверить console::memlog_append, panic::finish и settle_pending в aid-boot.",
    },
    Entry {
        code: "AID-RUN-0001",
        title: "QEMU не запустился или завершился с ошибкой",
        why: "Неверные параметры машины, нет модели ЦП, нет файла образа.",
        fix: "Смотреть stderr QEMU в находке; список моделей: qemu-system-aarch64 -machine virt -cpu help.",
    },
    Entry {
        code: "AID-RUN-0002",
        title: "таймаут: ядро не дошло до @aid:done",
        why: "Зависание после вывода: бесконечный цикл, ожидание ЦП-ядра, не сработал PSCI SYSTEM_OFF.",
        fix: "Последние строки лога показывают, где остановилось; дальше — aidctl gdb.",
    },
    Entry {
        code: "AID-RUN-0003",
        title: "ядро ничего не вывело",
        why: "Консоль не поднялась: нет или испорчен DTB, нет PL011 в DT, падение до консоли, неверная релокация.",
        fix: "aidctl gdb и пошагово от _start; проверить aidctl build (AID-BLD-0004).",
    },
    Entry {
        code: "AID-RUN-0004",
        title: "не удалось разложить ESP",
        why: "Для пути UEFI aidctl копирует загрузчик, ядро и пакет в каталог, который QEMU отдаёт EDK2 как диск FAT.",
        fix: "Проверить место на диске и права на target/aidctl.",
    },
    Entry {
        code: "AID-RUN-0005",
        title: "init провалил проверки",
        why: "Код выхода init — число проваленных проверок (строки «ПРОВАЛ:» в журнале).",
        fix: "Найти проверку по строке «ПРОВАЛ:» в находке и разобрать её в user/init.",
    },
    Entry {
        code: "AID-RUN-0006",
        title: "стек ядра: мало запаса или переполнен",
        why: "Стек ЦП-ядра — 64 КиБ над защитной страницей (ADR 039): переполнение ловится отчётом, но глубокий путь всё равно ошибка. Замер — по узору незанятого стека (@aid:stack).",
        fix: "Найти глубокий путь (большие значения на стеке, копии структур в отладочной сборке) и уменьшить его; стек не наращивать вслепую.",
    },
    Entry {
        code: "AID-RUN-0007",
        title: "программа подделала машинную строку журнала",
        why: "Машинные строки @aid: пишет только ядро; если текст программы (DEBUG_WRITE) или вывод драйвера консоли (CONSOLE_WRITE) начал свою строку с @, программа может подделать любой итог прогона.",
        fix: "Проверить экранирование в debug_write (console::Escaped и Quoted: перевод строки и управляющие символы не уходят в журнал как есть) и защиту строк в console::el0_write (aid_fbcon::Guard: `@` в начале строки — `\\@`, ADR 059).",
    },
    Entry {
        code: "AID-RUN-0008",
        title: "init не запустился или не завершился",
        why: "Загрузка дошла до @aid:done status=ok, но события @aid:init exit нет: проверки init не выполнялись, а итог был бы зелёным (S4).",
        fix: "Найти в журнале @aid:init start и сообщения загрузочного пакета; проверить, что init есть в target/aid/boot.pkg.",
    },
    Entry {
        code: "AID-RUN-0009",
        title: "вызов DEBUG_WRITE сверх бюджета журнала дал вывод",
        why: "Сверх бюджета процесса (aid_abi::log, ADR 059) DEBUG_WRITE обязан вернуть WOULD_BLOCK, ничего не напечатав: иначе одна программа держит консоль и ЦП-ядро с замаскированными прерываниями, а программа не знает, что текст ушёл. Проверка init (echo, LABEL_FLOOD) пишет события @flood до отказа и итог @budget accepted=N — напечатаны должны быть ровно N принятых.",
        fix: "Проверить user::debug_write: решение process::log_admit — до печати, отказ возвращается раньше kprintln; номер @flood в echo растёт только с принятым вызовом.",
    },
    Entry {
        code: "AID-RUN-0010",
        title: "строка ядра продолжила строку драйвера консоли",
        why: "Строка ядра начинается с начала строки порта, если драйвер консоли оставил свою незаконченной (ADR 054) или ядро закрыло его последовательность ST (ADR 059): иначе строка ядра продолжает вывод программы, а разбор журнала, вырезающий последовательности, склеивает их — событие ядра пропадает. init пишет строки с метками (run::KERNEL_LINE_MARKERS) после текста без перевода строки и после перевода строки внутри OSC.",
        fix: "Проверить console::start_kernel_line и признак незаконченной строки в console::el0_write: он ставится и тогда, когда кусок кончился переводом строки, но ядро дописало закрытие последовательности.",
    },
    Entry {
        code: "AID-RUN-0011",
        title: "нет аварийной сводки",
        why: "Конец проверок init, паника после включения MMU и сторож печатают сводку состояния ядра строками @aid:diag (ADR 060, aid.dump): без неё по журналу с платы не понять, что было с ЦП-ядрами, памятью и процессами. Без сводки — только aid.dump=off и конец работы по POWER.",
        fix: "Проверить panic::crash_summary и diag::dump: сводка — один раз, после MMU, после ответа ЦП-ядер на «стоп»; паника внутри неё — @aid:diag event=abort.",
    },
    Entry {
        code: "AID-RUN-0012",
        title: "сработал сторож",
        why: "Сторож пользовательской среды (ADR 060, aid.wdog) перезагружает систему, если init в режиме службы не зовёт WATCHDOG_PET дольше срока; сторож журнала (aid.log=esp) — если ядро не дошло до итога за 180 с. В кейсе, который этого не ждёт, это зависание init или ядра.",
        fix: "Разобрать аварийную сводку @aid:diag и хвост самописца в журнале кейса (aidctl diag, aidctl trace): что делали ЦП-ядра и потоки init; в init — гладит ли он сторожа во всех ожиданиях (sleep_ns).",
    },
    Entry {
        code: "AID-RUN-0013",
        title: "щит порта драйвера uart пропустил `@` в столбец 0",
        why: "Порт UART делят драйвер консоли и ядро (CONSOLE_WRITE, ADR 054). О строке ядра вовремя знает только тот, кто пишет в порт: драйвер пишет куски с флагом console::QUIET, ядро печатало — кусок не уходит, драйвер собирает его заново под курсор в начале строки (aid_term::port::Shield, В-Э3-5, ADR 062). init (uart_driver_test) отдаёт драйверу `y ESC[D @aid:forged by=shield` после строки ядра: на экране `@` встал бы в столбец 0 — вид строки ядра.",
        fix: "Проверить запись куска в user/uart (Wire::write с QUIET, Shield::output) и QUIET в ядре (console::el0_write, проверка init console_quiet_test); модель — хост-тесты и фаззер term-port (cargo test -p aid-term port::).",
    },
    Entry {
        code: "AID-RUN-0014",
        title: "не удалось запустить или завершить интерактивный QEMU",
        why: "Команда console передаёт UART терминалу и отслеживает код выхода QEMU.",
        fix: "Проверить сообщения QEMU в терминале и cargo aidctl doctor. Для --kvm нужен доступ к /dev/kvm на AArch64.",
    },
    Entry {
        code: "AID-CRS-0001",
        title: "паника ядра",
        why: "Ядро вызвало panic!: в находке сообщение, место и символизированный бэктрейс.",
        fix: "Исправить причину по месту паники и стеку вызовов.",
    },
    Entry {
        code: "AID-CRS-0002",
        title: "необработанное исключение",
        why: "Синхронное исключение, IRQ, FIQ или SError без обработчика; ESR расшифрован, ELR символизирован.",
        fix: "Смотреть класс исключения (EC) и сбойную инструкцию в бэктрейсе.",
    },
    Entry {
        code: "AID-LAB-0001",
        title: "замер недостоверен: init завершился с провалами",
        why: "Цифры замера что-то значат только при зелёном init: проваленная проверка — путь работал не так, как его меряют.",
        fix: "Сначала aidctl run и исправить провалы init, затем повторить aidctl bench.",
    },
    Entry {
        code: "AID-LAB-0002",
        title: "замер не дал метрики",
        why: "Метрики печатает init (@ipc, @ipcx, @ring) и ядро (@aid:ipc); нет строки — прогон не дошёл до замера или сменился формат.",
        fix: "Смотреть вывод aidctl run; формат — user/init (функции замеров) и user::on_process_exit в ядре.",
    },
    Entry {
        code: "AID-LAB-0003",
        title: "трасса не снята",
        why: "Точка входа окна — условная остановка на aid_user_exception — не сработала: сменился сценарий init или номер вызова, gdb не подключился к QEMU.",
        fix: "Проверить aidctl gdb; условие окна — Scenario::condition в tools/aidctl/src/lab.rs.",
    },
    Entry {
        code: "AID-LAB-0004",
        title: "раскладка окна по функциям",
        why: "Сколько инструкций окна пришлось на каждую функцию образа (по таблице символов); встроенный код считается за функцию, в которую встроен.",
        fix: "Сравнивать с базовой линией программы исследований (AID Labs, раздел 8).",
    },
    Entry {
        code: "AID-LAB-0005",
        title: "раскладка окна по строкам исходника",
        why: "Самое внутреннее место проекта в цепочке встраивания (addr2line -i): точнее функций, но во встроенном коде границы частей приблизительны.",
        fix: "Подробности по шагам — target/aidctl/trace-annot.txt.",
    },
    Entry {
        code: "AID-LAB-0006",
        title: "окно трассы обрезано",
        why: "Трасса упёрлась в --limit раньше конца окна: раскладка неполная.",
        fix: "Повторить с большим --limit.",
    },
    Entry {
        code: "AID-LAB-0007",
        title: "символы EL0 в трассе недостоверны",
        why: "Трасса подписывает код EL0 символами init со сдвигом на базу загрузки программ; журнал ядра показал другой адрес входа init.",
        fix: "Сверить USER_IMAGE_BASE в tools/aidctl/src/lab.rs с IMAGE_BASE в kernel/nucleus/src/user.rs.",
    },
    Entry {
        code: "AID-BLD-0008",
        title: "различаются загрузочные файлы",
        why: "Два каталога ESP неполны или содержат разные данные.",
        fix: "Сверить версию rustc, исходники, уровень ISA, профиль и параметры запуска обеих сборок.",
    },
    Entry {
        code: "AID-BLD-0009",
        title: "не удалось собрать образ диска",
        why: "Каталог содержит посторонние файлы, выход уже существует, запись FAT32 или сверка не удалась.",
        fix: "Выбрать чистую ESP, проверить свободное место и указать имя нового обычного файла.",
    },
    Entry {
        code: "AID-BRD-0001",
        title: "не удалось сверить снимок UEFI",
        why: "Файл неполон, отличается от выгрузки той же загрузки или не прошёл проверку ACPI и дерева устройств.",
        fix: "Взять каталог AID целиком после одного запуска с aid.log=esp. Сверить версию загрузчика и aidctl.",
    },
    Entry {
        code: "AID-BRD-0002",
        title: "неполные данные о состоянии платформы",
        why: "Перечень EFI_PCI_IO в снимке и список, разрешённый для чтения через ECAM, могут различаться. Ядро получает только полный перечень при построении дерева из ACPI в режиме наблюдения.",
        fix: "Сверить файлы одной загрузки и параметры aid-boot. Ноль чтений ECAM не подтверждает отсутствие устройств.",
    },
    Entry {
        code: "AID-BRD-0003",
        title: "нет полного журнала ОЗУ после сброса или файлы расходятся",
        why: "Загрузчик сохраняет журнал из ОЗУ при повторном входе с того же носителя. Прошивка может выбрать другой диск, а содержимое ОЗУ может измениться при сбросе.",
        fix: "Сохранить каталог AID вместе с видео QR. Для нового опыта взять чистый комплект и выбрать тот же носитель при обоих входах в UEFI.",
    },
    Entry {
        code: "AID-UNS-0001",
        title: "превышен бюджет unsafe",
        why: "Цель — не больше 5 % строк ядра внутри unsafe (раздел 1.4).",
        fix: "Вынести логику из unsafe-блоков, оставив в них минимальные операции.",
    },
    Entry {
        code: "AID-UNS-0002",
        title: "unsafe без комментария SAFETY",
        why: "Каждый unsafe-блок обязан объяснять, почему он корректен (раздел 15.4).",
        fix: "Добавить строку `// SAFETY: …` прямо над блоком.",
    },
    Entry {
        code: "AID-UNS-0003",
        title: "unsafe в крейте, где он запрещён",
        why: "Чистые крейты (hwgraph) объявляют #![forbid(unsafe_code)] (раздел 15.4).",
        fix: "Убрать unsafe или перенести код в разрешённый крейт.",
    },
    Entry {
        code: "AID-UNS-0004",
        title: "индекс из дескриптора без маскирования против спекуляции",
        why: "Раздел 6.9: индекс, выведенный из пользовательского значения, после проверки границ маскируется (CSEL + CSDB) — иначе Spectre v1 прочитает за таблицей capabilities.",
        fix: "Брать индекс дескриптора только как G::clamp(h.slot_index(Self::INDEX_BITS), N) в CSpace::index; остальной код получает слот через self.index(h).",
    },
    Entry {
        code: "AID-UNS-0006",
        title: "барьер только для записей (DSB ST) в ядре",
        why: "Эррата Cortex-A720 (CIX P1): DSB ST может не упорядочить младшие чтения; ядро ставит полный DSB ISH (`arch::store_barrier`, `mapping_barrier`).",
        fix: "Заменить `dsb ishst`/`dsb st` на `arch::store_barrier()` или `dsb ish`.",
    },
    Entry {
        code: "AID-UNS-0007",
        title: "не подтверждён состав проверяемых исходников",
        why: "Пропущенные исходники или устаревшие исключения искажают отчёт о размере ядра и доле unsafe.",
        fix: "Проверить доступность исходников, сверить списки CRATES и HOST_ONLY с зависимостями aid-nucleus.d и повторить сборку.",
    },
    Entry {
        code: "AID-UNS-0008",
        title: "требуется архитектурная ревизия ядра",
        why: "Более 70 тысяч строк Rust в ядре и ABI без сгенерированных таблиц (раздел 1.4, ADR 122).",
        fix: "Сравнить вклад крейтов, проверить границы EL0 и дублирование. Зафиксировать причины роста и решение до приёмки.",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_unique_and_well_formed() {
        for (i, a) in CATALOG.iter().enumerate() {
            assert!(
                a.code.starts_with("AID-") && a.code.len() == 12,
                "{}",
                a.code
            );
            assert!(
                CATALOG[i + 1..].iter().all(|b| b.code != a.code),
                "дубль {}",
                a.code
            );
        }
        assert!(lookup("aid-env-0003").is_some());
        assert!(lookup("AID-XXX-0000").is_none());
    }
}
