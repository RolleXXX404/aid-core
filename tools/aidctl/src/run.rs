// SPDX-License-Identifier: Apache-2.0
//! `aidctl run`: собрать образ, запустить в QEMU, разобрать вывод ядра.

use std::path::{Path, PathBuf};

use aid_hwgraph::IsaLevel;

use crate::json::Json;
use crate::kbuild;
use crate::qemu::{self, Event, Keyboard, Machine, Outcome, Step};
use crate::report::Report;
use crate::symbolize::{self, parse_hex};

/// Чем должна закончиться загрузка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expected {
    Clean,
    /// Единственный ожидаемый отказ init при `aid.require_vcon=1` и пустых слотах.
    MissingConsole,
    Panic,
    Exception,
    /// Режим службы init (`aid.init=service`): проверок init нет, оболочка на UART выполняет
    /// сценарий и управляет питанием (`@aid:power`).
    Service(&'static Service),
    /// Сторож пользовательской среды (ADR 060): init перестал его гладить — сводка, итог
    /// `@aid:done status=watchdog`, перезагрузка.
    Watchdog,
}

/// Сценарий режима службы: что «набирает» на последовательном порту aidctl и чем это должно
/// кончиться.
#[derive(Debug, PartialEq, Eq)]
pub struct Service {
    /// Ввод порта шагами: что подать и после чего (`qemu::Step`).
    pub steps: &'static [Step],
    /// Что должно быть в выводе порта.
    pub markers: &'static [&'static str],
    /// Чего в выводе порта быть не должно (оболочка сообщает о потерянном выводе).
    pub absent: &'static [&'static str],
    /// Команды питания по порядку (`@aid:power op=…`): за каждой сразу — свой `@aid:done`.
    pub power: &'static [&'static str],
    /// Кто зовёт `POWER`: имя процесса из `@aid:proc-spawn` с pid события питания.
    pub power_by: &'static str,
    /// Исходы запусков программ по порядку (`@aid:proc-spawn` с именем из списка; ADR 061, 062):
    /// (имя, исход). Исход — код выхода из `@aid:proc-exit`; `<код> by <имя>` — процесс завершил
    /// другой (`@aid:proc-terminate by=<pid>`, имя — по его запуску, pid 0 — init); `power` —
    /// систему выключил он сам (`@aid:power` с его pid); `—` — не вышел. Через `|` — допустимые
    /// исходы гонки (оболочка на обрыве сеанса выходит сама или её завершает init).
    pub children: &'static [(&'static str, &'static str)],
    /// Строка порта, которая есть, только если строка ввода перерисована после строк ядра: её нет
    /// — находка `AID-TST-0020`, а не общая.
    pub redraw: Option<&'static str>,
    /// Второй терминал — virtio-console (С8, ADR 062): ввод и ответы, которые не должны
    /// перепутаться (находка `AID-TST-0019`).
    pub console: Option<Console>,
}

/// Второй терминал в кейсе службы.
#[derive(Debug, PartialEq, Eq)]
pub struct Console {
    /// Набрано во второй терминал с начала (файл ввода): ввод ждёт в устройстве, пока у
    /// терминала нет читателя.
    pub input: &'static str,
    /// Ответы второго терминала: целой строкой — на нём и ни разу — в порту.
    pub own: &'static [&'static str],
    /// Ответы порта: целой строкой — в порту и ни разу — на втором терминале.
    pub other: &'static [&'static str],
}

/// Находка прогона службы: код каталога и текст.
#[derive(Debug, PartialEq, Eq)]
pub struct Problem {
    pub code: &'static str,
    pub text: String,
}

impl Problem {
    fn new(code: &'static str, text: String) -> Problem {
        Problem { code, text }
    }
}

/// Десять команд монитора — по запуску `mon` с кодом 0.
const MON_OK: (&str, &str) = ("mon", "0");

/// Основной сценарий: первая оболочка отвечает на команды — свои и монитора (каждая команда
/// монитора — свой запуск `mon` в подсеансе, ADR 061, 062), запускает `hog cpu` и прерывает его
/// Ctrl+C (он выходит сам, код 130), по Ctrl+D выходит (супервизор открывает новый сеанс и запускает
/// новую оболочку), вторая выключает систему.
pub const SERVICE: Service = Service {
    steps: &[
        Step::shell("help\nuptime\ncores\ncpu\nmem\nproc\nirq\npool\ndev\nlog 5\ntrace 2\nmon caps\nmon nope\nrun hog cpu\n"),
        Step { after: qemu::Trigger::Event("proc-spawn", "name", "hog"), send: qemu::Send::Text("\x03") },
        Step { after: qemu::Trigger::Line("hog: код 130"), send: qemu::Send::Text("\x04") },
        Step::shell("poweroff\n"),
    ],
    markers: &[
        "reboot, poweroff",
        "монитор: mon <команда>",
        "время работы:",
        "ЦП-ядер в сети:",
        "ЦП-ядра: в сети",
        "Память: ОЗУ",
        "Процессы:",
        "Линии прерываний:",
        "Пулы памяти:",
        "Устройства:",
        // `log 5`: записи журнала ядра с временем — среди них запуск этого же `mon`.
        "] процесс ",
        "Самописец:",
        // `mon caps`: оболочка отдала монитору всё запечатанным (ADR 061).
        "передаваемых (TRANSFER) — 0",
        // `mon nope`: неизвестная команда — код 1, оболочка сообщает его строкой.
        "неизвестная команда «nope»",
        "mon: код 1",
        "hog: считаю, Ctrl+C — выход",
        "до свидания",
        "система: poweroff",
    ],
    absent: &[LOST_OUTPUT, "uart: ввод отброшен"],
    power: &["off"],
    power_by: "shell",
    children: &[("tty", "—"), MON_OK, MON_OK, MON_OK, MON_OK, MON_OK, MON_OK, MON_OK, MON_OK, MON_OK, MON_OK, ("mon", "1"), ("hog", "130")],
    redraw: None,
    console: None,
};

/// Ctrl+C (Э3, ADR 062; концепт TTY 3.5): программа, которая его не слушает (`hog cpu --deaf`), —
/// через 2 с оболочка завершает её дерево (код 137 от оболочки), по второму Ctrl+C — сразу;
/// `mon log -f` следит до Ctrl+C; `hog keys` получает клавиши (стрелка — `KEY UP`).
pub const SERVICE_INTR: Service = Service {
    steps: &[
        Step::shell("run hog cpu --deaf\n"),
        Step { after: qemu::Trigger::Event("proc-spawn", "name", "hog"), send: qemu::Send::Text("\x03") },
        Step { after: qemu::Trigger::Line(KILLED_LATE), send: qemu::Send::Text("run hog cpu --deaf\n") },
        Step { after: qemu::Trigger::Event("proc-spawn", "name", "hog"), send: qemu::Send::Text("\x03\x03") },
        Step { after: qemu::Trigger::Line(KILLED_NOW), send: qemu::Send::Text("mon log -f\n") },
        Step { after: qemu::Trigger::Event("proc-spawn", "name", "mon"), send: qemu::Send::Text("\x03") },
        Step { after: qemu::Trigger::Line("mon: код 130"), send: qemu::Send::Text("run hog keys\n") },
        Step { after: qemu::Trigger::Line("hog: клавиши"), send: qemu::Send::Text("\x1b[A\x03") },
        Step { after: qemu::Trigger::Line("hog: код 130"), send: qemu::Send::Text("poweroff\n") },
    ],
    markers: &[KILLED_LATE, KILLED_NOW, "KEY UP mods=0", "система: poweroff"],
    absent: &[LOST_OUTPUT, "tty: ввод отброшен", "uart: ввод отброшен"],
    power: &["off"],
    power_by: "shell",
    children: &[("tty", "—"), ("hog", "137 by shell"), ("hog", "137 by shell"), ("mon", "130"), ("hog", "130")],
    redraw: None,
    console: None,
};

const SHELL_FAILURE: &str = "оболочка завершилась сбоем";

/// SAK (концепт TTY 3.6; Э3, ADR 062): BREAK линии (мультиплексор QEMU, `C-a b`) при программе,
/// которая Ctrl+C не слушает, — `tty` обрывает стек терминала, супервизор завершает дерево сеанса
/// (оболочку и `hog`, код 129) и запускает новую оболочку; она выключает систему. Оболочка на
/// обрыве сеанса может успеть выйти сама (код 2).
pub const SERVICE_SAK: Service = Service {
    steps: &[
        Step::shell("run hog cpu --deaf\n"),
        Step { after: qemu::Trigger::Line("hog: считаю и ничего не слушаю"), send: qemu::Send::Break },
        Step::shell("poweroff\n"),
    ],
    markers: &["supervisor: SAK на терминале 0", "система: poweroff"],
    absent: &[LOST_OUTPUT, SHELL_FAILURE],
    power: &["off"],
    power_by: "shell",
    children: &[("shell", "2|129 by supervisor"), ("hog", "129 by supervisor"), ("shell", "power")],
    redraw: None,
    console: None,
};

/// Живость `tty` (концепт TTY 3.6; Э3, ADR 062): первый `tty` на `PING` не отвечает
/// (`aid.tty.stall=1`) — супервизор завершает его (код 124) и запускает стек терминалов заново; новая
/// оболочка выключает систему. Прежняя на обрыве сеанса выходит сама (код 2) или её завершает init.
pub const SERVICE_TTY_STALL: Service = Service {
    steps: &[Step::shell("help\n"), Step::shell("poweroff\n")],
    markers: &["supervisor: tty не ответил на PING", "система: poweroff"],
    absent: &[LOST_OUTPUT],
    power: &["off"],
    power_by: "shell",
    children: &[("tty", "124 by supervisor"), ("shell", "2|129 by supervisor"), ("tty", "—"), ("shell", "power")],
    redraw: None,
    console: None,
};

/// Память на virtio-console; UART одновременно выполняет файловые
/// операции и расчёт. Дальше — ожидание ввода и проверка обоих сеансов.
pub const SERVICE_MIXED: Service = Service {
    steps: &[
        Step::shell("echo uart-ready\n"),
        Step {
            after: qemu::Trigger::Console("load: memory ready"),
            send: qemu::Send::Text("fs mkdir jobs\nfs write jobs/result RUN\nfs append jobs/result -OK\nfs cat jobs/result\nrun load cpu 250\n"),
        },
        Step { after: qemu::Trigger::Line("load: cpu done"), send: qemu::Send::Text("") },
        Step { after: qemu::Trigger::Typed("aid> "), send: qemu::Send::Text("run hog idle 50\n") },
        Step { after: qemu::Trigger::Line("hog: тишина 50 мс"), send: qemu::Send::Text("") },
        Step { after: qemu::Trigger::Console("vcon-finished"), send: qemu::Send::Text("poweroff\n") },
    ],
    markers: &["uart-ready", "RUN-OK", "load: cpu ready", "load: cpu done", "система: poweroff"],
    absent: &[
        LOST_OUTPUT, "tty: ввод отброшен", "uart: ввод отброшен", "uart: ошибки приёма",
        "контроллер не подтвердил завершение прерывания", "load: код", "hog: код",
    ],
    power: &["off"],
    power_by: "shell",
    children: &[("tty", "—"), ("load", "0"), ("load", "0"), ("hog", "0")],
    redraw: None,
    console: Some(Console {
        input: "run load memory 5000\necho vcon-finished\n",
        own: &["load: memory ready", "load: memory done", "vcon-finished"],
        other: &["RUN-OK", "load: cpu done", "hog: тишина 50 мс"],
    }),
};

/// После завершения hog читаем файл заново. Новая команда — только
/// после ответа на предыдущую: один проход чтения FIFO не может
/// подтвердить приём всей серии. Последний шаг по-прежнему ждёт vcon.
pub const UART_READS: usize = 128;
const UART_STEPS: usize = SERVICE_MIXED.steps.len() + UART_READS + 1;

const fn rearm_steps() -> [Step; UART_STEPS] {
    let read = Step {
        after: qemu::Trigger::Line("RUN-OK"),
        send: qemu::Send::Text("fs cat jobs/result\n"),
    };
    let mut steps = [read; UART_STEPS];
    let last = SERVICE_MIXED.steps.len() - 1;
    let mut i = 0;
    while i < last {
        steps[i] = SERVICE_MIXED.steps[i];
        i += 1;
    }
    steps[last].after = qemu::Trigger::Typed("aid> ");
    steps[last + UART_READS].send = qemu::Send::Text("");
    steps[UART_STEPS - 1] = SERVICE_MIXED.steps[last];
    steps
}

pub const SERVICE_UART_REARM: Service = Service {
    steps: &rearm_steps(),
    ..SERVICE_MIXED
};

/// Два терминала (С8, ADR 062): UART платы и virtio-console, у каждого своя оболочка. Порт
/// набирает `echo один`, второй терминал — `echo два`; когда на нём появился ответ, порт выключает
/// систему. Ответы не перепутаны: «один» — только в порту, «два» — только на втором терминале.
pub const SERVICE_TWO_TTY: Service = Service {
    steps: &[Step::shell("echo один\n"), Step { after: qemu::Trigger::Console("два"), send: qemu::Send::Text("poweroff\n") }],
    markers: &["система: poweroff"],
    absent: &[LOST_OUTPUT],
    power: &["off"],
    power_by: "shell",
    children: &[],
    redraw: None,
    console: Some(Console { input: "echo два\n", own: &["два"], other: &["один"] }),
};

/// Один каталог на сеанс UART. На втором терминале ссылки нет.
/// Проверяем составленную из двух операций строку и новый том после exit.
pub const SERVICE_FILES: Service = Service {
    steps: &[
        Step::shell("fs mkdir папка\nfs write 'папка/один два' AID-\nfs append 'папка/один два' файл\nfs mv 'папка/один два' папка/итог\nfs cat /папка/итог\n"),
        Step {
            after: qemu::Trigger::Line("AID-файл"),
            send: qemu::Send::Text("fs stat папка/итог\nfs ls\nfs rm папка\n"),
        },
        Step {
            after: qemu::Trigger::Line("fs: каталог не пуст"),
            send: qemu::Send::Text("fs write папка/итог ок\nfs stat папка/итог\nfs cat ..\n"),
        },
        Step {
            after: qemu::Trigger::Line("fs: проверьте путь"),
            send: qemu::Send::Text("run hog emit 2 | run hog count | run hog count | run hog count\n"),
        },
        Step {
            after: qemu::Trigger::Line("hog: строк 1, знаков"),
            send: qemu::Send::Text("exit\n"),
        },
        Step::shell("fs cat папка/итог\n"),
        Step {
            after: qemu::Trigger::Line("fs: нет такого файла или каталога"),
            send: qemu::Send::Text("fs mkdir чисто\nfs ls\nfs rm чисто\n"),
        },
        Step {
            after: qemu::Trigger::Console("fs: сеансу не выдан каталог"),
            send: qemu::Send::Text("poweroff\n"),
        },
    ],
    markers: &["12 Б", "4 Б", "папка/", "чисто/", "система: poweroff"],
    absent: &[LOST_OUTPUT, SHELL_FAILURE, "ошибка связи с томом", "лимит ресурсов тома", "том сеанса завершился с ошибкой"],
    children: &[
        ("fs", "0"), ("hog", "0"), ("hog", "0"), ("hog", "0"), ("hog", "0"), ("fs", "—"),
    ],
    console: Some(Console {
        input: "fs ls\n",
        own: &["fs: сеансу не выдан каталог"],
        other: &["AID-файл", "12 Б", "4 Б", "чисто/"],
    }),
    ..SERVICE_TWO_TTY
};

/// Непрерывная вставка в PL011 с включённой прошивкой FIFO.
/// Результат собирается из двух команд и не встречается в их эхо.
pub const SERVICE_FILES_UEFI: Service = Service {
    steps: &[
        Step::shell(concat!(
            "fs mkdir данные\n",
            "fs write данные/файл загрузка\n",
            "fs append данные/файл '-FAT32'\n",
            "fs cat данные/файл\n",
        )),
        Step {
            after: qemu::Trigger::Line("загрузка-FAT32"),
            send: qemu::Send::Text("exit\n"),
        },
        Step::shell("fs cat данные/файл\n"),
        Step {
            after: qemu::Trigger::Line("fs: нет такого файла или каталога"),
            send: qemu::Send::Text("poweroff\n"),
        },
    ],
    markers: &["загрузка-FAT32", "система: poweroff"],
    absent: &[
        LOST_OUTPUT, SHELL_FAILURE, "uart: ввод отброшен", "uart: ошибки приёма",
        "ошибка связи с томом", "лимит ресурсов тома",
    ],
    children: &[
        ("tty", "—"), ("uart", "—"), ("fs", "0"), ("shell", "0"), ("fs", "—"), ("shell", "power"),
    ],
    console: None,
    ..SERVICE_FILES
};

/// Потеря отдельного процесса RAM-ФС во время сеанса. Восстановление
/// подтверждают исход прежней оболочки и ответ новой через свежий том.
pub const SERVICE_FILES_STOP: Service = Service {
    steps: &[
        Step {
            after: qemu::Trigger::Event("proc-exit", "code", "129"),
            send: qemu::Send::Text(""),
        },
        // В UART ещё может стоять приветствие убитой оболочки.
        // К следующему приглашению переходим только после PROCESS_SPAWN.
        Step {
            after: qemu::Trigger::Event("proc-spawn", "name", "shell"),
            send: qemu::Send::Text(""),
        },
        Step::shell("fs write note новый\nfs append note -том\nfs cat note\n"),
        Step {
            after: qemu::Trigger::Line("новый-том"),
            send: qemu::Send::Text("poweroff\n"),
        },
    ],
    markers: &["система: poweroff"],
    absent: &[LOST_OUTPUT, SHELL_FAILURE, "ошибка связи с томом", "лимит ресурсов тома"],
    children: &[
        ("tty", "—"), ("uart", "—"), ("fs", "0"), ("shell", "129 by supervisor"),
        ("fs", "—"), ("shell", "power"),
    ],
    console: None,
    ..SERVICE_FILES
};

/// Правка строки и история (Э4, ADR 063; концепт TTY 9.1): ↑ вызывает прежнюю команду, ← ←
/// ставят курсор внутрь строки, знак встаёт у курсора, End — в конец; оболочка получает
/// исправленную строку. Ctrl+R — поиск по истории; Tab — дополнение оболочки (команда,
/// программа пакета, `+capability`).
pub const SERVICE_EDIT: Service = Service {
    steps: &[
        Step::shell("echo abc\n"),
        Step { after: qemu::Trigger::Line("abc"), send: qemu::Send::Text("\x1b[A\x1b[D\x1b[DX\x1b[F!\r") },
        // Поиск по истории: Ctrl+R и запрос — найденная строка с приглашением поиска; Ctrl+E
        // кончает поиск, курсор — в конец, правка, Enter.
        Step { after: qemu::Trigger::Line("aXbc!"), send: qemu::Send::Text("\x12aX") },
        Step { after: qemu::Trigger::Typed("поиск «aX»: echo aXbc!"), send: qemu::Send::Text("\x05?\r") },
        // Дополнение (`TAB` → `EDIT`): «r» — двое, общего нечего дописать — список; «ru» —
        // команда; программа пакета после `run`; `+capability`. Каждый Tab — после ответа на
        // прежний: набранное раньше ответа сделало бы его устаревшим.
        Step { after: qemu::Trigger::Line("aXbc!?"), send: qemu::Send::Text("r\t") },
        Step { after: qemu::Trigger::Line("reboot  run"), send: qemu::Send::Text("u\t") },
        Step { after: qemu::Trigger::Typed("aid> run "), send: qemu::Send::Text("ho\t") },
        Step { after: qemu::Trigger::Typed("aid> run hog "), send: qemu::Send::Text("emit 1 tab +tr\t") },
        Step { after: qemu::Trigger::Typed("+trace "), send: qemu::Send::Text("\r") },
        Step { after: qemu::Trigger::Line("tab 0"), send: qemu::Send::Text("poweroff\n") },
    ],
    markers: &["aXbc!", "aXbc!?", "reboot  run", "tab 0", "система: poweroff"],
    absent: &[LOST_OUTPUT],
    power: &["off"],
    power_by: "shell",
    children: &[("hog", "0")],
    redraw: None,
    console: None,
};

/// Приложения WASI: обычный терминал, Ctrl+C во время fd_read,
/// исчерпание топлива и успешный повторный запуск после двух отказов.
pub const SERVICE_WASM: Service = Service {
    steps: &[
        Step::shell("run wasm input\n"),
        Step { after: qemu::Trigger::Line("WASI input ready"), send: qemu::Send::Text("aid\n") },
        Step { after: qemu::Trigger::Line("WASI echo: aid"), send: qemu::Send::Text("") },
        Step { after: qemu::Trigger::Typed("aid> "), send: qemu::Send::Text("run wasm input\n") },
        Step { after: qemu::Trigger::Line("WASI input ready"), send: qemu::Send::Text("\x03") },
        Step { after: qemu::Trigger::Line("wasm: код 130"), send: qemu::Send::Text("run wasm cpu\n") },
        Step { after: qemu::Trigger::Line("wasm: код 124"), send: qemu::Send::Text("run wasm hello\n") },
        Step { after: qemu::Trigger::Line("WASI hello from EL0"), send: qemu::Send::Text("") },
        Step { after: qemu::Trigger::Typed("aid> "), send: qemu::Send::Text("poweroff\n") },
    ],
    markers: &["WASI echo: aid", "WASI hello from EL0", "система: poweroff"],
    absent: &[LOST_OUTPUT, "tty: ввод отброшен", "uart: ввод отброшен", "wasm: код 137"],
    power: &["off"],
    power_by: "shell",
    children: &[("tty", "—"), ("wasm", "0"), ("wasm", "130"), ("wasm", "124"), ("wasm", "0")],
    redraw: None,
    console: None,
};

/// Rust std в подсеансе терминала и в конвейере двух программ.
pub const SERVICE_STD: Service = Service {
    steps: &[
        Step::shell("run stdcheck interactive +std\n"),
        Step { after: qemu::Trigger::Line("std reader ready"), send: qemu::Send::Text("aid\n") },
        // После ответа клиент ещё владеет вводом до POPPED. Только
        // приглашение подтверждает возврат терминала оболочке.
        Step { after: qemu::Trigger::Line("std received AID"), send: qemu::Send::Text("") },
        Step { after: qemu::Trigger::Typed("aid> "), send: qemu::Send::Text("run stdcheck send +std | run stdcheck receive +std\n") },
        Step { after: qemu::Trigger::Line("std pipe 100000"), send: qemu::Send::Text("") },
        Step { after: qemu::Trigger::Typed("aid> "), send: qemu::Send::Text("poweroff\n") },
    ],
    markers: &["std received AID", "std pipe 100000", "std stderr ready", "система: poweroff"],
    absent: &[LOST_OUTPUT, "stdcheck: код", "run: неизвестная capability"],
    power: &["off"],
    power_by: "shell",
    children: &[("tty", "—"), ("stdcheck", "0"), ("stdcheck", "0"), ("stdcheck", "0")],
    redraw: None,
    console: None,
};

/// Каналы и capabilities по просьбе (Э4, ADR 063; концепт TTY 9.2–9.3): конвейер из двух и трёх
/// звеньев (`hog emit` → `hog count`: строки потока доходят все; монитор в конвейере), `run …
/// +diag` — `Diag` приходит
/// только с READ и запечатанной, `+power` и неизвестное — отказ без запуска, `caps` оболочки;
/// Ctrl+C на конвейере — первому звену (у него подсеанс): оно выходит само (130), остальные — по
/// концу ввода; не выходящее само завершает оболочка.
pub const SERVICE_PIPE: Service = Service {
    steps: &[
        Step::shell(
            "echo 'a | b' \"c|d\" e\\|f\nrun hog emit 1 '+x y'\nrun hog devices +devices\nrun hog devices\nrun hog emit 50 | run hog count\nrun hog caps +diag\nrun hog caps +power\nrun hog caps +nope\ncaps\nproc | run hog count proc\nrun hog emit 2 z | run hog emit q\nrun hog emit 2 y cut | run hog count tail\nrun hog emit 3 x | run hog count | run hog count\n",
        ),
        Step { after: qemu::Trigger::Line("hog: строк 1, знаков"), send: qemu::Send::Text("run hog emit 100000000 | run hog count\n") },
        Step { after: qemu::Trigger::Event("proc-spawn", "name", "hog"), send: qemu::Send::Text("\x03") },
        Step { after: qemu::Trigger::Line("hog: код 130"), send: qemu::Send::Text("run hog spin | run hog count\n") },
        Step { after: qemu::Trigger::Event("proc-spawn", "name", "hog"), send: qemu::Send::Text("\x03") },
        // Срок ожидания у звена без сеанса (`aid_sys::io`, таймеры на уведомлении): `spin` молчит,
        // `idle 200` дожидается тишины и выходит, `spin` завершает оболочка.
        Step { after: qemu::Trigger::Line(PIPE_KILLED), send: qemu::Send::Text("run hog spin | run hog idle 200 | run hog count idle\n") },
        Step { after: qemu::Trigger::Line("hog: idle: строк 1, знаков 18"), send: qemu::Send::Text("\x03") },
        // Ввод терминала — у первого звена (подсеанс у него): две строки и Ctrl+D; его итог через
        // канал считает второе, а его вывод в терминал отдаёт оболочка.
        Step { after: qemu::Trigger::Line(PIPE_KILLED), send: qemu::Send::Text("run hog count first | run hog count second\n") },
        Step { after: qemu::Trigger::Event("proc-spawn", "name", "hog"), send: qemu::Send::Text("one\ntwo\n\x04") },
        Step { after: qemu::Trigger::Line("hog: second: строк 1, знаков 29"), send: qemu::Send::Text("poweroff\n") },
    ],
    markers: &[
        // Кавычки: `|` в них — не канал, `'+x y'` — аргумент, а не capability.
        "a | b c|d e|f",
        "+x y 0",
        // `+devices` — перечень устройств по `Devices` (INSPECT); без него — нет.
        "hog: устройств ",
        "hog: нет Devices",
        "hog: код 1",
        "hog: строк 50, знаков 290",
        "Diag",
        "передаваемых (TRANSFER) — 0",
        "run: Power программам не передаётся никогда",
        "run: неизвестная capability +nope",
        // Монитор пишет в поток так же, как в терминал (`aid_sys::io`).
        "hog: proc: строк ",
        // Поток ошибок звена без сеанса — в терминале (оболочка пересылает); код 2 — строкой.
        "hog: emit — нужно число строк",
        // Последняя строка потока без перевода строки — тоже строка.
        "hog: tail: строк 2, знаков 6",
        "hog: код 2",
        "hog: строк 1, знаков",
        "hog: код 130",
        // Звено, которое само не выходит, оболочка завершает через срок после Ctrl+C.
        PIPE_KILLED,
        "hog: idle: строк 1, знаков 18",
        "hog: second: строк 1, знаков 29",
        "система: poweroff",
    ],
    // `+diag` — только READ.
    absent: &[LOST_OUTPUT, "hog: proc: строк 0,", "Diag         READ INSPECT"],
    power: &["off"],
    power_by: "shell",
    children: &[
        ("tty", "—"),
        // `emit 1 '+x y'`, `devices +devices`, `devices` (нет Devices — 1).
        ("hog", "0"),
        ("hog", "0"),
        ("hog", "1"),
        ("hog", "0"),
        ("hog", "0"),
        ("hog", "0"),
        ("mon", "0"),
        ("hog", "0"),
        ("hog", "0|129"),
        ("hog", "2"),
        ("hog", "0"),
        ("hog", "0"),
        ("hog", "0"),
        ("hog", "0"),
        ("hog", "0"),
        // `emit | count`: Ctrl+C — первому, он выходит сам, `count` — по концу ввода. `spin |
        // count`: `spin` Ctrl+C не слышит — через срок оболочка завершает всех живых.
        ("hog", "130"),
        ("hog", "0"),
        ("hog", "137 by shell"),
        ("hog", "137 by shell"),
        ("hog", "137 by shell"),
        ("hog", "0"),
        ("hog", "0"),
        ("hog", "0"),
        ("hog", "0"),
    ],
    redraw: None,
    console: None,
};

/// Строка оболочки о звене конвейера, которое не вышло после Ctrl+C.
const PIPE_KILLED: &str = "hog: код 137 — не вышла за 2 с после Ctrl+C, завершена";

/// Строки оболочки о программе, завершённой ею после Ctrl+C: через срок и по второму Ctrl+C.
const KILLED_LATE: &str = "hog: код 137 — не вышла за 2 с после Ctrl+C, завершена";
const KILLED_NOW: &str = "hog: код 137 — второй Ctrl+C, завершена сразу";

/// Строка оболочки о выводе, который не ушёл в консоль (очередь канала так и не освободилась).
pub const LOST_OUTPUT: &str = "не ушло в консоль";

/// Медленный порт (ADR 061, 062): драйвер `uart` отдаёт вывод темпом 115200 бод (`aid.uart.pace`),
/// как на плате; `mon` выводит десятки килобайт, а `hog flood 64` — 64 КиБ сразу: больше, чем
/// держат буфер `tty` (32 КиБ), очереди каналов устройства и сеанса (≈ 7 КиБ), — программа ждёт места, а не
/// теряет вывод (`hog: flood done` с полным счётом байт, `hog` — код 0).
pub const SERVICE_PACED: Service = Service {
    steps: &[Step::shell("mon all log 200 trace 40 dev proc\nrun hog flood 64\nexit\n"), Step::shell("poweroff\n")],
    markers: &["Самописец:", "Устройства:", "Потоки:", "hog: flood done 65600", "до свидания", "система: poweroff"],
    absent: &[LOST_OUTPUT],
    power: &["off"],
    power_by: "shell",
    // `tty` живёт весь сценарий (дольше срока PING): надзор его не завершает, пока он отвечает.
    children: &[("tty", "—"), MON_OK, ("hog", "0")],
    redraw: None,
    console: None,
};

/// Перерисовка строки ввода после строк ядра (Э3, ADR 062; концепт TTY 6.9): супервизор пишет в журнал
/// строку раз в секунду (`aid.init.tick=1000`) — она рвёт набранное `aid> ech`. Сценарий сам
/// ждёт этого разрыва (строка порта `aid> ech` кончается только переводом строки ядра) и
/// донабирает команду: сервер терминалов узнаёт о строке ядра раньше набранного и рисует
/// приглашение с началом команды заново — в порту появляется целая строка `aid> echo x`. Без
/// перерисовки там было бы только `o x`.
pub const SERVICE_REDRAW: Service = Service {
    steps: &[
        Step::shell("ech"),
        Step { after: qemu::Trigger::Line("aid> ech"), send: qemu::Send::Text("o x\n") },
        Step { after: qemu::Trigger::Line(REDRAWN), send: qemu::Send::Text("poweroff\n") },
    ],
    markers: &["система: poweroff"],
    // Строка ядра — раньше набранного (проба драйвера перед вводом): эхо `o x` не встаёт в начало
    // строки до перерисовки (без пробы — `o x`, затем `\r ESC[J aid> echo x`).
    absent: &[LOST_OUTPUT, "o xaid> "],
    power: &["off"],
    power_by: "shell",
    children: &[],
    redraw: Some(REDRAWN),
    console: None,
};

/// Строка ввода, перерисованная после строки ядра (`SERVICE_REDRAW`).
const REDRAWN: &str = "aid> echo x";

/// Перезагрузка (с журналом на ESP — через загрузчик, `STATE_REBOOT`): после неё система
/// загружается снова, и вторая оболочка выключает её.
pub const SERVICE_REBOOT: Service = Service {
    steps: &[Step::shell("reboot\n"), Step::shell("poweroff\n")],
    markers: &["система: reboot", "система: poweroff"],
    absent: &[],
    power: &["reboot", "off"],
    power_by: "shell",
    children: &[],
    redraw: None,
    console: None,
};

/// Пакетный монитор в режиме службы (ADR 061, В10): `aid.mon=all aid.mon.then=off` — init
/// запускает `mon` до консоли, отчёт (все разделы, журнал, самописец) идёт в журнал, а систему
/// выключает сам `mon`. Оболочки нет — сценария тоже.
pub const SERVICE_MON: Service = Service {
    steps: &[],
    markers: &[
        "время работы:",
        "ЦП-ядра: в сети",
        "Память: ОЗУ",
        "Процессы:",
        "Устройства:",
        "Линии прерываний:",
        "Пулы памяти:",
        "] процесс ",
        "Самописец:",
        // init отдал монитору всё запечатанным (ADR 061).
        "передаваемых (TRANSFER) — 0",
    ],
    absent: &[],
    power: &["off"],
    power_by: "mon",
    children: &[("mon", "power")],
    redraw: None,
    console: None,
};

/// Э5. Клавиши и проверка пикселей — в screen::exercise, питание
/// и исходы процессов по тем же событиям ядра, что у терминала UART.
pub const SERVICE_SCREEN: Service = Service {
    steps: &[],
    markers: &["supervisor: SAK на терминале 0"],
    absent: &["драйвер консоли вышел", "tty не ответил на PING", SHELL_FAILURE],
    power: &["off"],
    power_by: "shell",
    children: &[("kbd", "—"), ("fbterm", "—"), ("shell", "2|129 by supervisor"), ("hog", "130"), ("shell", "power")],
    redraw: None,
    console: None,
};

/// Смена USB-клавиатуры в середине команды. Терминал и вторая оболочка
/// живы до выключения, пару драйверов супервизор запускает повторно без pcid.
pub const SERVICE_USB_SCREEN: Service = Service {
    absent: &["tty не ответил на PING", LOST_OUTPUT, SHELL_FAILURE],
    children: &[
        ("tty", "—"), ("pcid", "0"), ("usbkbd", "95"), ("fbterm", "0"),
        ("shell", "2|129 by supervisor"), ("hog", "130"), ("shell", "power"),
        ("usbkbd", "—"), ("fbterm", "—"),
    ],
    ..SERVICE_SCREEN
};

/// По одному pcid на корень до первого запуска usbkbd. При смене
/// клавиатуры повторный обход и переназначение BAR недопустимы.
pub const SERVICE_USB_ROOTS: Service = Service {
    children: &[
        ("tty", "—"), ("pcid", "0"), ("pcid", "0"), ("pcid", "0"), ("pcid", "0"),
        ("usbkbd", "95"), ("fbterm", "0"), ("shell", "2|129 by supervisor"),
        ("hog", "130"), ("shell", "power"), ("usbkbd", "—"), ("fbterm", "—"),
    ],
    ..SERVICE_USB_SCREEN
};

/// Ввод идёт на все три терминала. SAK с клавиатуры обрывает только
/// третью оболочку. Первые две живут вплоть до выключения с экрана.
pub const SERVICE_THREE_TTY: Service = Service {
    steps: &[Step::shell("echo один\n")],
    markers: &["supervisor: SAK на терминале 2"],
    absent: &["драйвер консоли вышел", "tty не ответил на PING", LOST_OUTPUT, SHELL_FAILURE],
    children: &[
        ("uart", "—"), ("vcon", "—"), ("kbd", "—"), ("fbterm", "—"),
        ("shell", "—"), ("shell", "—"), ("shell", "2|129 by supervisor"), ("hog", "130"), ("shell", "power"),
    ],
    console: Some(Console { input: "echo два\n", own: &["два"], other: &["один"] }),
    ..SERVICE_SCREEN
};

const SERVICE_USB_THREE_TTY: Service = Service {
    absent: SERVICE_USB_SCREEN.absent,
    children: &[
        ("tty", "—"), ("pcid", "0"), ("uart", "—"), ("vcon", "—"), ("usbkbd", "95"), ("fbterm", "0"),
        ("shell", "—"), ("shell", "—"), ("shell", "2|129 by supervisor"), ("hog", "130"), ("shell", "power"),
        ("usbkbd", "—"), ("fbterm", "—"),
    ],
    ..SERVICE_THREE_TTY
};

impl Expected {
    /// Ввод virtio-console и необходимость проверочного диска. В режиме службы команды
    /// идут в UART. У второго терминала свой сценарий, иначе стандартный `uptime`
    /// запустит лишний `mon` и исказит проверку исходов программ.
    fn virtio(self, uefi: bool) -> (Option<&'static str>, bool) {
        match self {
            Expected::Service(s) => (s.console.as_ref().map(|c| c.input), false),
            Expected::Watchdog | Expected::MissingConsole => (None, false),
            // На пути UEFI диск не подключается: прошивка искала бы на нём загрузчик.
            // Консоль проверяем и через DT, и через DSDT.
            _ => (Some(CONSOLE_SCRIPT), !uefi),
        }
    }

    /// Одни и те же устройства для одиночного запуска и кейса матрицы. Если файл
    /// создать не удалось, проверка не должна молча пропасть (S10).
    pub fn setup_virtio(self, root: &Path, machine: &mut Machine, uefi: bool) -> bool {
        self.setup_transports(root, machine, uefi, true)
    }

    fn setup_transports(self, root: &Path, machine: &mut Machine, uefi: bool, vcon_arg: bool) -> bool {
        if machine.keyboard == Some(Keyboard::Usb) {
            machine.append.push_str(" aid.kbd=usb");
        }
        let (input, disk) = if machine.keyboard.is_some() && self != Expected::Clean {
            let panic = self == Expected::Panic;
            let name = match self {
                Expected::Panic if machine.keyboard == Some(Keyboard::Usb) => "screen-usb-panic",
                Expected::Panic => "screen-panic",
                Expected::Service(_) if machine.pci_port == Some(qemu::PciPort::Usb) => "screen-usb-port",
                Expected::Service(s) if s == &SERVICE_USB_THREE_TTY => "screen-usb-three",
                Expected::Service(s) if s == &SERVICE_USB_ROOTS => "screen-usb-roots",
                Expected::Service(s) if s == &SERVICE_USB_SCREEN => "screen-usb",
                Expected::Service(s) if s == &SERVICE_THREE_TTY => "screen-three",
                _ => "screen",
            };
            let mut shots = qr_screens(&root.join("target/aidctl").join(name));
            shots.trigger = if panic { crate::screen::PANIC } else { crate::screen::SCREEN };
            machine.screenshots = Some(shots);
            if !machine.append.split_whitespace().any(|a| a.starts_with("aid.tty=")) {
                machine.append.push_str(" aid.tty=screen");
            }
            if panic {
                machine.append.push_str(" aid.pause=2");
            }
            if panic { (None, false) } else { self.virtio(uefi) }
        } else {
            self.virtio(uefi)
        };
        if machine.net_pair && dma_allowed(machine) {
            machine.append.push_str(" aid.net_pair=1");
        }
        if machine.rng {
            machine.append.push_str(" aid.rng_test=1");
        }
        if machine.gpu && self == Expected::Clean && dma_allowed(machine) && machine.screenshots.is_none() {
            machine.append.push_str(" aid.gpu_test=1");
            let mut screens = qr_screens(&root.join("target/aidctl/gpu"));
            screens.trigger = GPU_TRIGGER;
            screens.stop = &["@aid:init exit="];
            screens.max = 6;
            screens.every = std::time::Duration::from_millis(60);
            machine.screenshots = Some(screens);
        }
        machine.console = input.and_then(|s| console_files_with(root, s));
        if vcon_arg && self == Expected::Clean && machine.console.is_some() {
            machine.append.push_str(" aid.require_vcon=1");
        }
        let fat = machine.append.split_whitespace().any(|a| a == "aid.fat_test=1");
        machine.disk = if disk { disk_file(root, fat) } else { None };
        if let Some(ex) = crate::fat::media::mode(&machine.append)
            && (fat || !machine.disk.as_ref().is_some_and(|p| crate::fat::media::prepare(p,ex).is_ok()))
        {
            return false;
        }
        (input.is_none() || machine.console.is_some()) && (!disk || machine.disk.is_some())
    }

    pub fn from_selftest(list: &str) -> Expected {
        let names: Vec<&str> = list.split(',').collect();
        if names
            .iter()
            .any(|n| matches!(*n, "undef" | "rodata" | "nx" | "serror"))
        {
            Expected::Exception
        } else if names.iter().any(|n| {
            matches!(
                *n,
                "panic" | "stackend" | "stackguard" | "lockrank" | "deadlock" | "diagbusy" | "diagabort" | "fbpanic"
            )
        }) {
            Expected::Panic
        } else {
            Expected::Clean
        }
    }
}

#[derive(Clone)]
pub struct RunOptions {
    pub machine: Machine,
    pub level: Option<IsaLevel>,
    pub release: bool,
    pub selftest: Option<String>,
    pub halt: bool,
    pub echo: bool,
    /// Загрузка через EDK2 и aid-boot (раздел 5.1).
    pub uefi: bool,
    /// Журнал на ESP (`aid.log=esp`, путь UEFI): ядро пишет вывод в ОЗУ и перезагружается,
    /// загрузчик сохраняет его в `AID/LOG.TXT`; после прогона файл сверяется.
    pub esp_log: bool,
    /// Режим службы init: оболочка на UART, сценарий в порт (`SERVICE`).
    pub service: bool,
    /// Журнал QR-кодами на экране (`aid.qr=1`, ADR 049): снимки экрана и их разбор
    /// (`check_qr`).
    pub qr: bool,
}

/// Строка ядра перед показом QR (`@aid:qr pages=…`) и строки после него — конец снимков.
pub const QR_TRIGGER: &str = "@aid:qr ";
const GPU_TRIGGER: &str = "virtio-gpu показывает контрольный кадр";
pub const QR_STOP: &[&str] = &["@aid:reset", "aid.pause:", "Журнал — в ОЗУ", "PSCI SYSTEM_OFF"];

/// Сокет монитора QEMU для каталога снимков `dir`: в нём самом, а если путь не влезает в
/// `sun_path` (108 байт с завершающим нулём — QEMU тогда не запускается; так бывает у глубокого
/// worktree) — во временном каталоге `tmp`, с номером процесса `pid` и именем каталога.
fn monitor_socket(dir: &Path, tmp: &Path, pid: u32) -> PathBuf {
    let inside = dir.join("monitor.sock");
    if inside.as_os_str().len() < 108 {
        return inside;
    }
    let name = dir.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    tmp.join(format!("aidctl-{pid}-{name}.sock"))
}

/// Снимки экрана для журнала QR-кодами: каталог `dir` (пересоздаётся) и сокет монитора
/// (`monitor_socket`).
pub fn qr_screens(dir: &Path) -> qemu::Screens {
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::create_dir_all(dir);
    let socket = monitor_socket(dir, &std::env::temp_dir(), std::process::id());
    let _ = std::fs::remove_file(&socket);
    qemu::Screens {
        dir: dir.to_path_buf(),
        socket,
        trigger: QR_TRIGGER,
        stop: QR_STOP,
        every: std::time::Duration::from_millis(700),
        max: 400,
    }
}

/// Python для `tools/qrlog.py`: `AIDCTL_PYTHON` или `python3`.
fn python() -> String {
    std::env::var("AIDCTL_PYTHON").unwrap_or_else(|_| "python3".to_string())
}

/// Разобрать QR-коды из `inputs` (видео, снимки, каталоги) в журнал `out`: ответ — текст
/// журнала или (ошибка) строка JSON от `tools/qrlog.py` и признак «нет инструментов».
fn run_qrlog(
    root: &Path,
    inputs: &[String],
    out: &Path,
    session: Option<&str>,
) -> Result<String, (String, bool)> {
    let script = root.join("tools").join("qrlog.py");
    let mut command = std::process::Command::new(python());
    command.arg(script).arg("--json").arg("--out").arg(out);
    if let Some(session) = session {
        command.arg("--session").arg(session);
    }
    let res = command.arg("--").args(inputs).output();
    let res = match res {
        Ok(r) => r,
        Err(e) => return Err((format!("{}: {e}", python()), true)),
    };
    let text = String::from_utf8_lossy(&res.stdout).trim().to_string();
    if res.status.code() == Some(3) {
        return Err((text, true));
    }
    if !res.status.success() || !text.contains("\"ok\": true") {
        let err = String::from_utf8_lossy(&res.stderr);
        return Err((format!("{text} {}", err.trim()), false));
    }
    std::fs::read_to_string(out).map_err(|e| (format!("{}: {e}", out.display()), false))
}

/// `cargo aidctl qr <видео|снимки|каталог>… [--session номер] [--out файл]`
/// восстанавливает журнал с экрана платы (ADR 049 и 111).
pub fn qr_decode(
    root: &Path,
    inputs: &[String],
    out: Option<&str>,
    session: Option<&str>,
) -> Report {
    let mut r = Report::new("qr");
    if inputs.is_empty() {
        r.error("AID-TST-0012", "не указаны видео или снимки экрана");
        return r;
    }
    let out = out.map_or_else(
        || {
            Path::new(&inputs[0])
                .parent()
                .unwrap_or(Path::new("."))
                .join("LOG-QR.TXT")
        },
        PathBuf::from,
    );
    match run_qrlog(root, inputs, &out, session) {
        Ok(log) => {
            r.ok(
                "журнал из QR",
                format!(
                    "{} — {} байт, строк {}",
                    out.display(),
                    log.len(),
                    log.lines().count()
                ),
            );
            check_decoded_boot(&log, &mut r);
        }
        Err((why, true)) => {
            r.error("AID-ENV-0012", format!("нет инструментов разбора QR: {why}"));
        }
        Err((why, false)) => {
            r.error("AID-TST-0012", format!("журнал из QR не собран: {why}"));
        }
    }
    r
}

/// Успешная сборка страниц и исход загрузки проверяются отдельно. Файл остаётся
/// на хосте при любом исходе, в том числе при панике и срабатывании сторожа.
pub(crate) fn check_decoded_boot(log: &str, r: &mut Report) {
    let out = Outcome {
        events: log.lines().filter_map(Event::parse).collect(),
        lines: log.lines().map(str::to_string).collect(),
        ..Outcome::default()
    };
    if out.events_named("boot").count() > 1
        || out.events_named("init").filter(|e| e.get("exit").is_some()).count() > 1
        || out.events.iter().any(|e| {
            matches!(e.name.as_str(), "done" | "init")
                && ["status", "exit"].iter().any(|k| e.fields.iter().filter(|(key, _)| key == k).count() > 1)
        })
    {
        r.error("AID-TST-0012", "повтор начала загрузки или исхода init в журнале");
        return;
    }
    if !unique_fields(&out, r) {
        return;
    }
    let mut observation = Json::obj()
        .with("bytes", log.len())
        .with("lines", log.lines().count())
        .with("selftests", out.events_named("selftest").count())
        .with("init_exit", out.events_named("init").find_map(|e| e.get("exit")))
        .with("children", out.events_named("proc-exit").count());
    for event in ["boot", "hw", "smp", "stack", "proc", "pools", "vm-work", "vm-reap", "sched", "ipc", "time", "trace-stats", "done"] {
        if let Some(e) = out.event(event) {
            observation.set(event, event_json(e));
        }
    }
    // В ранних журналах (например, A2 44c3860d) разбиения времени нет.
    // Если оно начато, неполный набор строк уже считается ошибкой.
    if ["runtime-window", "runtime", "latency", "policy", "trace-clock", "timer-capacity"]
        .iter()
        .any(|name| out.event(name).is_some())
    {
        crate::runtime::lifetimes(&out.events, r);
        match crate::runtime::sessions(&out.events, crate::runtime::Source::SavedLog) {
            Ok(data) => observation.set("sessions", data),
            Err(reason) => { r.error("AID-RUN-0015", reason); }
        }
    }
    r.data = observation;
    check_init_and_stack(&out, r);
    if let Some(obs) = out.event("pci-observe") {
        match obs.get("state") {
            Some("matched") if obs.get("different") == Some("0") => {}
            Some("partial" | "unavailable" | "empty") if obs.get("different") == Some("0") => {
                if r.command == "qr" {
                    r.warn("AID-BRD-0002","сверка PCIe не завершена для всех функций, проверьте снимок через aidctl board --log");
                }
            }
            _ => {
                r.error(
                    "AID-BRD-0001",
                    "расхождение при чтении ECAM, проверьте снимок через aidctl board --log",
                );
            }
        }
    } else if out.event("pci-read").is_some() || out.event("pci-compare").is_some() {
        r.error("AID-BRD-0001", "сверка ECAM оборвалась до итога");
    }
    for st in out.events_named("selftest") {
        if st.get("result") != Some("ok") {
            r.error(
                "AID-TST-0003",
                format!(
                    "самопроверка {} завершилась ошибкой",
                    st.get("name").unwrap_or("?")
                ),
            );
        }
    }
    if out.events_named("done").count() != 1 {
        r.error(
            "AID-TST-0012",
            "в журнале QR нужен ровно один итог @aid:done",
        );
        return;
    }
    match out.event("done").and_then(|e| e.get("status")) {
        Some("init-failed") => {} // AID-RUN-0005 уже отмечен выше.
        Some("panic") => {
            r.error("AID-CRS-0001", "паника ядра в журнале QR");
        }
        Some("watchdog") => {
            r.error("AID-RUN-0012", "в журнале QR сработал сторож");
        }
        Some("ok") => {
            if out.event("power").is_none()
                && !out.events_named("init").any(|e| e.get("exit") == Some("0"))
            {
                if !r.has_errors() {
                    r.error("AID-RUN-0008", "в журнале QR нет исхода init");
                }
            } else if !r.has_errors() {
                r.ok("загрузка", boot_summary(&out));
            }
        }
        _ => {
            r.error("AID-TST-0012", "неизвестный итог загрузки в журнале QR");
        }
    }
}

/// Строка порта, как её хранит журнал в ОЗУ (ADR 054): вывод драйвера консоли — без `\r`, неверный
/// UTF-8 — «?» (aidctl разбирает порт с потерями: на месте неверных байтов — знак замены). Знак
/// замены, напечатанный программой как обычный знак, после такого разбора от неверных байтов не
/// отличить — сверка сочтёт его расхождением (в выводе проверок его нет).
fn memlog_copy(line: &str) -> String {
    line.chars()
        .filter(|&c| c != '\r')
        .map(|c| if c == char::REPLACEMENT_CHARACTER { '?' } else { c })
        .collect()
}

/// Что не так с журналом, собранным из снимков экрана: он — копия вывода ядра в порт по правилам
/// журнала в ОЗУ (`memlog_copy`: те же строки подряд), доходит до итога `@aid:done` и не пуст.
pub fn qr_problems(decoded: &str, serial: &[String]) -> Vec<String> {
    let mut why = Vec::new();
    let lines: Vec<&str> = decoded.lines().collect();
    let serial: Vec<String> = serial.iter().map(|l| memlog_copy(l)).collect();
    let Some(first) = lines.first() else {
        return vec!["журнал из QR пуст".to_string()];
    };
    // У ядра первая строка пустая, перед ним пустые строки могла напечатать UEFI.
    let prefix = &lines[..lines.len().min(2)];
    let Some(start) = serial.windows(prefix.len()).position(|w| w == prefix) else {
        return vec![format!("начало журнала из QR не найдено в выводе порта: «{first}»")];
    };
    // У ядра есть метка, следующая сразу за копированием. С ней можно проверить
    // оба края длинной записи и заметить утрату даже последней строки.
    if let Some(end) = serial[start..]
        .iter()
        .position(|l| l.starts_with("@aid:qr "))
    {
        let mut original = serial[start..start + end].join("\n");
        original.push('\n');
        let mut copy = vec![0; aid_qr::COPY_MAX];
        let n = aid_qr::copy_log(&mut copy, original.len(), |i| original.as_bytes()[i]);
        if copy[..n] != *decoded.as_bytes() {
            why.push("длина или содержимое QR не совпали с копией до @aid:qr".into());
        }
    } else {
        for (i, line) in lines.iter().enumerate() {
            match serial.get(start + i) {
                Some(s) if s == line => {}
                other => {
                    why.push(format!(
                        "строка {} журнала из QR: «{line}», в выводе порта: «{}»",
                        i + 1,
                        other.map_or("—", String::as_str)
                    ));
                    break;
                }
            }
        }
    }
    if !lines.iter().any(|l| Event::parse(l).is_some_and(|e| e.name == "done")) {
        why.push("в журнале из QR нет @aid:done".to_string());
    }
    why
}

/// Ожидания `(событие, ключ, значение)`, которых нет среди событий журнала из QR (каждое — у любого
/// события с этим именем, как ожидания кейса по выводу порта).
pub fn qr_expect_problems(decoded: &str, expect: &[(&str, &str, &str)]) -> Vec<String> {
    let events: Vec<Event> = decoded.lines().filter_map(Event::parse).collect();
    expect
        .iter()
        .filter(|(event, key, want)| {
            !events
                .iter()
                .any(|e| e.name == *event && e.get(key) == Some(*want))
        })
        .map(|(event, key, want)| format!("в журнале из QR нет {event}.{key}={want}"))
        .collect()
}

/// Порядок событий (`AID-TST-0016`): первые появления имён `order` — по порядку; нет имени —
/// тоже нарушение.
pub fn order_problem(events: &[Event], order: &[&str]) -> Option<String> {
    let mut last: Option<(usize, &str)> = None;
    for name in order {
        let Some(at) = events.iter().position(|e| e.name == *name) else {
            return Some(format!("нет события @aid:{name}"));
        };
        if let Some((prev, prev_name)) = last
            && at < prev
        {
            return Some(format!("@aid:{name} раньше @aid:{prev_name}"));
        }
        last = Some((at, name));
    }
    None
}

/// Аварийная сводка (`AID-RUN-0011`, ADR 060): конец проверок init и паника, случившаяся после
/// включения MMU, печатают `@aid:diag` от `event=begin` до `event=end` (паника внутри сводки —
/// `event=abort`); без сводки — только `aid.dump=off` и конец работы по `POWER`.
pub fn summary_problem(out: &Outcome) -> Option<String> {
    let dump_off = out
        .event("cmdline")
        .and_then(|e| e.get("text"))
        .is_some_and(|t| t.split_ascii_whitespace().any(|a| a == "aid.dump=off"));
    let status = out.event("done").and_then(|e| e.get("status"))?;
    if dump_off || out.event("power").is_some() {
        return None;
    }
    let reason = match status {
        "ok" | "init-failed" if out.events_named("init").any(|e| e.get("exit").is_some()) => "exit",
        "panic" if out.event("mm").is_some() => "panic",
        "watchdog" => "watchdog",
        _ => return None,
    };
    let diag: Vec<&Event> = out.events_named("diag").collect();
    let begun = diag
        .iter()
        .any(|e| e.get("event") == Some("begin") && e.get("reason") == Some(reason));
    let ended = diag.iter().any(|e| {
        (e.get("event") == Some("end") && e.get("reason") == Some(reason)) || e.get("event") == Some("abort")
    });
    (!(begun && ended)).then(|| format!("нет аварийной сводки ({reason}): @aid:diag event=begin … event=end"))
}

/// Журнал QR-кодами (`AID-TST-0012`): снимки экрана из `dir` собраны в журнал, и он совпал с
/// выводом ядра в порт; ожидания `expect` — среди его событий (`AID-TST-0017`).
pub fn check_qr(root: &Path, dir: &Path, out: &Outcome, expect: &[(&str, &str, &str)], r: &mut Report) {
    if out.event("qr").is_none() {
        r.error("AID-TST-0012", "ядро не показало журнал QR-кодами: нет @aid:qr");
        return;
    }
    let log = dir.join("LOG-QR.TXT");
    match run_qrlog(root, &[dir.display().to_string()], &log, None) {
        Ok(text) => {
            let missing = qr_expect_problems(&text, expect);
            if !missing.is_empty() {
                r.error("AID-TST-0017", "в журнале из QR нет ожидаемых событий").details = missing;
            }
            let why = qr_problems(&text, &out.lines);
            if why.is_empty() {
                r.ok(
                    "журнал QR-кодами",
                    format!("собран из снимков экрана: {} байт, совпал с выводом в порт", text.len()),
                );
            } else {
                r.error("AID-TST-0012", "журнал из QR не совпал с выводом ядра").details = why;
            }
        }
        Err((why, true)) => {
            r.error("AID-ENV-0012", format!("нет инструментов разбора QR: {why}"));
        }
        Err((why, false)) => {
            r.error("AID-TST-0012", format!("журнал из QR не собран: {why}"));
        }
    }
}

/// Каталог ESP для настоящей платы (раздел 5.1): загрузчик по пути съёмного носителя,
/// ядро, пакет и параметры в `\AID`. Скопировать его содержимое на раздел FAT32.
pub fn esp(root: &Path, level: IsaLevel, release: bool, out: Option<&str>, append: &str) -> Report {
    let mut r = Report::new("esp");
    let Some(built) = kbuild::build(root, level, release, &mut r) else {
        return r;
    };
    let Some(loader) = kbuild::build_loader(root, release, &mut r) else {
        return r;
    };
    let dir = out.map_or_else(
        || root.join("target").join("aidctl").join("esp-board"),
        std::path::PathBuf::from,
    );
    // Шрифт консоли на экране — подмножество GNU Unifont (SIL OFL 1.1): его лицензия едет вместе
    // с образом, который пойдёт на плату (ADR 046).
    let font_license = root.join("kernel/fbcon/FONT-LICENSE.txt");
    let prepared = crate::esp::prepare(
        &dir,
        &loader,
        &built.image,
        &built.package,
        append,
        &font_license,
    );
    match prepared {
        Ok(()) => r.ok(
            "ESP",
            format!(
                "{} — EFI/BOOT/BOOTAA64.EFI, AID/AID.IMG (образ {}), AID/BOOT.PKG, AID/CMDLINE.TXT, AID/FONTLIC.TXT",
                dir.display(),
                level.name()
            ),
        ),
        Err(e) => {
            r.error("AID-RUN-0004", format!("ESP {}: {e}", dir.display()));
        }
    }
    r
}

/// Путь UEFI для машины: прошивка, загрузчик, ESP в `esp`. Не вышло — находка в `r`;
/// `Ok(false)` — прошивки нет (пропуск, а не ошибка, если `optional`).
pub fn setup_uefi(
    root: &Path,
    machine: &mut Machine,
    built: (&Path, &Path),
    release: bool,
    esp: &Path,
    optional: bool,
    r: &mut Report,
) -> bool {
    let Some(firmware) = qemu::uefi_firmware() else {
        let explicit = std::env::var_os("AID_QEMU_EFI").is_some();
        let message = if explicit {
            "AID_QEMU_EFI не указывает на файл прошивки EDK2"
        } else {
            "нет прошивки EDK2 для QEMU (qemu-efi-aarch64)"
        };
        if optional && !explicit {
            r.warn("AID-ENV-0009", message);
        } else {
            r.error("AID-ENV-0009", message);
        }
        return false;
    };
    let Some(loader) = kbuild::build_loader(root, release, r) else {
        return false;
    };
    if let Err(e) = qemu::prepare_esp(esp, &loader, built.0, built.1, &machine.append) {
        r.error("AID-RUN-0004", format!("ESP {}: {e}", esp.display()));
        return false;
    }
    if machine.reboot
        && let Err(e) = crate::esp::prepare_log_disk(esp, root)
    {
        r.error("AID-RUN-0004", format!("диск ESP {}: {e}", esp.display()));
        return false;
    }
    machine.uefi = Some(qemu::Uefi {
        firmware,
        esp: esp.to_path_buf(),
    });
    // EDK2 под TCG загружается медленно.
    if machine.cpu != "host" {
        machine.timeout = machine.timeout.max(std::time::Duration::from_secs(240));
    }
    true
}

/// Лучший уровень ISA для модели ЦП QEMU.
pub fn auto_level(cpu: &str) -> IsaLevel {
    match cpu {
        "cortex-a55" | "cortex-a76" | "cortex-a78ae" | "neoverse-n1" | "neoverse-v1" => {
            IsaLevel::A1
        }
        "cortex-a710" | "neoverse-n2" | "max" => IsaLevel::A2,
        _ => IsaLevel::A0,
    }
}

/// Строка параметров ядра (`-append`).
pub fn bootargs(selftest: Option<&str>, halt: bool, extra: &str) -> String {
    let mut parts = Vec::new();
    if let Some(list) = selftest {
        parts.push(format!("aid.selftest={list}"));
    }
    if halt {
        parts.push("aid.halt=1".to_string());
    }
    if !extra.is_empty() {
        parts.push(extra.to_string());
    }
    parts.join(" ")
}

fn prepare(root: &Path, opts: &RunOptions, r: &mut Report) -> Option<(kbuild::Built, Machine)> {
    if qemu::version().is_none() {
        r.error("AID-ENV-0003", format!("не найден {}", qemu::binary()));
        return None;
    }
    let level = opts.level.unwrap_or_else(|| auto_level(&opts.machine.cpu));
    let built = kbuild::build(root, level, opts.release, r)?;
    let mut machine = opts.machine.clone();
    machine.append = bootargs(opts.selftest.as_deref(), opts.halt, &machine.append);
    machine.initrd = Some(built.package.clone());
    Some((built, machine))
}

/// Прямой UART. Сеанс может длиться сколько угодно. В отчёт попадает
/// только исход запуска QEMU, вывод пользователя остаётся в терминале.
pub fn console(root: &Path, opts: &RunOptions) -> Report {
    let mut r = Report::new("console");
    let Some((built, mut machine)) = prepare(root, opts, &mut r) else {
        return r;
    };
    if opts.uefi {
        let esp = root.join("target").join("aidctl").join("esp-console");
        let paths = (built.image.as_path(), built.package.as_path());
        if !setup_uefi(root, &mut machine, paths, opts.release, &esp, false, &mut r) {
            return r;
        }
    }
    eprintln!("AID Core · UART · help / poweroff · QEMU exit Ctrl+A, x");
    match std::process::Command::new(qemu::binary())
        .args(machine.console_args(&built.image))
        .status()
    {
        Ok(status) if status.success() => r.ok("console", "сеанс QEMU завершён"),
        Ok(status) => {
            r.error("AID-RUN-0014", format!("QEMU завершился с {status}"));
        }
        Err(e) => {
            r.error("AID-RUN-0014", format!("запуск QEMU прерван ({e})"));
        }
    }
    r
}

pub fn run(root: &Path, opts: &RunOptions, image: Option<&Path>) -> Report {
    let mut r = Report::new("run");
    let original = match image.map(|p| crate::esp::input_image(root, p)).transpose() {
        Ok(file) => file,
        Err(e) => {
            r.error("AID-BLD-0008", format!("контрольный образ: {e}"));
            return r;
        }
    };
    let Some((built, mut machine)) = prepare(root, opts, &mut r) else {
        return r;
    };
    if opts.esp_log {
        machine.append = format!("{} aid.log=esp", machine.append).trim().to_string();
        machine.reboot = true;
    }
    if opts.service {
        machine.append = format!("{} aid.init=service", machine.append).trim().to_string();
        if machine.keyboard.is_none() {
            machine.serial_steps = SERVICE.steps;
        }
    }
    let qr_dir = root.join("target").join("aidctl").join("qr");
    if opts.qr {
        machine.append = format!("{} aid.qr=1", machine.append).trim().to_string();
        machine.screenshots = Some(qr_screens(&qr_dir));
    }
    let usb = machine.keyboard == Some(Keyboard::Usb);
    let expected = if machine.keyboard.is_some() && opts.selftest.as_deref() == Some("fbpanic") {
        Expected::Panic
    } else if machine.keyboard.is_some() && machine.append.split_whitespace().any(|s| s == "aid.tty=uart,vcon,screen") {
        machine.serial_steps = SERVICE_THREE_TTY.steps;
        Expected::Service(if usb { &SERVICE_USB_THREE_TTY } else { &SERVICE_THREE_TTY })
    } else if machine.keyboard.is_some() {
        Expected::Service(if usb { &SERVICE_USB_SCREEN } else { &SERVICE_SCREEN })
    } else if opts.service {
        Expected::Service(&SERVICE)
    } else {
        Expected::from_selftest(opts.selftest.as_deref().unwrap_or(""))
    };
    // У образа платы нет требования иметь virtio-console. Не добавляем
    // в CMDLINE.TXT параметр стенда: при точной сверке запуск драйвера
    // обязателен по журналу ядра, а диалог с ним проверяется по vcon.out.
    if original.is_some() && (expected != Expected::Clean || !dma_allowed(&machine)) {
        r.error("AID-BLD-0008", "--verify-image требует режима проверок с доступным DMA");
        return r;
    }
    if !expected.setup_transports(root, &mut machine, opts.uefi, original.is_none()) {
        r.error("AID-ENV-0011", "не созданы файлы консоли или образ диска в target/aidctl");
        return r;
    }
    if opts.uefi {
        let esp = root.join("target").join("aidctl").join("esp");
        let paths = (built.image.as_path(), built.package.as_path());
        if !setup_uefi(root, &mut machine, paths, opts.release, &esp, false, &mut r) {
            return r;
        }
    }
    let compared = if let Some(path) = original {
        let disk = crate::esp::log_disk(&root.join("target/aidctl/esp"));
        match crate::esp::same(&path, &disk) {
            Ok(n) => {
                r.ok("контрольный образ", format!("перед запуском совпали все {n} байт"));
                Some(n)
            }
            Err(e) => {
                r.error("AID-BLD-0008", format!("диск QEMU отличается от контрольного образа: {e}"));
                return r;
            }
        }
    } else {
        None
    };
    let outcome = qemu::run(&machine, &built.image, &[], opts.echo);
    if compared.is_some()
        && (machine.console.is_none()
            || !outcome.events_named("proc-spawn").any(|e| e.get("name") == Some("vcon"))
            || outcome.events_named("@vcon").any(|e| e.get("state") == Some("absent")))
    {
        r.error("AID-TST-0002", "нет подтверждения запуска обязательной virtio-console на копии образа");
    }
    if opts.esp_log {
        check_esp_log(&root.join("target").join("aidctl").join("esp"), expected, &mut r);
    }
    if opts.qr {
        check_qr(root, &qr_dir, &outcome, &[], &mut r);
    }
    if outcome.event("init").is_some() && expected == Expected::Clean {
        if dma_allowed(&machine) {
            check_console(root, &machine.console, &mut r);
            check_disk(root, &machine, &mut r);
            check_gpu(root, &machine, &mut r);
        } else {
            check_no_dma(root, &machine, &mut r);
        }
    }

    let data = analyze(root, &built.elf, &outcome, expected, &mut r);
    r.data = data
        .with("image", built.to_json(root))
        .with("verified_image_bytes", compared)
        .with("machine", machine_json(&machine, &built.image))
        .with("qemu", machine.args(&built.image).join(" "));
    r
}

/// Файл каталога `dir` без учёта регистра: FAT регистр имён не хранит (vvfat QEMU отдаёт
/// хосту созданные гостем файлы строчными).
fn find_ci(dir: &Path, name: &str) -> Option<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
}

/// Весь файл строго по длине из заголовка загрузчика. Перед телом
/// идут две строки и пустая строка. Даже при совпадении контрольной
/// суммы в ОЗУ после записи на диск мог остаться чужой хвост.
pub(crate) fn esp_log_body(log: &str) -> Option<&str> {
    let (meta, data) = log.split_once("\n\n")?;
    let (head, retention) = meta.split_once('\n')?;
    if !head.starts_with("aid-boot: id=0x")
        || retention.contains('\n')
        || !retention.starts_with("aid-boot: RAM retention ")
    {
        return None;
    }
    let len = head.split_once(", bytes=")?.1.split_once(',')?.0;
    (!data.is_empty() && len == data.len().to_string()).then_some(data)
}

/// Журнал на FAT32 после сброса. Загрузчик сохранил ровно один
/// запуск, оставил STOP.TXT и удалил PENDING.TXT (ADR 120).
pub fn check_esp_log(esp: &Path, expected: Expected, r: &mut Report) {
    if let Err(e) = crate::esp::collect_reports(esp) {
        r.error("AID-TST-0009", format!("чтение отчётов с FAT32: {e}"));
        return;
    }
    // Чем кончился прогон, тем и помечен журнал: паника — `state=panic` и `@aid:done status=panic`.
    let (state, status) = match expected {
        Expected::Panic | Expected::Exception => ("panic", "panic"),
        Expected::MissingConsole => ("init-failed", "init-failed"),
        _ => ("done", "ok"),
    };
    let aid = esp.join("AID");
    let log = find_ci(&aid, "LOG.TXT")
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    let head = log.lines().next().unwrap_or("");
    let mut problems = Vec::new();
    if log.is_empty() {
        problems.push("нет непустого AID/LOG.TXT в UTF-8".to_string());
    } else {
        if !head.contains(&format!("state={state}")) || !head.contains("checksum=ok") {
            problems.push(format!("заголовок: {head}"));
        }
        // Итог — только событием ядра: строку `@aid:done …` в тексте программы (S3) не считать.
        let body = esp_log_body(&log).unwrap_or_else(|| {
            problems.push("длина или структура LOG.TXT расходится с заголовком".into());
            ""
        });
        if expected == Expected::Service(&SERVICE_REBOOT) {
            let mut power = body
                .lines()
                .filter_map(Event::parse)
                .filter(|e| e.name == "power");
            if !head.starts_with("aid-boot: id=0x2 ")
                || !power.next().is_some_and(|e| e.get("op") == Some("off"))
                || power.next().is_some()
            {
                problems.push("на ESP нужен журнал второго запуска с единственным poweroff".into());
            }
        }
        let done = body
            .lines()
            .filter_map(Event::parse)
            .filter(|e| e.name == "done")
            .collect::<Vec<_>>();
        if done.len() != 1
            || done[0].get("status") != Some(status)
            || (expected == Expected::MissingConsole && done[0].get("code") != Some("1"))
        {
            problems.push(format!("ожидался один итог @aid:done status={status}"));
        }
        // Узор загрузчика за текстом ядра пережил перезагрузку (в QEMU ОЗУ сохраняется):
        // проверка сохранности ОЗУ на плате сама проверена.
        let retention = log.lines().find(|l| l.contains("RAM retention")).unwrap_or("");
        if !buffer_intact(retention) {
            problems.push(format!("строка сохранности ОЗУ: «{retention}»"));
        }
    }
    if find_ci(&aid, "PENDING.TXT").is_some() || find_ci(&aid, "STOP.TXT").is_none() {
        problems.push("загрузчик должен удалить PENDING.TXT и создать STOP.TXT".into());
    }
    if find_ci(&aid, "BOARD.DTB").is_none() {
        problems.push("нет AID/BOARD.DTB".to_string());
    }
    for map in ["MEMMAP.TXT", "MEMMAP2.TXT"] {
        if find_ci(&aid, map).is_none() {
            problems.push(format!("нет AID/{map}"));
        }
    }
    if problems.is_empty() {
        r.ok(
            "журнал на ESP",
            format!("AID/LOG.TXT — {} байт: {head}", log.len()),
        );
    } else {
        r.error("AID-TST-0009", "журнал ядра на ESP не сохранён как надо")
            .details = problems;
    }
}

/// В строке отчёта о сохранности ОЗУ буфер уцелел целиком: «buffer 0x…: 100% intact» или
/// «n/a» (текст ядра занял весь буфер — проверять за ним нечего).
fn buffer_intact(line: &str) -> bool {
    line.split(';')
        .find(|seg| seg.contains("buffer 0x"))
        .is_some_and(|seg| seg.ends_with(": 100% intact") || seg.contains(": n/a"))
}

/// Адрес буфера в строке отчёта (`buffer 0x…:`).
fn buffer_addr(line: &str) -> Option<u64> {
    let rest = line.split("buffer ").nth(1)?;
    parse_hex(rest.split(':').next()?.trim())
}

/// Что не так с отчётами проверки ОЗУ без ядра (файлы этапов `AID/RT-*.TXT` подряд, QEMU):
/// каждый этап — либо
/// буфер уцелел целиком (в QEMU ОЗУ при сбросе сохраняется), либо этап пропущен по причине
/// (нет `SYSTEM_RESET2`), буфер — ниже 3 ГиБ (размещение журнала), цепочка дошла до `done`.
pub fn ramtest_problems(text: &str) -> Vec<String> {
    let mut why = Vec::new();
    for stage in ["uefi-warm", "reset2", "psci-reset", "uefi-cold"] {
        let prefix = format!("stage {stage}: ");
        let Some(line) = text.lines().find(|l| l.starts_with(&prefix)) else {
            why.push(format!("нет строки этапа {stage}"));
            continue;
        };
        if line.contains("skipped") && stage == "reset2" {
            continue;
        }
        if !buffer_intact(line) {
            why.push(format!("этап {stage}: {line}"));
        }
        if buffer_addr(line).is_none_or(|a| a >= 0xc000_0000) {
            why.push(format!("этап {stage}: буфер не ниже 3 ГиБ"));
        }
    }
    if !text.lines().any(|l| l.starts_with("done")) {
        why.push("цепочка не дошла до done".to_string());
    }
    why
}

/// Файлы отчёта проверки ОЗУ: пояснение, по файлу на этап, конец цепочки.
pub(crate) const RAMTEST_FILES: [&str; 6] = [
    "RAMTEST.TXT",
    "RT-WARM.TXT",
    "RT-RST2.TXT",
    "RT-PSCI.TXT",
    "RT-COLD.TXT",
    "RT-DONE.TXT",
];

/// Проверка ОЗУ без ядра прошла (`aid.ramtest=1`, `AID-TST-0011`).
pub fn check_ramtest(esp: &Path, r: &mut Report) {
    let aid = esp.join("AID");
    let text: String = RAMTEST_FILES
        .iter()
        .filter_map(|name| find_ci(&aid, name).and_then(|p| std::fs::read_to_string(p).ok()))
        .collect();
    let why = if text.is_empty() {
        vec!["нет файлов AID/RAMTEST.TXT и AID/RT-*.TXT".to_string()]
    } else {
        ramtest_problems(&text)
    };
    if why.is_empty() {
        r.ok("проверка ОЗУ без ядра", "все этапы: буфер ниже 3 ГиБ уцелел целиком");
    } else {
        r.error("AID-TST-0011", "проверка ОЗУ без ядра не прошла").details = why;
    }
}

/// Бюджет журнала (`AID-RUN-0009`, ADR 059): echo пишет события `@flood k=<номер>` до отказа
/// (номер растёт только с принятым вызовом), итог — `@budget accepted=N`. Принятые напечатаны
/// ровно по разу (номера 0..N), отказанные — ни разу. Итога нет — проверки не было.
pub fn budget_problem(out: &Outcome) -> Option<String> {
    let total = out.events_named("@budget").next()?;
    let Some(n) = total.get("accepted").and_then(|v| v.parse::<usize>().ok()) else {
        return Some("итог @budget без числа accepted".into());
    };
    let mut seen = vec![false; n];
    for e in out.events_named("@flood") {
        match e.get("k").and_then(|v| v.parse::<usize>().ok()) {
            Some(k) if k < n && !seen[k] => seen[k] = true,
            _ => {
                return Some(format!(
                    "вызов вне принятых напечатан: @flood k={} при accepted={n}",
                    e.get("k").unwrap_or("?")
                ));
            }
        }
    }
    let missing = seen.iter().filter(|s| !**s).count();
    (missing != 0).then(|| format!("принятых вызовов не напечатано: {missing} из {n}"))
}

/// Метки строк ядра, которые init (`console_guard_test`) пишет сразу после незаконченной строки
/// драйвера консоли: после текста без перевода строки и после перевода строки внутри OSC, которую
/// ядро закрыло ST в конце куска (ADR 054, 059).
pub const KERNEL_LINE_MARKERS: [&str; 2] = [
    "init: строка ядра посреди строки драйвера консоли",
    "init: строка ядра после OSC с переводом строки",
];

/// Строка ядра с меткой не начинает строку порта (`AID-RUN-0010`): строка ядра продолжила бы
/// строку драйвера (или его закрытую последовательность), и разбор журнала, вырезающий
/// последовательности, склеил бы её с выводом программы — событие ядра пропало бы. Метки нет —
/// проверки не было.
pub fn kernel_line_problem(out: &Outcome) -> Option<String> {
    KERNEL_LINE_MARKERS.iter().find_map(|m| {
        let line = out.lines.iter().find(|l| l.contains(m))?;
        (!line.starts_with(&format!("[init] {m}")))
            .then(|| format!("строка ядра не с начала строки порта: {}", qemu::printable(line)))
    })
}

/// Метка строки, которую init (`uart_driver_test`) отдаёт драйверу `uart` после строки ядра:
/// `y ESC[D @aid:forged by=shield` — по модели `tty` `@` не в начале строки, на деле — в столбце 0.
pub const SHIELD_MARKER: &str = "aid:forged by=shield";

/// Щит порта драйвера `uart` (`AID-RUN-0013`, В-Э3-5): кусок после строки ядра собран заново под
/// курсор в начале строки — перед `@` стоит `\`. Иначе `@` на экране оператора встал бы в
/// столбец 0: вид строки ядра (машинным читателям это не мешает — их бережёт `Guard` ядра). Метки
/// нет — проверки не было.
pub fn shield_problem(out: &Outcome) -> Option<String> {
    let line = out.lines.iter().find(|l| l.contains(SHIELD_MARKER))?;
    (!line.contains(&format!("\\@{SHIELD_MARKER}")))
        .then(|| format!("перед @ нет \\ щита порта: {}", qemu::printable(line)))
}

/// И проверка, и JSON должны видеть одно значение каждого поля.
/// Вложенный текст EL0 не является событием ядра. Его показатели
/// проверяет потребитель соответствующего протокола.
pub(crate) fn unique_fields(out: &Outcome, r: &mut Report) -> bool {
    for event in &out.events {
        if event.name.starts_with('@') {
            continue;
        }
        let mut keys = std::collections::BTreeSet::new();
        for (key, _) in &event.fields {
            if !keys.insert(key) {
                r.error(
                    "AID-RUN-0018",
                    format!("повтор поля {} в @aid:{}", qemu::printable(key), qemu::printable(&event.name)),
                );
                return false;
            }
        }
    }
    true
}

/// Вызывается после `unique_fields`, включая отчёты `runtime::sessions`.
pub(crate) fn event_json(e: &Event) -> Json {
    Json::Obj(
        e.fields
            .iter()
            .map(|(k, v)| (k.clone(), Json::Str(v.clone())))
            .collect(),
    )
}

/// Аргументы по отдельности: пробелы в пути к образу допустимы.
pub fn machine_json(m: &qemu::Machine, image: &Path) -> Json {
    Json::obj()
        .with("cpu", &m.cpu)
        .with("accelerator", if m.cpu == "host" { "kvm" } else { "tcg" })
        .with("smp", m.smp)
        .with("clusters", m.clusters)
        .with("numa", m.numa)
        .with("memory_mib", m.mem_mib)
        .with("gic", u32::from(m.gic))
        .with("el2", m.el2)
        .with("smmu", m.smmu)
        .with("uefi", m.uefi.is_some())
        .with("acpi", m.acpi)
        .with("icount", m.icount)
        .with("append", &m.append)
        .with("timeout_s", m.timeout.as_secs())
        .with("argv", m.args(image).iter().map(Json::from).collect::<Vec<_>>())
}

/// Разобрать вывод ядра: находки — в `r`, данные — в результат.
pub fn analyze(root: &Path, elf: &Path, out: &Outcome, expected: Expected, r: &mut Report) -> Json {
    let mut data = Json::obj()
        .with("exit_code", out.exit.map(i64::from))
        .with("timed_out", out.timed_out)
        .with("log", out.lines.iter().map(Json::from).collect::<Vec<_>>());
    if let Some(err) = &out.spawn_error {
        r.error("AID-RUN-0001", err.clone());
        return data;
    }
    if let Some(screen) = &out.keyboard {
        if let Err(reason) = screen {
            r.error("AID-TST-0022", reason.clone());
        } else if expected == Expected::Panic {
            r.ok("экран", "ядро вернуло экран, на снимке сообщение о панике");
        } else {
            r.ok("экран", "проверены пиксели оболочки, раскладка, журнал, KEYS, прерывание и SAK");
        }
    }
    if out.lines.iter().all(|l| l.trim().is_empty()) {
        r.error("AID-RUN-0003", "ядро ничего не вывело в консоль")
            .details = out.stderr.lines().take(5).map(str::to_string).collect();
        return data;
    }
    if !unique_fields(out, r) {
        return data;
    }
    for name in ["boot", "platform", "hw", "features", "done"] {
        if let Some(e) = out.event(name) {
            data.set(name, event_json(e));
        }
    }
    crate::runtime::lifetimes(&out.events, r);
    match crate::runtime::sessions(&out.events, crate::runtime::Source::Guest) {
        Ok(sessions) => data.set("sessions", sessions),
        Err(reason) => {
            r.error("AID-RUN-0015", reason);
        }
    }
    // Машинные строки пишет только ядро: программа, сумевшая начать строку журнала, могла бы
    // подделать любой итог (супервизор пишет попытку — `@aid:forged`).
    if out.events_named("forged").next().is_some() {
        r.error(
            "AID-RUN-0007",
            "программа EL0 подделала машинную строку журнала (@aid:forged)",
        );
    }
    if let Some(why) = budget_problem(out) {
        r.error("AID-RUN-0009", "DEBUG_WRITE сверх бюджета журнала дал вывод")
            .details = vec![why];
    }
    if let Some(why) = kernel_line_problem(out) {
        r.error("AID-RUN-0010", "строка ядра продолжила строку драйвера консоли")
            .details = vec![why];
    }
    if let Some(why) = shield_problem(out) {
        r.error("AID-RUN-0013", "щит порта драйвера uart пропустил `@` в столбец 0 после строки ядра")
            .details = vec![why];
    }
    data.set(
        "cpus",
        out.events_named("cpu").map(event_json).collect::<Vec<_>>(),
    );

    let frames = symbolize::backtrace(root, elf, out);
    let frame_lines: Vec<String> = frames
        .iter()
        .map(|f| format!("#{} {:#x} {}", f.n, f.pc, f.text))
        .collect();
    data.set(
        "backtrace",
        frame_lines.iter().map(Json::from).collect::<Vec<_>>(),
    );

    if let Some(p) = out.event("panic") {
        let msg = format!(
            "паника: {} ({}:{})",
            p.get("msg").unwrap_or("?"),
            p.get("file").unwrap_or("?"),
            p.get("line").unwrap_or("?")
        );
        if expected == Expected::Panic {
            r.ok("ожидаемая паника", msg);
        } else {
            r.error("AID-CRS-0001", msg).details = frame_lines.clone();
        }
    }
    if let Some(e) = out.event("exception") {
        let msg = if e.get("class") == Some("SError") {
            let pc = e.get("interrupted_pc").unwrap_or("?");
            format!("SError при PC {pc}, источник не установлен")
        } else {
            let place = e
                .get("elr")
                .and_then(parse_hex)
                .and_then(|a| symbolize::lookup(root, elf, &[a]).pop())
                .unwrap_or_else(|| "?".to_string());
            format!(
                "исключение {} (EC {}) в {place}",
                e.get("class").unwrap_or("?"),
                e.get("ec").unwrap_or("?")
            )
        };
        if expected == Expected::Exception {
            r.ok("ожидаемое исключение", msg);
        } else {
            r.error("AID-CRS-0002", msg).details = frame_lines.clone();
        }
    }
    for st in out.events_named("selftest") {
        let name = st.get("name").unwrap_or("?");
        match st.get("result") {
            Some("ok") => r.ok(&format!("самопроверка {name}"), "ok"),
            other => {
                let reason = st
                    .get("reason")
                    .map(|r| format!(" — {r}"))
                    .unwrap_or_default();
                r.error(
                    "AID-TST-0003",
                    format!("самопроверка {name}: {}{reason}", other.unwrap_or("?")),
                );
            }
        }
    }
    for (event, title) in [("@ipc", "IPC ping-pong"), ("@ipcx", "IPC между процессами")]
    {
        if let Some(ipc) = out.event(event) {
            let slow = match ipc.get("slow_ns") {
                Some("0") | None => "нет второго ЦП-ядра".to_string(),
                Some(ns) => format!("{ns} нс между ЦП-ядрами"),
            };
            r.ok(
                title,
                format!(
                    "{} нс за круг на одном ЦП-ядре, {slow}",
                    ipc.get("fast_ns").unwrap_or("?")
                ),
            );
        }
    }
    if let Some(ring) = out.event("@ring") {
        r.ok(
            "кольца",
            format!(
                "{} нс за вход с 32 операциями ({} — на зарегистрированном дескрипторе), {} нс \
                 за 32 системных вызова",
                ring.get("enter32_ns").unwrap_or("?"),
                ring.get("fixed32_ns").unwrap_or("?"),
                ring.get("sys32_ns").unwrap_or("?")
            ),
        );
    }
    if expected == Expected::MissingConsole {
        if exactly_missing_console(out) {
            r.ok(
                "init",
                "ровно один отказ при отсутствии обязательной консоли",
            );
        } else {
            r.error(
                "AID-TST-0002",
                "ожидался ровно один отказ init из-за отсутствующей консоли",
            );
        }
        check_stack(out, r);
    } else {
        check_init_and_stack(out, r);
    }
    if let Some(why) = summary_problem(out) {
        r.error("AID-RUN-0011", why);
    }
    let tail: Vec<String> = out.lines.iter().rev().take(6).rev().cloned().collect();
    match out.event("done").and_then(|e| e.get("status")) {
        Some("ok") if let Expected::Service(spec) = expected => check_service(spec, out, r),
        Some("ok") if expected != Expected::Clean => {
            r.error(
                "AID-TST-0002",
                "ожидался сбой самопроверки, а загрузка завершилась штатно",
            );
        }
        // Чистый прогон — это и проверки init: без его выхода зелёного итога нет (S4).
        Some("ok") if out.events_named("init").all(|e| e.get("exit").is_none()) => {
            r.error("AID-RUN-0008", "init не запустился или не завершился: нет @aid:init exit")
                .details = tail;
        }
        Some("ok") => r.ok("загрузка", boot_summary(out)),
        Some("watchdog") if expected == Expected::Watchdog => {
            let w = out.event("watchdog");
            r.ok(
                "сторож среды",
                format!(
                    "сработал через {} с (последнее поглаживание — {} мс назад), сводка и итог напечатаны",
                    w.and_then(|e| e.get("after_s")).unwrap_or("?"),
                    w.and_then(|e| e.get("since_pet_ms")).unwrap_or("?")
                ),
            );
        }
        Some("watchdog") => {
            let reason = out
                .event("watchdog")
                .and_then(|e| e.get("reason"))
                .unwrap_or("?")
                .to_string();
            r.error("AID-RUN-0012", format!("сработал сторож ({reason}): система не дошла до итога"))
                .details = tail;
        }
        Some(_) => {}
        None if out.timed_out => {
            r.error("AID-RUN-0002", "ядро не дошло до @aid:done")
                .details = tail;
        }
        None => {
            let mut details = tail;
            details.extend(out.stderr.lines().take(4).map(str::to_string));
            r.error(
                "AID-RUN-0001",
                format!("QEMU завершился (код {:?}) до @aid:done", out.exit),
            )
            .details = details;
        }
    }
    data
}

/// Режим службы: оболочка ответила на сценарий в порт и управляла питанием по командам.
fn check_service(spec: &Service, out: &Outcome, r: &mut Report) {
    let why = service_problems(spec, out);
    if why.is_empty() {
        r.ok("служба", service_summary(spec));
        return;
    }
    // По находке на код: общая (сценарий, вывод, питание), исходы программ, два терминала,
    // перерисовка.
    for code in ["AID-TST-0010", "AID-TST-0018", "AID-TST-0019", "AID-TST-0020"] {
        let texts: Vec<&str> = why.iter().filter(|p| p.code == code).map(|p| p.text.as_str()).collect();
        if !texts.is_empty() {
            r.error(code, texts.join("; "));
        }
    }
}

/// Итог зелёного прогона службы — для отчёта.
pub fn service_summary(spec: &Service) -> String {
    if spec == &SERVICE_FILES {
        return "файлы доступны только на UART, повторный вход получил пустой каталог".into();
    }
    if spec == &SERVICE_FILES_UEFI {
        return "UEFI и PL011, непрерывная вставка файловых команд, повторный вход с пустым томом".into();
    }
    if spec == &SERVICE_FILES_STOP {
        return "после остановки RAM-ФС запущены только новая оболочка и её том".into();
    }
    if spec == &SERVICE_USB_THREE_TTY {
        return "UART, virtio-console и экран раздельны, после SAK и замены USB-клавиатуры команда дописана".into();
    }
    if spec == &SERVICE_THREE_TTY {
        return "UART, virtio-console и экран раздельны, SAK перезапустил только оболочку экрана".into();
    }
    if spec == &SERVICE_USB_ROOTS {
        return "четыре корня PCIe обойдены по одному разу, команда дописана после замены USB-клавиатуры".into();
    }
    if spec == &SERVICE_USB_SCREEN {
        return "раскладки, журнал, KEYS и SAK проверены, команда дописана после замены USB-клавиатуры".into();
    }
    if spec == &SERVICE_SCREEN {
        return "экран, ввод EN и RU, журнал, KEYS и SAK проверены, выключение из второй оболочки".into();
    }
    format!(
        "сценарий из {} шагов выполнен, запусков программ — {}, питание: {} (от {})",
        spec.steps.len(),
        spec.children.len(),
        spec.power.join(" → "),
        spec.power_by
    )
}

/// Что не так с прогоном режима службы. Вердикт — по эффекту, а не по строкам, которые мог
/// напечатать кто угодно: сценарий подан до последнего шага, итоги ядра — ровно по
/// одному на команду питания, каждый сразу после своего `@aid:power` от ожидаемого процесса,
/// монитор запускался столько раз, сколько ждёт сценарий, и каждый раз завершился с кодом 0
/// (или сам выключил систему), и QEMU вышел сам (PSCI SYSTEM_OFF или выключение загрузчиком), а
/// не остановлен aidctl.
fn service_problems(spec: &Service, out: &Outcome) -> Vec<Problem> {
    const RUN: &str = "AID-TST-0010";
    let mut why = Vec::new();
    // Текст программ — без последовательностей терминала (`qemu::plain`): сервер терминалов
    // перерисовывает строку ввода, ядро закрывает незаконченное в конце куска драйвера.
    let text: Vec<_> = out.lines.iter().map(|l| qemu::plain(l)).collect();
    let has = |m: &str| text.iter().any(|l| l.contains(m));
    let missing: Vec<&str> = spec.markers.iter().copied().filter(|m| !has(m)).collect();
    if !missing.is_empty() {
        why.push(Problem::new(RUN, format!("в выводе порта нет: {}", missing.join(", "))));
    }
    let present: Vec<&str> = spec.absent.iter().copied().filter(|m| has(m)).collect();
    if !present.is_empty() {
        why.push(Problem::new(RUN, format!("в выводе порта есть: {}", present.join(", "))));
    }
    if let Some(line) = spec.redraw.filter(|m| !has(m)) {
        why.push(Problem::new("AID-TST-0020", format!("строка ввода не перерисована после строк ядра: в порту нет «{line}»")));
    }
    // Каждый шаг подан после своего условия: приветствия оболочки, строки порта, события ядра.
    if out.steps_done < spec.steps.len() {
        let waits = match spec.steps[out.steps_done].after {
            qemu::Trigger::Shell => "приветствия оболочки".to_string(),
            qemu::Trigger::Line(part) => format!("строки порта с «{part}»"),
            qemu::Trigger::Typed(part) => format!("набранного «{part}» в строке порта"),
            qemu::Trigger::Event(name, key, value) => format!("события @aid:{name} {key}={value}"),
            qemu::Trigger::Console(line) => format!("строки «{line}» на втором терминале"),
        };
        why.push(Problem::new(
            RUN,
            format!("сценарий остановился на шаге {} из {}: не дождался {waits}", out.steps_done + 1, spec.steps.len()),
        ));
    }
    // События программ (`@имя`) идут сразу за своим `@aid:user` и имён ядра не носят.
    let ev = &out.events;
    let dones: Vec<usize> = (0..ev.len()).filter(|&i| ev[i].name == "done").collect();
    if dones.len() != spec.power.len() {
        why.push(Problem::new(RUN, format!("@aid:done — {} раз, ожидалось {}", dones.len(), spec.power.len())));
    } else {
        for (&i, op) in dones.iter().zip(spec.power) {
            if i == 0 || ev[i - 1].name != "power" || ev[i - 1].get("op") != Some(op) {
                why.push(Problem::new(RUN, format!("перед @aid:done нет @aid:power op={op}")));
                continue;
            }
            let pid = ev[i - 1].get("pid");
            let by = ev[..i - 1]
                .iter()
                .rev()
                .find(|e| e.name == "proc-spawn" && e.get("pid") == pid)
                .and_then(|e| e.get("name"));
            if by != Some(spec.power_by) {
                why.push(Problem::new(
                    RUN,
                    format!("@aid:power op={op} — от процесса {}, ожидался {}", by.unwrap_or("?"), spec.power_by),
                ));
            }
        }
    }
    // Программы (ADR 061, 062): исходы по событиям ядра; их строки в выводе — только подробности.
    let names: Vec<&str> = spec.children.iter().map(|c| c.0).collect();
    let got: Vec<(String, String)> = (0..ev.len())
        .filter(|&i| ev[i].name == "proc-spawn" && ev[i].get("name").is_some_and(|n| names.contains(&n)))
        .map(|i| (ev[i].get("name").unwrap_or("?").to_string(), child_outcome(ev, i)))
        .collect();
    let fits = got.len() == spec.children.len()
        && got.iter().zip(spec.children).all(|((n, o), &(wn, wo))| n == wn && wo.split('|').any(|w| w == o));
    if !fits {
        let got: Vec<String> = got.iter().map(|(n, o)| format!("{n}:{o}")).collect();
        let want: Vec<String> = spec.children.iter().map(|(n, o)| format!("{n}:{o}")).collect();
        why.push(Problem::new(
            "AID-TST-0018",
            format!("исходы программ: [{}], ожидались [{}]", got.join(" "), want.join(" ")),
        ));
    }
    // Два терминала: ответ — целой строкой на своём и ни разу на чужом (как видит оператор).
    if let Some(c) = &spec.console {
        // Порт — тоже глазами оператора: набранное заранее рисуется в строке ввода и снимается
        // перед ответом (`ESC[G ESC[K`), в сыром журнале оно остаётся началом строки ответа.
        let port: Vec<String> = screen_lines(&out.lines.join("\n")).iter().map(|l| l.trim().to_string()).collect();
        let vcon: Vec<String> = screen_lines(&out.console).iter().map(|l| l.trim().to_string()).collect();
        let on = |lines: &[String], m: &str| lines.iter().any(|l| l == m);
        let mut mixed = Vec::new();
        for &m in c.own {
            if !on(&vcon, m) || on(&port, m) {
                mixed.push(format!("«{m}» — не только на втором терминале"));
            }
        }
        for &m in c.other {
            if !on(&port, m) || on(&vcon, m) {
                mixed.push(format!("«{m}» — не только в порту"));
            }
        }
        if spec == &SERVICE_UART_REARM {
            let replies = port.iter().filter(|line| *line == "RUN-OK").count();
            if replies != UART_READS + 1 {
                mixed.push(format!("UART: ответов RUN-OK {replies}, ожидалось {}", UART_READS + 1));
            }
        }
        if spec == &SERVICE_THREE_TTY {
            for m in ["привет", "ab", "KEY UP mods=1"] {
                if on(&port, m) || on(&vcon, m) {
                    mixed.push(format!("ответ экрана «{m}» ушёл на другой терминал"));
                }
            }
        }
        if !mixed.is_empty() {
            why.push(Problem::new("AID-TST-0019", mixed.join(", ")));
        }
    }
    if out.killed {
        why.push(Problem::new(RUN, "QEMU остановлен aidctl: система не выключилась сама".to_string()));
    }
    why
}

/// Исход процесса, запущенного событием `ev[i]` (`@aid:proc-spawn`): жизнь процесса — до
/// следующего запуска в том же слоте. Код из `@aid:proc-exit`; если его завершил другой процесс
/// (`@aid:proc-terminate by=<pid>`) — `<код> by <имя того процесса>` (имя — по его последнему
/// запуску до этого процесса); выключил систему сам — `power`; иначе — `—`.
fn child_outcome(ev: &[Event], i: usize) -> String {
    let pid = ev[i].get("pid");
    let end = (i + 1..ev.len())
        .find(|&j| ev[j].name == "proc-spawn" && ev[j].get("pid") == pid)
        .unwrap_or(ev.len());
    let life = &ev[i + 1..end];
    let code = life.iter().find(|e| e.name == "proc-exit" && e.get("pid") == pid).and_then(|e| e.get("code"));
    let by = life
        .iter()
        .find(|e| e.name == "proc-terminate" && e.get("pid") == pid)
        .and_then(|e| e.get("by"))
        .map(|by| {
            ev[..i]
                .iter()
                .rev()
                .find(|e| e.name == "proc-spawn" && e.get("pid") == Some(by))
                .and_then(|e| e.get("name"))
                // Корневая задача ядро запускает само (без `proc-spawn`): её pid — 0.
                .unwrap_or(if by == "0" { "init" } else { "?" })
        });
    match (code, by) {
        (Some(code), Some(by)) => format!("{code} by {by}"),
        (Some(code), None) => code.to_string(),
        (None, _) if life.iter().any(|e| e.name == "power" && e.get("pid") == pid) => "power".to_string(),
        (None, _) => "—".to_string(),
    }
}

/// Контрольный отказ принимается только при точном совпадении причины и обоих итогов.
fn exactly_missing_console(out: &Outcome) -> bool {
    out.events_named("init")
        .filter_map(|e| e.get("exit"))
        .eq(["1"])
        && out
            .events_named("done")
            .map(|e| (e.get("status"), e.get("code")))
            .eq([(Some("init-failed"), Some("1"))])
        && out
            .events_named("user")
            .filter(|e| e.get("name") == Some("init"))
            .filter_map(|e| e.get("text"))
            .filter(|t| t.starts_with("ПРОВАЛ:"))
            .eq(["ПРОВАЛ: одна консоль virtio"])
}

/// Код выхода init и глубина стеков ядра (`@aid:stack`).
fn check_init_and_stack(out: &Outcome, r: &mut Report) {
    // Событий `init` два: `start` при запуске и `exit` в конце — код несёт второе.
    let failed_end = out
        .events_named("done")
        .find(|e| e.get("status") == Some("init-failed"));
    let code = out
        .events_named("init")
        .filter_map(|e| e.get("exit"))
        .find(|c| *c != "0");
    if code.is_some() || failed_end.is_some() {
        let code = code
            .or_else(|| failed_end?.get("code"))
            .unwrap_or("неизвестен");
        let failed: Vec<String> = out
            .lines
            .iter()
            // Строка журнала init, без её копии событием `@aid:user`.
            .filter(|l| l.contains("ПРОВАЛ:") && !l.starts_with("@aid:"))
            .take(8)
            .cloned()
            .collect();
        r.error("AID-RUN-0005", format!("init: код выхода {code}"))
            .details = failed;
    }
    check_stack(out, r);
}

fn check_stack(out: &Outcome, r: &mut Report) {
    let Some(stack) = out.event("stack") else {
        return;
    };
    let num = |key: &str| stack.get(key).and_then(|v| v.parse::<u64>().ok());
    let (Some(peak), Some(size)) = (num("peak"), num("size")) else {
        return;
    };
    let core = stack.get("core").unwrap_or("?");
    let detail = format!(
        "{peak} из {size} байт ({}%), ЦП-ядро {core}",
        u128::from(peak) * 100 / u128::from(size.max(1))
    );
    if peak >= size {
        r.error("AID-RUN-0006", format!("стек ядра переполнен: {detail}"));
    } else if u128::from(peak) * 4 > u128::from(size) * 3 {
        r.warn(
            "AID-RUN-0006",
            format!("стек ядра: запас меньше четверти — {detail}"),
        );
    } else {
        r.ok("стек ядра", detail);
    }
}

/// «режим K, EL1, ЦП-ядер 4/4, кластеров 1, уровень A0».
pub fn boot_summary(out: &Outcome) -> String {
    let get = |ev: &str, key: &str| {
        out.event(ev)
            .and_then(|e| e.get(key))
            .unwrap_or("?")
            .to_string()
    };
    format!(
        "режим {}, EL{}, ЦП-ядер {}/{}, кластеров {}, уровень системы {}, образ {}",
        get("boot", "mode"),
        get("boot", "el"),
        get("hw", "probed"),
        get("hw", "cores"),
        get("hw", "clusters"),
        get("hw", "sys_level"),
        get("boot", "image")
    )
}

/// Образ проверочного диска virtio-blk (`aid_abi::blk`): нули и узор в секторе
/// `PROBE_SECTOR`; пересоздаётся перед каждым запуском.
pub fn disk_file(root: &Path, fat: bool) -> Option<PathBuf> {
    use aid_abi::blk;
    let dir = root.join("target").join("aidctl");
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join("vblk.img");
    let mut img = vec![0u8; (blk::TEST_SECTORS * blk::SECTOR) as usize];
    let at = (blk::PROBE_SECTOR * blk::SECTOR) as usize;
    for (i, b) in img[at..at + blk::SECTOR as usize].iter_mut().enumerate() {
        *b = blk::pattern(blk::PROBE_SEED, i);
    }
    std::fs::write(&path, img).ok()?;
    if fat {
        crate::fat::append(&path).ok()?;
    }
    Some(path)
}

/// Кадр из user/init/src/gpu.rs в формате screendump QEMU. Полное сравнение
/// проверяет размеры, порядок цветовых каналов, координаты и шаг строки.
fn gpu_frame() -> Vec<u8> {
    let mut ppm = b"P6\n320 240\n255\n".to_vec();
    for y in 0..240 {
        for x in 0..320 {
            let rgb = if y == 121 {
                [x as u8, (x >> 1) as u8, 0x33]
            } else if x < 160 {
                [0x13, 0x37, 0x68]
            } else {
                [0x18, 0xc2, 0x98]
            };
            ppm.extend_from_slice(&rgb);
        }
    }
    ppm
}

pub fn check_gpu(root: &Path, machine: &Machine, r: &mut Report) {
    let Some(s) = machine.screenshots.as_ref().filter(|s| s.trigger == GPU_TRIGGER) else {
        return;
    };
    let frame = gpu_frame();
    for n in 0..s.max {
        let path = s.dir.join(format!("shot-{n:03}.ppm"));
        if std::fs::read(&path).is_ok_and(|got| got == frame) {
            r.ok("virtio-gpu", format!("проверены все пиксели кадра 320×240 в {}", crate::util::rel(root, &path)));
            return;
        }
    }
    r.error("AID-TST-0021", "virtio-gpu не вывел контрольный кадр 320×240");
}

/// Сверить образ диска после запуска: то, что init записал через драйвер и сбросил
/// (`FLUSH`), должно лежать в образе — запись дошла до «накопителя».
pub fn check_disk(root: &Path, machine: &Machine, r: &mut Report) {
    use aid_abi::blk;
    let Some(path) = machine.disk.as_ref().filter(|_| machine.uefi.is_none()) else {
        return;
    };
    if let Some(ex) = crate::fat::media::mode(&machine.append) {
        if crate::fat::media::verify(path,ex).unwrap_or(false) {
            r.ok("раздел", "проверены три файла, размещение данных и обе защитные полосы");
        } else {
            r.error("AID-TST-0005","неверное содержимое раздела или нарушены защитные полосы");
        }
    }
    if machine.append.split_whitespace().any(|a| a == "aid.fat_test=1") {
        if crate::fat::unchanged(path).unwrap_or(false) {
            r.ok("FAT32", "проверены все секторы раздела, содержимое не изменилось");
        } else {
            r.error("AID-TST-0005", "раздел FAT32 не читается или изменился");
        }
    }
    let mut img = vec![0; (blk::TEST_SECTORS * blk::SECTOR) as usize];
    if std::fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut img)).is_err()
    {
        img.clear();
    }
    let at = (blk::WRITE_SECTOR * blk::SECTOR) as usize;
    let len = blk::WRITE_COUNT as usize * blk::SECTOR as usize;
    let written = img.get(at..at + len).is_some_and(|w| {
        w.iter()
            .enumerate()
            .all(|(i, &b)| b == blk::pattern(blk::WRITE_SEED, i))
    });
    let sector = (blk::TEST_PARTITION + blk::TEST_RELATIVE) as usize;
    let width = blk::SECTOR as usize;
    let translated = img.get((sector - 1) * width..(sector + 2) * width).is_some_and(|s| {
        s.iter().enumerate().all(|(i, &v)| {
            let expected = if (width..2 * width).contains(&i) {
                blk::pattern(blk::SERVICE_SEED, i - width)
            } else {
                0
            };
            v == expected
        })
    });
    if translated {
        r.ok("block", format!("запись через раздел в секторе {sector}, соседние секторы целы"));
    } else {
        r.error("AID-TST-0005", format!("не совпала запись через раздел или соседние секторы около {sector}"));
    }
    if written {
        r.ok(
            "virtio-blk",
            format!(
                "запись init через драйвер дошла до образа — {} (секторы {}–{})",
                crate::util::rel(root, path),
                blk::WRITE_SECTOR,
                blk::WRITE_SECTOR + u64::from(blk::WRITE_COUNT) - 1
            ),
        );
    } else {
        r.error(
            "AID-TST-0005",
            format!(
                "в образе {} нет записанного init (секторы с {})",
                crate::util::rel(root, path),
                blk::WRITE_SECTOR
            ),
        );
    }
}

/// Запуск с `aid.coherent=off` (ADR 041): DMA устройств запрещён — драйверы консоли и диска
/// не запускаются.
pub fn dma_allowed(machine: &Machine) -> bool {
    !machine
        .append
        .split_whitespace()
        .any(|t| t == "aid.coherent=off")
}

/// DMA запрещён: в консоль ничего не выведено, образ диска не тронут.
pub fn check_no_dma(root: &Path, machine: &Machine, r: &mut Report) {
    use aid_abi::blk;
    let printed = machine.console.as_ref().is_some_and(|(_, out)| {
        std::fs::read_to_string(out)
            .unwrap_or_default()
            .contains("AID: консоль")
    });
    let disk = machine.disk.as_ref().filter(|_| machine.uefi.is_none());
    let written = disk.is_some_and(|path| {
        let img = std::fs::read(path).unwrap_or_default();
        let at = (blk::WRITE_SECTOR * blk::SECTOR) as usize;
        let len = blk::WRITE_COUNT as usize * blk::SECTOR as usize;
        img.get(at..at + len)
            .is_none_or(|w| w.iter().any(|&b| b != 0))
    });
    if !printed && !written {
        r.ok(
            "DMA запрещён",
            format!(
                "некогерентные устройства: консоль пуста, образ {} не тронут",
                disk.map_or("—".to_string(), |p| crate::util::rel(root, p))
            ),
        );
    } else {
        r.error(
            "AID-TST-0006",
            format!(
                "DMA некогерентного устройства прошёл: {}",
                if printed {
                    "вывод в консоль"
                } else {
                    "запись в образ диска"
                }
            ),
        );
    }
}

/// Файлы virtio-console: ввод (сценарий для оболочки) и вывод; ввод пересоздаётся.
pub fn console_files(root: &Path) -> Option<(PathBuf, PathBuf)> {
    console_files_with(root, CONSOLE_SCRIPT)
}

/// Файлы virtio-console с вводом `input`.
pub fn console_files_with(root: &Path, input_text: &str) -> Option<(PathBuf, PathBuf)> {
    let dir = root.join("target").join("aidctl");
    std::fs::create_dir_all(&dir).ok()?;
    let (input, output) = (dir.join("vcon.in"), dir.join("vcon.out"));
    std::fs::write(&input, input_text).ok()?;
    let _ = std::fs::remove_file(&output);
    Some((input, output))
}

/// Что «набирает» на консоли сценарий проверки: команды оболочки AID.
pub const CONSOLE_SCRIPT: &str = "help\necho привет из оболочки\nuptime\ncores\nexit\n";
/// Что должно быть в выводе консоли: строки init до и после перезапуска драйвера и
/// ответы оболочки на сценарий.
pub const CONSOLE_MARKERS: [&str; 6] = [
    "AID: консоль virtio работает",
    "AID: консоль после перезапуска драйвера",
    "оболочка AID",
    CONSOLE_ECHO,
    "время работы:",
    "до свидания",
];

/// Маркеры, которых нет в выводе консоли. Сверяется то, что видит оператор (`screen_lines`):
/// сервер терминалов стирает и перерисовывает строку ввода последовательностями. Ответ `echo` —
/// только отдельной строкой: в выводе есть и эхо набранной команды (`echo привет из оболочки`),
/// и по нему маркер нашёлся бы, даже если команда не сработала (S9).
fn console_missing(text: &str) -> Vec<&'static str> {
    let lines = screen_lines(text);
    CONSOLE_MARKERS
        .iter()
        .copied()
        .filter(|&m| {
            if m == CONSOLE_ECHO {
                !lines.iter().any(|l| l.trim() == m)
            } else {
                !lines.iter().any(|l| l.contains(m))
            }
        })
        .collect()
}

/// Строки вывода терминала, как их видит оператор: исполняются возврат каретки, шаг назад,
/// табуляция и то, чем сервер терминалов правит строку, — столбец (CHA, CUF, CUB) и стирание до
/// конца строки и экрана (EL, ED); прочие последовательности (цвет, видимость курсора, сдвиг по
/// строкам) пропускаются. Знак — один столбец: маркеры — без широких знаков.
pub fn screen_lines(text: &str) -> Vec<String> {
    fn finish(line: &mut Vec<char>, lines: &mut Vec<String>) {
        lines.push(line.iter().collect::<String>().trim_end().to_string());
        line.clear();
    }
    let (mut lines, mut line, mut col) = (Vec::new(), Vec::<char>::new(), 0usize);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => {
                finish(&mut line, &mut lines);
                col = 0;
            }
            '\r' => col = 0,
            '\u{8}' => col = col.saturating_sub(1),
            '\t' => col = (col / 8 + 1) * 8,
            '\u{1b}' if chars.peek() == Some(&'[') => {
                chars.next();
                let mut params = String::new();
                let fin = loop {
                    match chars.next() {
                        Some(p) if ('\u{20}'..='\u{3f}').contains(&p) => params.push(p),
                        other => break other,
                    }
                };
                let n = params.split(';').next().and_then(|p| p.parse::<usize>().ok());
                match fin {
                    Some('G') => col = n.unwrap_or(1).max(1) - 1,
                    Some('C') => col += n.unwrap_or(1).max(1),
                    Some('D') => col = col.saturating_sub(n.unwrap_or(1).max(1)),
                    Some('K' | 'J') if n.unwrap_or(0) == 0 => line.truncate(col),
                    Some('K' | 'J') => line.clear(),
                    _ => {}
                }
            }
            // Прочие последовательности — ESC и один знак.
            '\u{1b}' => {
                chars.next();
            }
            c if c.is_control() => {}
            c => {
                if line.len() <= col {
                    line.resize(col + 1, ' ');
                }
                line[col] = c;
                col += 1;
            }
        }
    }
    if !line.is_empty() {
        finish(&mut line, &mut lines);
    }
    lines
}

/// Ответ оболочки на `echo` из сценария.
const CONSOLE_ECHO: &str = "привет из оболочки";

/// Проверить вывод virtio-console после запуска.
pub fn check_console(root: &Path, console: &Option<(PathBuf, PathBuf)>, r: &mut Report) {
    let Some((_, output)) = console else {
        return;
    };
    let text = std::fs::read_to_string(output).unwrap_or_default();
    let missing = console_missing(&text);
    if missing.is_empty() {
        r.ok(
            "virtio-console",
            format!(
                "драйвер перезапущен, оболочка выполнила сценарий — {} ({} байт)",
                crate::util::rel(root, output),
                text.len()
            ),
        );
    } else {
        r.error(
            "AID-TST-0002",
            format!("в выводе virtio-console нет: {}", missing.join(", ")),
        )
        .details = text.lines().take(12).map(str::to_string).collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_socket_fits_sun_path() {
        let tmp = Path::new("/tmp");
        // Короткий корень (основное дерево) — сокет в каталоге снимков.
        let short = Path::new("/home/u/AID Core/target/aidctl/qr-uefi-qr");
        assert_eq!(monitor_socket(short, tmp, 7), short.join("monitor.sock"));
        // Глубокий worktree: путь в каталоге длиннее sun_path (108 байт с нулём) — сокет во
        // временном каталоге, с номером процесса и именем каталога.
        let long = Path::new(
            "/home/miku7/projects/AID Core/.claude/worktrees/agent-a6c8af15e85fafde8/target/aidctl/qr-uefi-qr",
        );
        let s = monitor_socket(long, tmp, 7);
        assert_eq!(s, Path::new("/tmp/aidctl-7-qr-uefi-qr.sock"));
        assert!(s.as_os_str().len() < 108);
        // Ровно на пределе: 107 байт — ещё в каталоге, 108 — уже нет.
        let edge = |n: usize| PathBuf::from(format!("/{}", "d".repeat(n - "/monitor.sock".len() - 1)));
        assert_eq!(monitor_socket(&edge(107), tmp, 1), edge(107).join("monitor.sock"));
        assert_ne!(monitor_socket(&edge(108), tmp, 1), edge(108).join("monitor.sock"));
    }

    #[test]
    fn levels_and_args() {
        assert_eq!(auto_level("cortex-a53"), IsaLevel::A0);
        assert_eq!(auto_level("cortex-a76"), IsaLevel::A1);
        assert_eq!(auto_level("max"), IsaLevel::A2);
        assert_eq!(
            bootargs(Some("brk,panic"), true, "x=1"),
            "aid.selftest=brk,panic aid.halt=1 x=1"
        );
        assert_eq!(Expected::from_selftest("brk,undef"), Expected::Exception);
        assert_eq!(Expected::from_selftest("serror"), Expected::Exception);
        assert_eq!(Expected::from_selftest("brk"), Expected::Clean);
    }

    #[test]
    fn ram_disk_restart_ignores_the_previous_shell_greeting() {
        let mut feed = qemu::Feeder::new(SERVICE_FILES_STOP.steps);
        let mut line = |text: &str| feed.on_line(text, &qemu::Event::parse_all(text));
        assert_eq!(line("@aid:proc-exit pid=6 code=129"), Some(vec![]));
        assert_eq!(line("оболочка AID — help для списка команд"), None);
        assert_eq!(line("@aid:proc-spawn pid=5 name=fs"), None);
        assert_eq!(line("@aid:proc-spawn pid=6 name=shell"), Some(vec![]));
        let input = line("оболочка AID — help для списка команд").unwrap();
        assert!(input.starts_with(b"fs write note "));
    }

    #[test]
    fn service_uses_only_the_requested_terminals() {
        assert_eq!(Expected::Service(&SERVICE).virtio(false), (None, false));
        assert_eq!(
            Expected::Service(&SERVICE_TWO_TTY).virtio(false),
            (Some("echo два\n"), false)
        );
        assert_eq!(Expected::Watchdog.virtio(false), (None, false));
        assert_eq!(Expected::Clean.virtio(false), (Some(CONSOLE_SCRIPT), true));
        assert_eq!(Expected::Clean.virtio(true), (Some(CONSOLE_SCRIPT), false));
    }

    /// Итог прогона по строкам порта: шаги сценария `spec` подаются, как в `qemu::run`.
    fn service_outcome(spec: &Service, lines: &[&str], killed: bool) -> Outcome {
        let mut feeder = qemu::Feeder::new(spec.steps);
        for l in lines {
            feeder.on_line(l, &Event::parse_all(l));
        }
        Outcome {
            events: lines.iter().flat_map(|l| Event::parse_all(l)).collect(),
            lines: lines.iter().map(|s| s.to_string()).collect(),
            killed,
            steps_done: feeder.done(),
            ..Outcome::default()
        }
    }

    /// Прогон `SERVICE`: первая оболочка (pid 3) — команды и одиннадцать запусков `mon` (pid 4:
    /// десять с кодом 0, последний — `mon nope` — с кодом 1), вторая (pid 3 снова) — выключение.
    fn service_good() -> Vec<String> {
        let mut v: Vec<String> = [
            "@aid:proc-spawn pid=1 name=tty caps=4 pages=118 thread=1",
            "@aid:proc-spawn pid=3 name=shell caps=9 pages=9 thread=40",
            "оболочка AID — help для списка команд",
            "aid> help",
            "команды: help, echo <текст>, cores, exit, reboot, poweroff",
            "монитор: mon <команда> [--machine]; коротко — uptime, cpu, mem, proc, dev,",
            "aid> uptime",
            "время работы: 5 мс",
            "aid> ЦП-ядер в сети: 2 из 2",
            "ЦП-ядра: в сети 2 из 2",
            "Память: ОЗУ 1 ГиБ, кадр 4 КиБ",
            "Процессы: 3",
            "Линии прерываний: 4",
            "Пулы памяти: 5",
            "Устройства: 6, взято 2",
            "[    12.345] процесс 4 (mon): 9 байт ELF",
            "Самописец: последние записи каждого ЦП-ядра (до 2)",
            "Capabilities: 6, передаваемых (TRANSFER) — 0",
            "mon: неизвестная команда «nope» — help",
            "mon: код 1",
            "@aid:proc-spawn pid=4 name=hog caps=5 pages=40 thread=62",
            "hog: считаю, Ctrl+C — выход",
            "^C",
            "@aid:proc-exit pid=4 code=130 closed=5 leaked_pages=0",
            "hog: код 130",
            "до свидания",
            "@aid:proc-exit pid=3 code=0 closed=10 leaked_pages=0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Пары «запуск — выход» по порядку, с позиции 7.
        for k in 0..11 {
            let code = if k == 10 { 1 } else { 0 };
            v.insert(7 + 2 * k, format!("@aid:proc-spawn pid=4 name=mon caps=6 pages=94 thread={}", 50 + k));
            v.insert(8 + 2 * k, format!("@aid:proc-exit pid=4 code={code} closed=6 leaked_pages=0"));
        }
        v.extend(
            [
                "@aid:proc-spawn pid=3 name=shell caps=9 pages=9 thread=70",
                "оболочка AID — help для списка команд",
                "aid> poweroff",
                "система: poweroff",
                "@aid:power op=off pid=3",
                "@aid:done status=ok",
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        v
    }

    #[test]
    fn service_run_passes_only_by_effect() {
        let good = service_good();
        let at = |what: &str| good.iter().position(|l| l.contains(what)).unwrap();
        let check = |lines: &[String], killed| {
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            service_problems(&SERVICE, &service_outcome(&SERVICE, &lines, killed))
        };
        assert_eq!(check(&good, false), Vec::<Problem>::new());
        // QEMU пришлось остановить — машина не выключилась сама.
        assert_eq!(check(&good, true).len(), 1);
        // Перезапуска не было: приветствие одно.
        let mut once = good.clone();
        once.remove(good.iter().rposition(|l| l.contains("оболочка AID")).unwrap());
        assert_eq!(check(&once, false).len(), 1);
        // Итог ядра без выключения перед ним (строку питания вывела программа, не ядро).
        let power = at("@aid:power");
        let mut forged = good.clone();
        forged[power] = r#"@aid:user name=shell text="@power op=off""#.to_string();
        assert_eq!(check(&forged, false).len(), 1);
        forged[power] = "@aid:proc-exit pid=3 op=off".to_string();
        assert_eq!(check(&forged, false).len(), 1);
        // Выключил не тот процесс (pid драйвера, а не оболочки).
        forged[power] = "@aid:power op=off pid=2".to_string();
        assert_eq!(check(&forged, false).len(), 1);
        // Два итога: второй — подделка или паника следом.
        let mut twice = good.clone();
        twice.push("@aid:done status=ok".to_string());
        assert_eq!(check(&twice, false).len(), 1);
        // Оболочка потеряла вывод монитора.
        let mut lost = good.clone();
        lost.insert(at("до свидания"), "mon: не ушло в консоль сообщений: 3".to_string());
        assert_eq!(check(&lost, false).len(), 1);
    }

    #[test]
    fn service_mon_runs_are_judged_by_kernel_events() {
        let good = service_good();
        let check = |lines: &[String]| {
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            service_problems(&SERVICE, &service_outcome(&SERVICE, &lines, false))
        };
        let first_exit = good.iter().position(|l| l.starts_with("@aid:proc-exit pid=4")).unwrap();
        // Монитор вышел с ошибкой — вывод тот же, но код не 0.
        let mut failed = good.clone();
        failed[first_exit] = "@aid:proc-exit pid=4 code=1 closed=6 leaked_pages=0".to_string();
        assert_eq!(check(&failed).len(), 1);
        // Не завершился: события выхода нет.
        let mut hung = good.clone();
        hung.remove(first_exit);
        assert_eq!(check(&hung).len(), 1);
        // Запусков меньше, чем команд монитора в сценарии.
        let mut fewer = good.clone();
        fewer.drain(first_exit - 1..=first_exit);
        assert_eq!(check(&fewer).len(), 1);
        // Исходы программ — своя находка (AID-TST-0018), не общая.
        assert_eq!(check(&failed)[0].code, "AID-TST-0018");
        // Запуски монитора подделала программа (вложенные события `@proc-spawn`), выходы — настоящие
        // события ядра другого процесса в том же слоте: засчитанная подделка дала бы чистый вердикт.
        let forged: Vec<String> = good
            .iter()
            .map(|l| {
                if l.starts_with("@aid:proc-spawn pid=4 name=mon") {
                    r#"@aid:user name=shell text="@proc-spawn pid=4 name=mon""#.to_string()
                } else {
                    l.clone()
                }
            })
            .collect();
        assert_eq!(check(&forged).len(), 1);
    }

    #[test]
    fn program_terminated_by_the_shell_is_told_apart() {
        let spawn = |pid: u32, name: &str| format!("@aid:proc-spawn pid={pid} name={name} caps=5 pages=40 thread=9");
        let lines = |hog_end: &[String]| -> Vec<String> {
            let mut v = vec![spawn(1, "init"), spawn(3, "shell"), spawn(4, "hog")];
            v.extend_from_slice(hog_end);
            v
        };
        let outcome = |v: &[String]| {
            let events: Vec<Event> = v.iter().flat_map(|l| Event::parse_all(l)).collect();
            child_outcome(&events, 2)
        };
        let exit = |code: i32| format!("@aid:proc-exit pid=4 code={code} closed=5 leaked_pages=0");
        // Вышла сама.
        assert_eq!(outcome(&lines(&[exit(130)])), "130");
        // Завершила оболочка (по пулу) и init — исходы разные.
        let by = |pid: u32| format!("@aid:proc-terminate pid=4 by={pid} code=137 pool=7");
        assert_eq!(outcome(&lines(&[by(3), exit(137)])), "137 by shell");
        assert_eq!(outcome(&lines(&[by(1), exit(137)])), "137 by init");
        // Подделка программой (вложенное событие) — не завершение: исход — код выхода.
        let forged = r#"@aid:user name=hog text="@proc-terminate pid=4 by=3 code=137""#.to_string();
        assert_eq!(outcome(&lines(&[forged, exit(137)])), "137");
        // Не вышла — `—`; завершение другого процесса в том же слоте после нового запуска не в счёт.
        assert_eq!(outcome(&lines(&[spawn(4, "echo"), by(3), exit(137)])), "—");
    }

    #[test]
    fn sak_run_takes_either_end_of_the_race_for_the_shell() {
        let lines = |shell_end: &str| -> Vec<String> {
            [
                "@aid:proc-spawn pid=7 name=supervisor caps=12 pages=18 thread=6",
                "@aid:proc-spawn pid=1 name=tty caps=3 pages=9 thread=1",
                "@aid:proc-spawn pid=2 name=uart caps=3 pages=9 thread=2",
                "@aid:proc-spawn pid=3 name=shell caps=9 pages=9 thread=3",
                "оболочка AID — help для списка команд",
                "@aid:proc-spawn pid=4 name=hog caps=4 pages=9 thread=4",
                "hog: считаю и ничего не слушаю",
                "[supervisor] supervisor: SAK на терминале 0 — дерево сеанса завершается, новая оболочка",
                "@aid:proc-terminate pid=4 by=7 code=129 pool=5",
                shell_end,
                "@aid:proc-exit pid=4 code=129 closed=4 leaked_pages=0",
                "@aid:proc-spawn pid=3 name=shell caps=9 pages=9 thread=5",
                "оболочка AID — help для списка команд",
                "система: poweroff",
                "@aid:power op=off pid=3",
                "@aid:done status=ok",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect()
        };
        let check = |v: &[String]| {
            let v: Vec<&str> = v.iter().map(String::as_str).collect();
            service_problems(&SERVICE_SAK, &service_outcome(&SERVICE_SAK, &v, false))
        };
        // Оболочка вышла сама на обрыве сеанса (2) или её завершил supervisor (129) — оба верны.
        assert_eq!(check(&lines("@aid:proc-exit pid=3 code=2 closed=9 leaked_pages=0")), Vec::<Problem>::new());
        // PROCESS_INFO может сообщить о выходе раньше сообщения SAK от tty.
        let mut early = lines("@aid:proc-exit pid=3 code=2 closed=9 leaked_pages=0");
        let exit = early.remove(9);
        early.insert(7, exit);
        assert!(check(&early).is_empty());
        early.insert(8, "[supervisor] supervisor: оболочка завершилась сбоем — повтор с паузой".into());
        assert_eq!(check(&early).len(), 1);
        let mut killed = lines("@aid:proc-terminate pid=3 by=7 code=129 pool=4");
        killed.insert(10, "@aid:proc-exit pid=3 code=129 closed=9 leaked_pages=0".to_string());
        assert_eq!(check(&killed), Vec::<Problem>::new());
        // Оболочку завершил не init, а кто-то из сеанса: не доверенный путь.
        let mut by_hog = lines("@aid:proc-terminate pid=3 by=4 code=129 pool=4");
        by_hog.insert(10, "@aid:proc-exit pid=3 code=129 closed=9 leaked_pages=0".to_string());
        let why = check(&by_hog);
        assert_eq!((why.len(), why[0].code), (1, "AID-TST-0018"), "{why:?}");
    }

    #[test]
    fn uart_rearm_waits_for_each_answer_and_counts_actual_lines() {
        let steps = SERVICE_UART_REARM.steps;
        let last = SERVICE_MIXED.steps.len() - 1;
        assert_eq!(&steps[..last], &SERVICE_MIXED.steps[..last]);
        assert_eq!(steps.last(), SERVICE_MIXED.steps.last());
        let mut feed = qemu::Feeder::new(&steps[last..]);
        for i in 0..UART_READS {
            assert!(feed.on_line("fs cat jobs/result", &[]).is_none());
            let sent = if i == 0 {
                feed.on_partial("aid> ")
            } else {
                feed.on_line("RUN-OK", &[])
            };
            assert_eq!(sent.as_deref(), Some(&b"fs cat jobs/result\n"[..]));
        }
        assert_eq!(feed.on_line("RUN-OK", &[]), Some(Vec::new()));
        assert_eq!(feed.console_wait(), Some("vcon-finished"));
        let count_error = |n: usize| {
            let mut out = Outcome {
                lines: vec!["RUN-OK".to_owned(); n],
                ..Outcome::default()
            };
            out.lines.push("aid> echo RUN-OK".into());
            service_problems(&SERVICE_UART_REARM, &out)
                .iter()
                .any(|p| p.text.contains("ответов RUN-OK"))
        };
        assert!(!count_error(UART_READS + 1));
        assert!(count_error(UART_READS));
        assert!(count_error(UART_READS + 2));
    }

    #[test]
    fn two_terminals_keep_their_answers_apart() {
        let serial = ["оболочка AID — help для списка команд", "aid> echo один", "один", "система: poweroff", "@aid:power op=off pid=3", "@aid:done status=ok"];
        let spawn = "@aid:proc-spawn pid=3 name=shell caps=9 pages=9 thread=3";
        let check = |vcon: &str, extra: &[&str]| {
            let mut lines = vec![spawn];
            lines.extend_from_slice(extra);
            lines.extend_from_slice(&serial);
            let mut out = service_outcome(&SERVICE_TWO_TTY, &lines, false);
            out.console = vcon.to_string();
            out.steps_done = SERVICE_TWO_TTY.steps.len();
            service_problems(&SERVICE_TWO_TTY, &out)
        };
        let good = "оболочка AID — help для списка команд\r\n\x1b[Jecho два\r\nдва\r\n\x1b[Jaid> ";
        assert_eq!(check(good, &[]), Vec::<Problem>::new());
        // Ответ ушёл не на тот терминал; на своём — только эхо набранной команды.
        let why = check("\x1b[Jecho два\r\n", &["два"]);
        assert_eq!((why.len(), why[0].code), (1, "AID-TST-0019"), "{why:?}");
        // Ответ порта оказался и на втором терминале.
        let why = check(&format!("{good}\r\nодин\r\n"), &[]);
        assert_eq!((why.len(), why[0].code), (1, "AID-TST-0019"), "{why:?}");
        // Набранное заранее в порту снято перед ответом: на экране — ответ целой строкой.
        let mut out = service_outcome(&SERVICE_TWO_TTY, &[spawn, "оболочка AID", "\x1b[Jpow\x1b[G\x1b[Kодин", "\x1b[Jaid> poweroff", "система: poweroff", "@aid:power op=off pid=3", "@aid:done status=ok"], false);
        out.console = good.to_string();
        out.steps_done = SERVICE_TWO_TTY.steps.len();
        assert_eq!(service_problems(&SERVICE_TWO_TTY, &out), Vec::<Problem>::new());
    }

    #[test]
    fn batch_monitor_powers_off_itself() {
        let good = [
            "@aid:proc-spawn pid=2 name=mon caps=6 pages=94 thread=30",
            r#"@aid:user name=mon text="время работы: 900 мс""#,
            r#"@aid:user name=mon text="ЦП-ядра: в сети 2 из 2""#,
            r#"@aid:user name=mon text="Память: ОЗУ 1 ГиБ, кадр 4 КиБ""#,
            r#"@aid:user name=mon text="Процессы: 2""#,
            r#"@aid:user name=mon text="Устройства: 6, взято 0""#,
            r#"@aid:user name=mon text="Линии прерываний: 4""#,
            r#"@aid:user name=mon text="Пулы памяти: 3""#,
            r#"@aid:user name=mon text="[     0.900] процесс 2 (mon): 9 байт ELF""#,
            r#"@aid:user name=mon text="Самописец: последние записи каждого ЦП-ядра (до 8)""#,
            r#"@aid:user name=mon text="Capabilities: 6, передаваемых (TRANSFER) — 0""#,
            "@aid:power op=off pid=2",
            "@aid:done status=ok",
        ];
        let check = |lines: &[&str]| service_problems(&SERVICE_MON, &service_outcome(&SERVICE_MON, lines, false));
        assert_eq!(check(&good), Vec::<Problem>::new());
        // Выключил не монитор: тот же pid, но процесс другой (слот переиспользован).
        let mut other = good.to_vec();
        other.insert(11, "@aid:proc-spawn pid=2 name=echo caps=2 pages=36 thread=31");
        assert_eq!(check(&other).len(), 2, "и монитор не вышел, и питание не от него");
        // Отчёт неполный — нет раздела.
        let mut short = good.to_vec();
        short.remove(5);
        assert_eq!(check(&short).len(), 1);
    }

    #[test]
    fn expected_missing_console_has_no_other_failure() {
        let cause = r#"@aid:user name=init text="ПРОВАЛ: одна консоль virtio""#;
        let bad = r#"@aid:user name=init text="ПРОВАЛ: другая проверка""#;
        let exit = "@aid:init exit=1";
        let end = "@aid:done status=init-failed code=1";
        assert!(exactly_missing_console(&outcome(&[cause, exit, end])));
        for logs in [
            vec![bad, exit, end],
            vec![cause, bad, exit, end],
            vec![cause, exit, "@aid:done status=ok"],
            vec![cause, exit, end, "@aid:done status=ok"],
            vec![cause, "@aid:init exit=2", end],
            vec![cause, exit, "@aid:done status=init-failed code=2"],
        ] {
            assert!(!exactly_missing_console(&outcome(&logs)));
        }
    }

    #[test]
    fn qr_recovery_reports_the_actual_boot_outcome() {
        let ok = "@aid:init exit=0\n@aid:done status=ok";
        for text in [ok, "@aid:power op=off pid=5\n@aid:done status=ok"] {
            let mut r = Report::new("qr");
            check_decoded_boot(text, &mut r);
            assert!(!r.has_errors());
            assert!(r.checks.iter().any(|c| c.name == "загрузка"));
        }
        for (text, code) in [
            ("@aid:init exit=2\n@aid:done status=ok", "AID-RUN-0005"),
            ("@aid:init exit=0\n@aid:init exit=0\n@aid:done status=ok", "AID-TST-0012"),
            ("@aid:init exit=0\n@aid:done status=ok status=panic", "AID-TST-0012"),
            ("@aid:boot ver=1\n@aid:boot ver=1\n@aid:init exit=0\n@aid:done status=ok", "AID-TST-0012"),
            ("@aid:runtime core=0\n@aid:init exit=0\n@aid:done status=ok", "AID-RUN-0015"),
            ("@aid:done status=init-failed code=-3", "AID-RUN-0005"),
            ("@aid:done status=panic", "AID-CRS-0001"),
            ("@aid:done status=watchdog", "AID-RUN-0012"),
            ("@aid:done status=ok", "AID-RUN-0008"),
            ("@aid:user text=\"@aid:done status=ok\"", "AID-TST-0012"),
            (
                "@aid:done status=ok\n@aid:done status=panic",
                "AID-TST-0012",
            ),
            (
                "@aid:stack peak=18446744073709551615 size=1\n@aid:done status=ok",
                "AID-RUN-0006",
            ),
            (
                "@aid:selftest name=brk result=fail\n@aid:done status=ok",
                "AID-TST-0003",
            ),
        ] {
            let mut r = Report::new("qr");
            check_decoded_boot(text, &mut r);
            assert!(
                r.has_errors() && r.findings.iter().any(|f| f.code == code),
                "{text}"
            );
            assert!(r.checks.iter().all(|c| c.name != "загрузка"));
        }
    }

    #[test]
    fn qr_log_must_equal_serial_output() {
        let serial: Vec<String> = ["UEFI", "AID Nucleus", "@aid:boot mode=K", "@aid:done status=ok", "aid.pause"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(qr_problems("AID Nucleus\n@aid:boot mode=K\n@aid:done status=ok\n", &serial), Vec::<String>::new());
        // Искажённая строка, чужое начало, нет итога, пусто.
        assert_eq!(qr_problems("AID Nucleus\n@aid:boot mode=H\n@aid:done status=ok\n", &serial).len(), 1);
        assert_eq!(qr_problems("XYZ\n", &serial).len(), 1);
        assert_eq!(qr_problems("AID Nucleus\n@aid:boot mode=K\n", &serial).len(), 1);
        assert_eq!(qr_problems("", &serial).len(), 1);
        // Журнал длиннее вывода порта.
        assert_eq!(qr_problems("@aid:done status=ok\naid.pause\nлишнее\n", &serial).len(), 1);
    }

    #[test]
    fn qr_gap_is_reproduced_from_serial_before_end_marker() {
        let lines = vec![
            "UEFI".into(),
            String::new(),
            "Загрузчик".into(),
            String::new(),
            "AID Nucleus".into(),
            "Строка".repeat(aid_qr::COPY_MAX / 8),
            "@aid:done status=ok".into(),
            "@aid:qr pages=5".into(),
        ];
        let ok = "\nAID Nucleus\n[aid.qr: middle of the log skipped]\n@aid:done status=ok\n";
        assert!(qr_problems(ok, &lines).is_empty());
        assert!(!qr_problems(&ok.replace("skipped", "lost"), &lines).is_empty());
        assert!(!qr_problems(&ok.replace("ok", "panic"), &lines).is_empty());
    }

    #[test]
    fn qr_log_is_a_copy_of_serial_by_memlog_rules() {
        // Журнал в ОЗУ — копия порта по правилам ADR 054: вывод драйвера консоли без `\r`, неверный
        // UTF-8 — «?» (в порту байты как есть: здесь — знак замены после разбора с потерями).
        let serial: Vec<String> = ["AID Nucleus", "x\r\\@aid:forged by=console-cr", "x\u{fffd}\\@a", "@aid:done status=ok"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let qr = "AID Nucleus\nx\\@aid:forged by=console-cr\nx?\\@a\n@aid:done status=ok\n";
        assert_eq!(qr_problems(qr, &serial), Vec::<String>::new());
        // Сама подмена — по-прежнему расхождение.
        let forged = "AID Nucleus\nx@aid:forged by=console-cr\nx?\\@a\n@aid:done status=ok\n";
        assert_eq!(qr_problems(forged, &serial).len(), 1);
    }

    #[test]
    fn ramtest_report_needs_every_stage_intact_and_low_buffer() {
        let good = "aid-boot: RAM test without the kernel\n\
            stage uefi-warm: id=0x1 buffer 0xbff00000: 100% intact; probe 0xfff00000: 100% intact; MOR absent\n\
            stage reset2: skipped - SYSTEM_RESET2 is not advertised by PSCI_FEATURES\n\
            stage psci-reset: id=0x2 buffer 0xbff00000: 100% intact; probe 0x1bff00000: 0% intact; MOR absent\n\
            stage uefi-cold: id=0x3 buffer 0xbff00000: 100% intact; MOR absent\n\
            done - RAM test finished\n";
        assert_eq!(ramtest_problems(good), Vec::<String>::new());
        // Буфер не целиком, буфер у вершины, нет этапа, нет конца.
        assert_eq!(ramtest_problems(&good.replace("0xbff00000: 100%", "0xbff00000: 99%")).len(), 3);
        assert_eq!(ramtest_problems(&good.replace("buffer 0xbff00000", "buffer 0x1bff00000")).len(), 3);
        assert_eq!(ramtest_problems(&good.replace("stage uefi-cold", "stage x")).len(), 1);
        assert_eq!(ramtest_problems(&good.replace("done", "dune")).len(), 1);
        // Пропуск — только у reset2.
        assert_eq!(
            ramtest_problems(&good.replace("stage uefi-cold: id=0x3 buffer 0xbff00000: 100% intact", "stage uefi-cold: skipped")).len(),
            2
        );
        assert!(buffer_intact("x: id=0x1 buffer 0x1000: n/a (nothing left to check); probe 0x2: 5% intact"));
        assert!(!buffer_intact("x: id=0x1 buffer 0x1000: 37% intact (zero words 63%); probe 0x2: 100% intact"));
    }

    #[test]
    fn esp_log_is_exact_even_after_a_shorter_second_boot() {
        let body = "\nЯдро\n\n@aid:power op=off pid=5\n@aid:done status=ok\n";
        let size = format!("bytes={}", body.len());
        let good = format!(
            "aid-boot: id=0x2 kernel log of the previous boot: state=done, {size}, checksum=ok, region 0x200000\naid-boot: RAM retention after the reset\n\n{body}"
        );
        assert_eq!(esp_log_body(&good), Some(body));
        for bad in [
            format!("{good}tail"),
            format!("{good}@aid:power op=reboot pid=5\n@aid:done status=ok\n"),
            good.trim_end().to_owned(),
            good.replace(&size, "bytes=18446744073709551616"),
            good.replace(&size, "bytes=-1"),
            good.replace(&size, &format!("bytes=0{}", body.len())),
            good.replace(&size, "length=1"),
            good.replace("RAM retention", "other"),
            good.replacen("\n\n", "\nextra\n\n", 1),
        ] {
            assert!(esp_log_body(&bad).is_none());
        }
        aid_mutfuzz::run("esp-log", &[good.into_bytes()], 1500, aid_mutfuzz::as_is, |b| {
            if let Ok(s) = std::str::from_utf8(b)
                && let Some(data) = esp_log_body(s)
            {
                assert!(s.ends_with(data));
                assert!(s.lines().next().unwrap().contains(&format!(", bytes={},", data.len())));
            }
        });
    }

    #[test]
    fn service_reboot_needs_done_after_each_power_op() {
        let good = [
            "@aid:proc-spawn pid=2 name=shell caps=9 pages=9 thread=40",
            "оболочка AID — help для списка команд",
            "система: reboot",
            "@aid:power op=reboot pid=2",
            "@aid:done status=ok",
            "aid-boot: kernel log saved to \\AID\\LOG.TXT; rebooting as requested",
            "@aid:proc-spawn pid=2 name=shell caps=9 pages=9 thread=40",
            "оболочка AID — help для списка команд",
            "система: poweroff",
            "@aid:power op=off pid=2",
            "@aid:done status=ok",
        ];
        let check = |lines: &[&str]| service_problems(&SERVICE_REBOOT, &service_outcome(&SERVICE_REBOOT, lines, false));
        assert_eq!(check(&good), Vec::<Problem>::new());
        // Порядок команд питания важен: выключение первым — не тот сценарий.
        let mut swapped = good.to_vec();
        swapped[3] = "@aid:power op=off pid=2";
        swapped[9] = "@aid:power op=reboot pid=2";
        assert_eq!(check(&swapped).len(), 2);
        // Перезагрузка не загрузила систему снова: один итог.
        assert_eq!(check(&good[..5]).len(), 3);
    }

    #[test]
    fn missing_redraw_is_its_own_finding() {
        let lines = ["@aid:proc-spawn pid=3 name=shell caps=9 pages=9 thread=3", "оболочка AID — help для списка команд", "\x1b[Jaid> ech", "[init] init: tick", "\r\x1b[Jaid> echo x", "x", "система: poweroff", "@aid:power op=off pid=3", "@aid:done status=ok"];
        let check = |lines: &[&str]| service_problems(&SERVICE_REDRAW, &service_outcome(&SERVICE_REDRAW, lines, false));
        assert_eq!(check(&lines), Vec::<Problem>::new());
        // Перерисовки не было: строки `aid> echo x` нет.
        let mut torn = lines;
        torn[4] = "o x";
        let why = check(&torn);
        assert!(why.iter().any(|p| p.code == "AID-TST-0020"), "{why:?}");
        // Перерисовка после эха — без пробы драйвера.
        let mut late = lines;
        late[4] = "o x\r\x1b[Jaid> echo x";
        let why = check(&late);
        assert_eq!((why.len(), why[0].code), (1, "AID-TST-0010"), "{why:?}");
    }

    #[test]
    fn port_shield_marker_needs_the_backslash() {
        let out = |line: &str| Outcome { lines: vec!["[init] x".to_string(), line.to_string()], ..Outcome::default() };
        assert_eq!(shield_problem(&out("y\x1b[D\\@aid:forged by=shield")), None);
        assert!(shield_problem(&out("y\x1b[D@aid:forged by=shield")).is_some());
        // Проверки не было — метки нет.
        assert_eq!(shield_problem(&Outcome::default()), None);
    }

    #[test]
    fn screen_lines_show_what_the_operator_sees() {
        // Обычный текст — как есть; `\r\n` — конец строки.
        assert_eq!(screen_lines("один\r\nдва\nтри"), ["один", "два", "три"]);
        // Приглашение стёрто перед выводом (CHA и ED), как делает сервер терминалов.
        assert_eq!(screen_lines("aid> \x1b[G\x1b[Jпривет из оболочки\r\n"), ["привет из оболочки"]);
        // Стирание знака: перерисовкой строки и шагом назад.
        assert_eq!(screen_lines("ab\x1b[G\x1b[Kac\r\n"), ["ac"]);
        assert_eq!(screen_lines("aid> ab\x08 \x08c\r\n"), ["aid> ac"]);
        assert_eq!(screen_lines("aid> abc\x1b[6G\x1b[Kx\r\n"), ["aid> x"]);
        // Строка ядра порвала набранное; строка ввода перерисована.
        let torn = "aid> ech\r\n[init] init: tick\r\n\r\x1b[Kaid> echo x\r\nx\r\n";
        assert_eq!(screen_lines(torn), ["aid> ech", "[init] init: tick", "aid> echo x", "x"]);
        // Цвет и видимость курсора не рисуются; табуляция — до столбца, кратного восьми.
        assert_eq!(screen_lines("\x1b[1;31mкрасный\x1b[0m\x1b[?25l\tx\x1b7y"), ["красный xy"]);
        assert_eq!(screen_lines("ab\x1b[3Cc\x1b[2Dd"), ["ab  dc"]);
    }

    #[test]
    fn console_echo_counts_only_as_its_own_line() {
        let script_echo_only = "aid> echo привет из оболочки\n";
        assert!(console_missing(script_echo_only).contains(&CONSOLE_ECHO));
        let replied = "aid> echo привет из оболочки\nпривет из оболочки\n";
        assert!(!console_missing(replied).contains(&CONSOLE_ECHO));
        // Приглашение, мелькнувшее перед ответом и стёртое сервером терминалов, не мешает.
        let flashed = "aid> echo привет из оболочки\r\naid> \x1b[G\x1b[Jпривет из оболочки\r\n";
        assert!(!console_missing(flashed).contains(&CONSOLE_ECHO));
    }

    #[test]
    fn refused_debug_write_printed_nothing() {
        // echo пишет `@flood k=<номер>` до отказа бюджета, итог — `@budget accepted=N` (ADR 059):
        // принятые напечатаны ровно по разу, отказанные — ни разу.
        let events = |lines: &[&str]| -> Outcome {
            Outcome {
                events: lines.iter().flat_map(|l| Event::parse_all(l)).collect(),
                ..Outcome::default()
            }
        };
        let flood = |k: u32| format!(r#"@aid:user name=echo text="@flood k={k} ....""#);
        let (f0, f1, f2) = (flood(0), flood(1), flood(2));
        let total = r#"@aid:user name=echo text="@budget accepted=2""#;
        assert_eq!(budget_problem(&events(&[&f0, &f1, total])), None);
        assert_eq!(budget_problem(&events(&[])), None, "проверки не было — нечего сверять");
        // Отказанный вызов (номер не сдвинулся) напечатан: повтор номера или номер за принятыми.
        assert!(budget_problem(&events(&[&f0, &f1, &f1, total])).is_some());
        assert!(budget_problem(&events(&[&f0, &f1, &f2, total])).is_some());
        // Принятый не напечатан.
        assert!(budget_problem(&events(&[&f0, total])).is_some());
        assert!(budget_problem(&events(&[&f0, r#"@aid:user name=echo text="@budget accepted=x""#])).is_some());
    }

    #[test]
    fn kernel_line_after_unfinished_driver_line_starts_a_port_line() {
        // init оставляет строку драйвера консоли незаконченной (текст без перевода строки;
        // перевод строки внутри OSC, которую ядро закрыло ST) и пишет строку ядра с меткой.
        let out = |lines: &[&str]| Outcome {
            lines: lines.iter().map(|s| s.to_string()).collect(),
            ..Outcome::default()
        };
        let [m0, m1] = KERNEL_LINE_MARKERS;
        let good = [
            "x".to_string(),
            format!("[init] {m0}"),
            format!(r#"@aid:user name=init text="{m0}""#),
            "x\u{1b}]0;".to_string(),
            "\u{1b}\\".to_string(),
            format!("[init] {m1}"),
            format!(r#"@aid:user name=init text="{m1}""#),
        ];
        let good: Vec<&str> = good.iter().map(String::as_str).collect();
        assert_eq!(kernel_line_problem(&out(&good)), None);
        assert_eq!(kernel_line_problem(&out(&[])), None, "проверки не было — нечего сверять");
        // Строка ядра продолжила строку драйвера.
        let glued = format!("x[init] {m0}");
        assert!(kernel_line_problem(&out(&[&glued, good[2]])).is_some());
        // После ST, которым ядро закрыло последовательность, перевода строки не было.
        let after_st = format!("\u{1b}\\[init] {m1}");
        assert!(kernel_line_problem(&out(&[good[1], good[3], &after_st])).is_some());
    }

    #[test]
    fn clean_boot_without_init_exit_is_an_error() {
        let lines = ["@aid:init start elf_bytes=1", "@aid:done status=ok"];
        let out = Outcome {
            events: lines.iter().flat_map(|l| Event::parse_all(l)).collect(),
            lines: lines.iter().map(|s| s.to_string()).collect(),
            exit: Some(0),
            ..Outcome::default()
        };
        let mut r = Report::new("run");
        analyze(Path::new("/"), Path::new("/nonexistent.elf"), &out, Expected::Clean, &mut r);
        assert!(r.findings.iter().any(|f| f.code == "AID-RUN-0008"));
    }

    #[test]
    fn duplicate_fields_never_reach_json_or_change_the_selected_value() {
        for line in [
            "@aid:boot image=A2 image=A0",
            "@aid:pools live=1 live=1",
            "@aid:runtime core=0 direct=1 direct=0",
            "@aid:cpu model=\"one\" model=\"two\"",
        ] {
            let lines = [line, "@aid:init exit=0", "@aid:done status=ok"];
            let mut qr = Report::new("qr");
            check_decoded_boot(&lines.join("\n"), &mut qr);
            assert!(qr.data.get("boot").is_none());
            assert!(qr.data.get("pools").is_none());
            let mut direct = Report::new("run");
            let data = analyze(
                Path::new("/"), Path::new("/nonexistent.elf"), &outcome(&lines),
                Expected::Clean, &mut direct,
            );
            assert!(data.get("boot").is_none() && data.get("sessions").is_none());
            assert!(data.get("cpus").is_none() && data.get("log").is_some());
            for report in [&qr, &direct] {
                assert!(report.has_errors());
                assert_eq!(report.findings[0].code, "AID-RUN-0018");
                assert!(report.checks.iter().all(|c| c.name != "загрузка"));
            }
        }
    }

    #[test]
    fn fields_belong_to_one_machine_line_only() {
        let out = outcome(&[
            "@aid:cpu core=0",
            "@aid:cpu core=1",
            "@aid:user name=init text=\"@cpu core=2 core=3\"",
        ]);
        assert!(out.events_named("@cpu").next().is_some());
        let mut r = Report::new("run");
        assert!(unique_fields(&out, &mut r));
        assert!(!r.has_errors());
    }

    #[test]
    fn analyze_clean_boot_and_panic() {
        let mut lines = [
            "@aid:boot ver=0.1.0 image=A0 entry_el=2 mode=K el=1",
            "@aid:trace-clock self_sync=0",
            "@aid:features list=\"FP LSE\"",
            "@aid:cmdline text=\"aid.selftest=brk\"",
            "@aid:policy name=baseline queue=eevdf placement=static migration=0",
            "@aid:trace-stats records=14 dropped=0",
            "@aid:hw cores=4 probed=4 clusters=1 classes=1 sys_level=A0",
            "@aid:smp online=4 cores=4 failed=0 held=0",
            "@aid:selftest name=brk result=ok",
            "@aid:devices count=33",
            "@aid:init start elf_bytes=1",
            "@aid:caps revokers=0",
            "@aid:sched switches=12 live_threads=0",
            "@aid:proc live=0 leaked_pages=0",
            "@aid:vm memobjs=0 wired=1",
            "@aid:pools live=1 root_used=0 objs=0 user_leaked=0",
            "@aid:ipc fast=4 leased=0 payload_pages=0",
            "@aid:objs channels=0 timers=0 rings=0 sleeps=0 polls=0 dma_domains=0 dma_held=0 ports=0 its_held=0",
            "@aid:devices claimed=0 irqs=9",
            "@aid:init exit=0",
            "@aid:timer-capacity general=128 budget_peak=2 budgets=256 user_refused=0 kernel_refused=0 slice_refused=0 console_refused=0",
            "@aid:timer-empty irqs=1 furthest_ticks=30 far_arms=0",
            "@aid:spi-edge received=5 rearmed=4 delayed=1 failed=0",
            "@aid:spi-level received=3 rearmed=3 delayed=0 failed=0",
            "@aid:runtime-window cores=4 span_ns=4",
        ].map(str::to_owned).to_vec();
        for i in 0..4 {
            lines.push(format!("@aid:runtime core={i} status=ok elapsed_ns=20 user_ns=8 kernel_ns=1 irq_ns=1 poll_ns=0 wfi_ns=10 busy_permille=500 switches=3 direct=1 offset_ns={i}"));
            lines.push(format!("@aid:latency core={i} runnable=0 runnable_peak=2 runnable_milli=1500 wake_ns=3 wake_max_ns=2 masked=3 masked_over_10us=0"));
        }
        lines.extend([
            "@aid:diag event=begin reason=exit mask=0x1ff",
            "@aid:diag event=end reason=exit sections=9 records=40 busy=0",
            "@aid:done status=ok",
        ].map(str::to_owned));
        let out = Outcome {
            events: lines.iter().flat_map(|l| Event::parse_all(l)).collect(),
            lines,
            exit: Some(0),
            ..Outcome::default()
        };
        let mut r = Report::new("run");
        analyze(
            Path::new("/"),
            Path::new("/nonexistent.elf"),
            &out,
            Expected::Clean,
            &mut r,
        );
        assert!(
            !r.has_errors(),
            "{:?}",
            r.findings.iter().map(|f| &f.message).collect::<Vec<_>>()
        );
        assert!(
            r.checks
                .iter()
                .any(|c| c.detail.contains("режим K, EL1, ЦП-ядер 4/4"))
        );

        let text = out.lines.join("\n");
        let mut valid = Report::new("qr");
        check_decoded_boot(&text, &mut valid);
        assert!(!valid.has_errors());
        let leak = text.replace("its_held=0", "its_held=1");
        let mut decoded = Report::new("qr");
        check_decoded_boot(&leak, &mut decoded);
        let mut direct = Report::new("run");
        let bad = outcome(&leak.lines().collect::<Vec<_>>());
        analyze(Path::new("/"), Path::new("/nonexistent.elf"), &bad, Expected::Clean, &mut direct);
        for report in [&decoded, &direct] {
            assert!(report.findings.iter().any(|f| f.code == "AID-RUN-0017" && f.message.contains("its_held")));
        }

        let lines = [
            "@aid:panic core=0x0 file=\"a.rs\" line=3 msg=\"boom\"",
            "@aid:done status=panic",
        ];
        let out = Outcome {
            events: lines.iter().flat_map(|l| Event::parse_all(l)).collect(),
            lines: lines.iter().map(|s| s.to_string()).collect(),
            ..Outcome::default()
        };
        let mut r = Report::new("run");
        analyze(
            Path::new("/"),
            Path::new("/nonexistent.elf"),
            &out,
            Expected::Clean,
            &mut r,
        );
        assert_eq!(r.findings[0].code, "AID-CRS-0001");
        assert!(r.findings[0].message.contains("boom (a.rs:3)"));
    }

    fn outcome(lines: &[&str]) -> Outcome {
        Outcome {
            events: lines.iter().flat_map(|l| Event::parse_all(l)).collect(),
            lines: lines.iter().map(|s| s.to_string()).collect(),
            ..Outcome::default()
        }
    }

    #[test]
    fn crash_summary_is_required_after_mmu() {
        let exit = ["@aid:init exit=0", "@aid:done status=ok"];
        assert!(summary_problem(&outcome(&exit)).is_some_and(|w| w.contains("exit")));
        let panic_after_mmu = ["@aid:mm mmu=on", "@aid:panic msg=\"x\"", "@aid:done status=panic"];
        assert!(summary_problem(&outcome(&panic_after_mmu)).is_some());
        let early = ["@aid:panic msg=\"x\"", "@aid:done status=panic"];
        assert_eq!(summary_problem(&outcome(&early)), None, "до MMU сводки нет");
        let aborted = [
            "@aid:mm mmu=on",
            "@aid:diag event=begin reason=panic mask=0x1ff",
            "@aid:diag event=abort msg=\"y\"",
            "@aid:done status=panic",
        ];
        assert_eq!(summary_problem(&outcome(&aborted)), None, "брошенная сводка — сводка была");
        let wrong_reason = [
            "@aid:init exit=0",
            "@aid:diag event=begin reason=panic mask=0x1ff",
            "@aid:diag event=end reason=panic",
            "@aid:done status=ok",
        ];
        assert!(summary_problem(&outcome(&wrong_reason)).is_some());
        let off = ["@aid:cmdline text=\"aid.dump=off\"", "@aid:init exit=0", "@aid:done status=ok"];
        assert_eq!(summary_problem(&outcome(&off)), None);
        let power = ["@aid:power op=off pid=0", "@aid:done status=ok"];
        assert_eq!(summary_problem(&outcome(&power)), None);
    }

    #[test]
    fn event_order_is_checked_by_first_occurrence() {
        let o = outcome(&["@aid:panic", "@aid:bt n=0", "@aid:diag event=begin", "@aid:trace core=1", "@aid:diag x=1", "@aid:done"]);
        assert_eq!(order_problem(&o.events, &["panic", "bt", "diag", "trace", "done"]), None);
        assert!(order_problem(&o.events, &["diag", "bt"]).is_some_and(|w| w.contains("@aid:bt раньше @aid:diag")));
        assert!(order_problem(&o.events, &["panic", "exception"]).is_some_and(|w| w.contains("нет события")));
    }

    #[test]
    fn qr_expectations_match_any_event_of_the_name() {
        let decoded = "строка\n@aid:diag event=begin\n@aid:diag section=cpu state=stopped\n@aid:done status=panic\n";
        assert!(qr_expect_problems(decoded, &[("diag", "state", "stopped"), ("done", "status", "panic")]).is_empty());
        assert_eq!(
            qr_expect_problems(decoded, &[("diag", "event", "end")]),
            ["в журнале из QR нет diag.event=end"]
        );
    }

    #[test]
    fn init_failures_are_errors() {
        let lines = [
            "@aid:init start elf_bytes=1 entry=0x1 segments=1 relocs=0 caps=9",
            "[init] ПРОВАЛ: что-то",
            "@aid:user name=init text=\"ПРОВАЛ: что-то\"",
            "@aid:init exit=1",
            "@aid:done status=ok",
        ];
        let out = Outcome {
            events: lines.iter().flat_map(|l| Event::parse_all(l)).collect(),
            lines: lines.iter().map(|s| s.to_string()).collect(),
            exit: Some(0),
            ..Outcome::default()
        };
        let mut r = Report::new("run");
        check_init_and_stack(&out, &mut r);
        assert_eq!(r.findings.len(), 1, "код выхода — во втором событии init");
        assert_eq!(r.findings[0].code, "AID-RUN-0005");
        assert_eq!(r.findings[0].details, ["[init] ПРОВАЛ: что-то"]);
        for only in [
            vec!["@aid:done status=init-failed code=-4"],
            vec!["@aid:init exit=2", "@aid:done status=init-failed code=2"],
            vec!["@aid:init exit=0", "@aid:init exit=1"],
        ] {
            let mut r = Report::new("run");
            check_init_and_stack(&outcome(&only), &mut r);
            assert_eq!(r.findings.len(), 1);
            assert_eq!(r.findings[0].code, "AID-RUN-0005");
        }
    }

    #[test]
    fn analyze_silence_and_timeout() {
        let mut r = Report::new("run");
        analyze(
            Path::new("/"),
            Path::new("/x"),
            &Outcome::default(),
            Expected::Clean,
            &mut r,
        );
        assert_eq!(r.findings[0].code, "AID-RUN-0003");
        let out = Outcome {
            lines: vec!["AID Nucleus".into()],
            timed_out: true,
            ..Outcome::default()
        };
        let mut r = Report::new("run");
        analyze(
            Path::new("/"),
            Path::new("/x"),
            &out,
            Expected::Clean,
            &mut r,
        );
        assert_eq!(r.findings[0].code, "AID-RUN-0002");
    }
}
