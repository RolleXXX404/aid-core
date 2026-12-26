// SPDX-License-Identifier: Apache-2.0
//! shell — простая оболочка AID (веха M3.6; монитор — этап Э2, ADR 061; сеанс терминала — Э3,
//! ADR 062).
//!
//! Клиент сеанса терминала (`aid.term.Session` — конец канала из стартового сообщения, клиент —
//! `aid_sys::session`). Строки ввода приходят готовыми (`LINE`): правку (курсор внутри строки),
//! историю (↑/↓ и поиск Ctrl+R, флаг `HISTORY`), эхо и приглашение ведёт сервер терминалов `tty`
//! (В-Э4-1), оболочка только называет приглашение (`PROMPT`) и дополняет слово перед курсором по
//! Tab (флаг `COMPLETE`: `TAB` → `EDIT`) — команду, программу пакета после `run`, `+capability`
//! в звене `run`; один кандидат — дописан с пробелом, несколько — общее начало или их список
//! выводом. Ctrl+D на пустой
//! строке — `EOF`: выход с кодом 0; Ctrl+C — `INTR`: новое приглашение. Свои команды: `help`,
//! `echo`, `cores`, `exit`, а с `Power` — `reboot` и `poweroff` (перед ними — барьер вывода:
//! написанное должно дойти до устройства раньше, чем ядро выключит машину).
//!
//! Программы (В-Э3-2, В-Э4-2; концепт TTY 3.5, 9.2): `run <имя> [аргументы] [+capability …] [--
//! аргументы]` и монитор — `mon <команда> …` и короткие имена `uptime`, `cpu`, `mem`, `proc`,
//! `dev`, `irq`, `pool`, `objs`, `log`, `trace` (концепт 9.1, 9.4). Программа идёт в подсеансе
//! терминала (`PUSH`: она — верхний читатель, пишет в терминал сама) с пулом на запуск, журналом
//! (WRITE) и часами; монитор — ещё с копиями `Diag`, `Trace` и журнала с READ; `run` по просьбе
//! — `+diag` (READ), `+diag-full` (READ|INSPECT), `+log` (чтение журнала), `+trace`,
//! `+std` (настройка aid-std со ссылкой на себя). `Power` —
//! никогда. Всё — запечатанным (без TRANSFER: дальше не передать). Канал `a | b` (В-Э4-3, до
//! четырёх звеньев-программ): вывод звена — поток `aid.stream` к следующему (роли `in`/`out` в
//! стартовом сообщении), подсеанс — у первого (ввод терминала, Ctrl+C и его ошибки), ошибки
//! прочих (`err`) и вывод последнего оболочка отдаёт в терминал своим сеансом. Ctrl+C — первому
//! звену (`INTR`), оболочке — `CHILD_INTR`: не вышли за 2 с или второй Ctrl+C — оболочка
//! завершает деревья всех (`PROCESS_TERMINATE` по пулам, код 137). Ненулевой код — строкой, когда
//! `tty` принял весь вывод (`POPPED`); 129 звена перед последним (читатель ушёл) — не ошибка. Строки, пришедшие оболочке за это время, она помнит (`AHEAD_BYTES`; Ctrl+C
//! сбрасывает их, как `tty` — свои) и выполняет следом, а приглашение ставит, только когда
//! набранного заранее нет. `caps` — свои
//! capabilities (`HANDLE_LIST`). Права у оболочки — только кошелёк от init (режим службы): без
//! `BootPackage` и пула программ нет, без `Diag` — монитора, и `uptime` считает по своим часам.
//!
//! Коды выхода: 0 — `exit` или Ctrl+D; 2 — сеанс оборван; 90 — нет стартового сообщения; 91 —
//! нет журнала, сеанса, часов или топологии; 92 — нет порта или `tty` не начал сеанс (`HELLO`);
//! 101 — паника.
#![no_std]
#![no_main]

mod files;

use core::panic::PanicInfo;

use aid_abi::args::{Builder, SpawnBlock};
use aid_abi::channel::DATA_MAX;
use aid_abi::term::session::{self, FromServer};
use aid_abi::term::{INTR_GRACE_NS, LINE_MAX, stream};
use aid_abi::{ARGS_MAX, Error, obj, port, power, rights, role, seal, sys};
use aid_sys::session::{MSG_MAX, Next, Session};
use aid_term::cmdline::{self, Kind, Words};
use aid_sys::{call1, decimal, exit, new_handle, start_info, syscall, syscall8, write};

/// Пул одного запуска программы (вырезается из пула оболочки и возвращается с её выходом):
/// образ, стек, таблицы и буфер снимка `mon` (64 КиБ) — с запасом.
const RUN_LIMIT: u64 = 4 << 20;
/// Квоты пула программы по видам `aid_abi::pool`: процесс и главный поток, порт сеанса; своих
/// объектов программы почти не заводят, дочерних пулов — нет. Звену конвейера без сеанса порт не
/// нужен (`aid_sys::io` ждёт его потоки на уведомлении): портов в системе 16 (В-Э4-3).
const RUN_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 2, 4, 1, 2, 2, 2, 1, 1, 1, 1, 0];
const RUN_QUOTA_STREAM: [u32; aid_abi::pool::KINDS] = [1, 2, 4, 1, 2, 2, 2, 1, 0, 1, 1, 0];
/// Сколько ждать снятия подсеанса после выхода программы: `tty` снимает его, приняв весь её
/// вывод, а на медленном порту вывод ждёт в канале секунды.
const POP_WAIT_NS: u64 = 30_000_000_000;
/// Сколько ждать начала сеанса (`HELLO` приходит, когда у терминала есть устройство).
const HELLO_WAIT_NS: u64 = 20_000_000_000;
/// Сколько ждать подтверждения барьера вывода перед выключением: `tty` или драйвер мёртв —
/// не дольше.
const BARRIER_WAIT_NS: u64 = 2_000_000_000;
/// Ключ сеанса в порту оболочки. Ключ выхода программы — свой на каждый запуск (`Shell::runs`):
/// запоздавший пакет прежней программы новой не достанется.
const KEY_SESSION: u64 = 0;
/// Байт под строки, набранные, пока шла команда (В11): каждая — с длиной в двух байтах. Сюда
/// входит и пачка сценария из десятков коротких строк, и четыре строки предельной длины без
/// нескольких байт; не вошедшая строка отбрасывается с сообщением.
const AHEAD_BYTES: usize = 4096;
/// Приглашение.
const PROMPT: &str = "aid> ";

/// Звеньев конвейера `a | b | …` не больше (В-Э4-3).
const STAGES_MAX: usize = 4;
/// Потоков, которые оболочка пересылает в терминал: ошибки звеньев без сеанса и вывод
/// последнего (слот `STAGES_MAX`).
const RELAYS: usize = STAGES_MAX + 1;
/// Ключей порта на запуск: выходы звеньев и пересылаемые потоки.
const KEYS_PER_RUN: u64 = (STAGES_MAX + RELAYS) as u64;
/// Дескрипторов звену не больше: пул, подсеанс, три потока, журнал, часы, `Diag`, `Trace`,
/// `Devices`, одноразовый канал настройки Rust.
const SPAWN_CAPS: usize = 11;

/// Команды монитора, которые оболочка понимает без `mon` впереди.
const MON_SHORT: [&str; 10] = ["uptime", "cpu", "mem", "proc", "dev", "irq", "pool", "objs", "log", "trace"];
/// Capabilities по просьбе `run` (дополнение по Tab).
const EXTRAS: [&str; 6] = ["+diag", "+diag-full", "+log", "+trace", "+devices", "+std"];
/// Кандидатов дополнения не больше; имя — не длиннее имени записи пакета.
const CANDS_MAX: usize = 64;
const CAND_BYTES: usize = aid_abi::bootpkg::NAME_BYTES;

/// Кандидаты дополнения слова.
struct Cands {
    names: [[u8; CAND_BYTES]; CANDS_MAX],
    lens: [u8; CANDS_MAX],
    n: usize,
}

impl Cands {
    fn get(&self, i: usize) -> &str {
        core::str::from_utf8(&self.names[i][..usize::from(self.lens[i])]).unwrap_or("")
    }

    /// Кандидат с началом `word` (повтор — нет; знаки, которые разбор строки понял бы иначе, —
    /// нет: дописанное должно остаться тем же словом).
    fn offer(&mut self, name: &str, word: &str) {
        let plain = !name.is_empty() && name.chars().all(|c| !c.is_whitespace() && !matches!(c, '\'' | '"' | '\\' | '|'));
        if !plain || !name.starts_with(word) || name.len() > CAND_BYTES || self.n == CANDS_MAX || (0..self.n).any(|i| self.get(i) == name) {
            return;
        }
        self.names[self.n][..name.len()].copy_from_slice(name.as_bytes());
        self.lens[self.n] = name.len() as u8;
        self.n += 1;
    }

    /// Общее начало всех (по границе знака).
    fn common(&self) -> &str {
        let first = self.get(0);
        let mut end = first.len();
        for i in 1..self.n {
            end = first.bytes().zip(self.get(i).bytes()).take(end).take_while(|(a, b)| a == b).count();
        }
        while !first.is_char_boundary(end) {
            end -= 1;
        }
        &first[..end]
    }
}

struct Shell {
    sess: Session,
    directory: Option<aidfs_client::Reference>,
    /// Строки, набранные, пока шла команда: выполнятся следом, по порядку. Записи
    /// `[длина u16][байты]` подряд, занято `ahead_len` байт.
    ahead: [u8; AHEAD_BYTES],
    ahead_len: usize,
    /// Пока шла команда, пришёл `EOF` (выйти после неё) или сеанс оборвался.
    eof: bool,
    gone: bool,
    /// Запусков потомков: из него — ключи пакетов порта.
    runs: u64,
    clock: u64,
    topo: u64,
    /// Право на питание системы (режим службы init); 0 — нет: `reboot`/`poweroff` недоступны.
    power: u64,
    /// Кошелёк администратора для `mon` (ADR 061); 0 — нет. `log_read` — журнал, если в нём
    /// есть чтение (`+log`).
    log: u64,
    log_read: u64,
    pool: u64,
    pkg: u64,
    diag: u64,
    trace: u64,
    /// Перечень устройств (`Devices`, INSPECT) — для `run +devices`.
    devices: u64,
}

/// Что `run` отдаёт программе сверх набора по умолчанию (`+имя`, В-Э4-2): права `Diag` (0 —
/// нет), журнал с чтением, `Trace` (и свой процесс), перечень устройств (`Devices`, INSPECT).
#[derive(Clone, Copy, Default)]
struct Extra {
    diag: u32,
    log: bool,
    trace: bool,
    devices: bool,
    std: bool,
}

/// Звено конвейера: программа, аргументы, кошелёк монитора, запрошенное.
#[derive(Clone, Copy)]
struct Stage<'a> {
    name: &'a str,
    args: Builder,
    wallet: bool,
    extra: Extra,
}

impl Stage<'static> {
    const EMPTY: Stage<'static> = Stage { name: "", args: Builder::new(), wallet: false, extra: Extra { diag: 0, log: false, trace: false, devices: false, std: false } };
}

/// Текст в буфер (не влезшее отбрасывается).
struct Text {
    buf: [u8; 4096],
    len: usize,
}

impl core::fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Запущенная программа: процесс, главный поток и её пул (у оболочки — с TERMINATE).
struct Child {
    process: u64,
    thread: u64,
    pool: u64,
}

fn close(h: u64) {
    call1(sys::HANDLE_CLOSE, h);
}

/// Копия `h` с правами `mask` вместо него (исходный закрыт); не вышло — 0, и исходный тоже
/// закрыт: лишних прав не отдавать.
fn narrow(h: u64, mask: u32) -> u64 {
    let d = new_handle(syscall(sys::HANDLE_DUP, [h, u64::from(mask), 0, 0]));
    close(h);
    d
}

/// Число со знаком (код выхода программы).
fn signed(v: i64, buf: &mut [u8; 21]) -> &str {
    let mut d = [0u8; 20];
    let digits = decimal(v.unsigned_abs(), &mut d).as_bytes();
    let start = usize::from(v >= 0);
    buf[0] = b'-';
    buf[1..=digits.len()].copy_from_slice(digits);
    core::str::from_utf8(&buf[start..=digits.len()]).unwrap_or("?")
}

impl Shell {
    fn now(&self) -> u64 {
        call1(sys::CLOCK_READ, self.clock)[1]
    }

    /// Текст в сеанс. Не влезшее в сообщение отбрасывается по границе символа — без обрывков
    /// UTF-8. Очередь `tty` полна — сеанс ждёт места: вывод не теряется.
    fn say(&mut self, parts: &[&str]) {
        let mut line = [0u8; 512];
        let mut len = 0;
        'fill: for p in parts {
            for c in p.chars() {
                let n = c.len_utf8();
                if len + n > line.len() {
                    break 'fill;
                }
                c.encode_utf8(&mut line[len..len + n]);
                len += n;
            }
        }
        if len > 0 {
            self.gone |= !self.sess.write(&line[..len]);
        }
    }

    /// Строка, набранная, пока шла команда: запомнить (места нет — сказать и отбросить).
    fn keep(&mut self, text: &str) {
        let end = self.ahead_len + 2 + text.len();
        if end > AHEAD_BYTES {
            self.say(&["оболочка: набранное заранее не помещается — строка отброшена\n"]);
            return;
        }
        let at = self.ahead_len;
        self.ahead[at..at + 2].copy_from_slice(&(text.len() as u16).to_le_bytes());
        self.ahead[at + 2..end].copy_from_slice(text.as_bytes());
        self.ahead_len = end;
    }

    /// Ctrl+C: набранное заранее сброшено и здесь — как в `tty` (строки, которые оболочка уже
    /// приняла, для оператора тоже набраны заранее).
    fn interrupted(&mut self) {
        self.ahead_len = 0;
    }

    /// Первая из запомненных строк — в `line`; ответ — её длина.
    fn take_ahead(&mut self, line: &mut [u8; LINE_MAX]) -> Option<usize> {
        if self.ahead_len < 2 {
            return None;
        }
        let len = usize::from(u16::from_le_bytes([self.ahead[0], self.ahead[1]])).min(LINE_MAX);
        let end = (2 + len).min(self.ahead_len);
        line[..end - 2].copy_from_slice(&self.ahead[2..end]);
        self.ahead.copy_within(end..self.ahead_len, 0);
        self.ahead_len -= end;
        Some(end - 2)
    }

    /// Есть ли из чего порождать программы (пакет и пул) и монитор (ещё `Diag`): кошелёк
    /// администратора.
    fn launcher(&self) -> bool {
        self.pkg != 0 && self.pool != 0
    }

    fn monitor(&self) -> bool {
        self.launcher() && self.diag != 0
    }

    /// Tab (`TAB`): слово перед курсором — дополнить (`EDIT` с номером `rev`) или показать
    /// кандидатов. Слово в кавычках или с `\` — не трогать: дописанное легло бы не туда.
    fn complete(&mut self, rev: u32, cursor: u16, text: &str) {
        let Some(head) = text.get(..usize::from(cursor)) else { return };
        if head.contains(['\'', '"', '\\']) {
            return;
        }
        let start = head.rfind([' ', '|']).map_or(0, |i| i + 1);
        let word = &head[start..];
        let stage = &head[head[..start].rfind('|').map_or(0, |i| i + 1)..start];
        let mut before = stage.split_whitespace();
        let (first, n) = (before.next(), stage.split_whitespace().count());
        let mut c = Cands { names: [[0; CAND_BYTES]; CANDS_MAX], lens: [0; CANDS_MAX], n: 0 };
        match (n, first) {
            (0, _) => {
                for name in ["help", "echo", "cores", "caps", "exit"] {
                    c.offer(name, word);
                }
                if self.directory.is_some() {
                    c.offer("fs", word);
                }
                if self.power != 0 {
                    c.offer("reboot", word);
                    c.offer("poweroff", word);
                }
                if self.launcher() {
                    c.offer("run", word);
                }
                if self.monitor() {
                    c.offer("mon", word);
                    MON_SHORT.iter().for_each(|m| c.offer(m, word));
                } else {
                    c.offer("uptime", word);
                }
            }
            (1, Some("fs")) if self.directory.is_some() => {
                files::NAMES.iter().for_each(|name| c.offer(name, word));
            }
            (1, Some("run")) if self.launcher() => self.programs(&mut c, word),
            (_, Some("run")) if word.starts_with('+') => EXTRAS.iter().for_each(|e| c.offer(e, word)),
            _ => {}
        }
        if c.n == 0 {
            return;
        }
        let mut add = [0u8; CAND_BYTES + 1];
        let n = if c.n == 1 {
            let rest = &c.get(0)[word.len()..];
            add[..rest.len()].copy_from_slice(rest.as_bytes());
            add[rest.len()] = b' ';
            rest.len() + 1
        } else {
            let rest = &c.common()[word.len()..];
            add[..rest.len()].copy_from_slice(rest.as_bytes());
            rest.len()
        };
        if n == 0 {
            // Дописывать нечего: кандидаты — выводом (строка ввода вернётся под ними).
            let mut list = Text { buf: [0; 4096], len: 0 };
            for i in 0..c.n {
                let _ = core::fmt::Write::write_str(&mut list, c.get(i));
                let _ = core::fmt::Write::write_str(&mut list, if i + 1 == c.n { "\n" } else { "  " });
            }
            self.gone |= !self.sess.write(&list.buf[..list.len]);
            return;
        }
        let at = usize::from(cursor);
        if text.len() + n > LINE_MAX {
            return;
        }
        let mut line = [0u8; LINE_MAX];
        line[..at].copy_from_slice(&text.as_bytes()[..at]);
        line[at..at + n].copy_from_slice(&add[..n]);
        line[at + n..text.len() + n].copy_from_slice(&text.as_bytes()[at..]);
        let new = core::str::from_utf8(&line[..text.len() + n]).unwrap_or(text);
        self.gone |= !self.sess.edit(rev, at + n, new);
    }

    /// Программы загрузочного пакета (`BOOTPKG_LIST`) с началом `word`.
    fn programs(&self, c: &mut Cands, word: &str) {
        let mut name = [0u8; CAND_BYTES];
        for k in 0..aid_abi::bootpkg::ENTRIES_MAX as u64 {
            let [st, len, kind, _] = syscall(sys::BOOTPKG_LIST, [self.pkg, k, name.as_mut_ptr() as u64, name.len() as u64]);
            if st != 0 {
                break;
            }
            if kind == aid_abi::bootpkg::PROGRAM
                && let Some(s) = name.get(..len as usize).and_then(|b| core::str::from_utf8(b).ok())
            {
                c.offer(s, word);
            }
        }
    }

    /// Выполнить строку; `false` — пора выходить.
    fn run(&mut self, line: &str) -> bool {
        let w = match Words::parse(line) {
            Ok(w) => w,
            Err(cmdline::Error::Unclosed) => {
                self.say(&["оболочка: кавычка не закрыта\n"]);
                return true;
            }
            Err(cmdline::Error::TooMany) => {
                let mut d = [0u8; 20];
                self.say(&["оболочка: слов больше ", decimal(cmdline::WORDS_MAX as u64, &mut d), "\n"]);
                return true;
            }
        };
        if w.piped() {
            self.pipeline(&w);
            return true;
        }
        if w.is_empty() {
            return true;
        }
        let cmd = w.get(0).0;
        match cmd {
            "fs" => {
                if let Some(root) = &self.directory {
                    if let Err(e) = files::command(&mut self.sess, root, &w) {
                        self.say(&["fs: ", files::explain(e), "\n"]);
                    }
                } else {
                    self.say(&["fs: сеансу не выдан каталог\n"]);
                }
            }
            "help" => {
                self.say(&[
                    "команды: help, echo <текст>, cores, caps, exit",
                    if self.power != 0 { ", reboot, poweroff\n" } else { "\n" },
                ]);
                if self.directory.is_some() {
                    self.say(&[files::HELP]);
                }
                if self.launcher() {
                    self.say(&[
                        "программа: run <имя> [аргументы] [+diag|+diag-full|+log|+trace|+devices|+std] [-- аргументы]\n",
                        "  Ctrl+C прерывает её (через 2 с — завершает); канал: run a … | run b …\n",
                        "  кавычки: '…' буквально, \"…\" (кроме \\\" и \\\\), \\ — следующий знак\n",
                    ]);
                }
                if self.monitor() {
                    self.say(&[
                        "монитор: mon <команда> [--machine]; коротко — uptime, cpu, mem, proc, dev,\n",
                        "  irq, pool, objs, log [-n N] [-f [с]], trace [N]; mon help — подробнее\n",
                    ]);
                } else {
                    self.say(&["uptime — время работы (монитора нет: нет кошелька администратора)\n"]);
                }
            }
            "reboot" | "poweroff" if self.power != 0 => {
                self.say(&["система: ", cmd, "\n"]);
                // Барьер вывода: после команды ядро выключает машину сразу, и вывод, ещё не
                // отданный устройству, пропал бы (а байты драйвера вклинились бы в итоговые
                // строки ядра). `tty` или драйвер мёртв — ждать не дольше срока.
                self.sess.barrier(BARRIER_WAIT_NS);
                let op = if cmd == "reboot" { power::REBOOT } else { power::OFF };
                // Не возвращается при успехе; вернулся — отказ.
                syscall(sys::POWER, [self.power, op, 0, 0]);
                self.say(&["не вышло\n"]);
            }
            "echo" => {
                // Слова через пробел — одним сообщением.
                let mut line = Text { buf: [0; 4096], len: 0 };
                for i in 1..w.len() {
                    let _ = core::fmt::Write::write_str(&mut line, w.get(i).0);
                    let _ = core::fmt::Write::write_str(&mut line, if i + 1 == w.len() { "" } else { " " });
                }
                let _ = core::fmt::Write::write_str(&mut line, "\n");
                self.gone |= !self.sess.write(&line.buf[..line.len]);
            }
            "uptime" if !self.monitor() => {
                let mut b = [0u8; 20];
                let ms = self.now() / 1_000_000;
                // Без Diag оболочка видит только показание счётчика.
                self.say(&["время работы: ", decimal(ms, &mut b), " мс по системному счётчику\n"]);
            }
            "cores" => {
                let [_, online, total, _] = call1(sys::TOPOLOGY_INFO, self.topo);
                let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
                self.say(&["ЦП-ядер в сети: ", decimal(online, &mut a), " из ", decimal(total, &mut b), "\n"]);
            }
            "caps" => self.caps(),
            c if c == "run" || c == "mon" || (MON_SHORT.contains(&c) && self.monitor()) => {
                if let Some(st) = self.stage(&w, 0..w.len()) {
                    self.launch(&[st]);
                }
            }
            "exit" => {
                self.say(&["до свидания\n"]);
                return false;
            }
            other => self.say(&["неизвестная команда: ", other, "\n"]),
        }
        true
    }

    /// Звено конвейера из слов `r` строки (`run <имя> [аргументы] [+capability …] [-- …]`, `mon
    /// …`, короткое имя монитора). `+…` и `--` — только без кавычек: `'+x'` — аргумент. Ошибка —
    /// сказана, `None`.
    fn stage<'a>(&mut self, all: &'a Words, r: core::ops::Range<usize>) -> Option<Stage<'a>> {
        let first = r.clone().next().map_or("", |i| all.get(i).0);
        let mut words = r.clone().skip(1).map(|i| all.get(i));
        let mut st = Stage { name: "mon", args: Builder::new(), wallet: true, extra: Extra::default() };
        let pushed = match first {
            "run" if self.launcher() => {
                let Some((name, _)) = words.next() else {
                    self.say(&["run: какую программу? run <имя> [аргументы] [+capability …]\n"]);
                    return None;
                };
                (st.name, st.wallet) = (name, false);
                let mut plain = false;
                let mut ok = true;
                for (w, kind) in words {
                    let bare = kind == Kind::Word && !plain;
                    if bare && w == "--" {
                        plain = true;
                    } else if bare && w.starts_with('+') {
                        if !self.extra(&mut st.extra, w) {
                            return None;
                        }
                    } else {
                        ok &= st.args.push(w);
                    }
                }
                ok
            }
            "run" => {
                self.say(&["run: нет пакета программ или пула (только в режиме службы)\n"]);
                return None;
            }
            "mon" if self.monitor() => words.all(|(w, _)| st.args.push(w)),
            c if self.monitor() && MON_SHORT.contains(&c) => r.clone().all(|i| st.args.push(all.get(i).0)),
            "mon" => {
                self.say(&["mon: нет кошелька администратора (только в режиме службы)\n"]);
                return None;
            }
            other => {
                self.say(&["в канале — только программы (run, mon и его короткие имена), а не «", other, "»\n"]);
                return None;
            }
        };
        // Соглашение Rust для args(). В остальных запусках первый аргумент
        // по-прежнему принадлежит самой программе.
        let pushed = pushed && (!st.extra.std || {
            let mut args = Builder::new();
            let ok = args.push(st.name) && aid_abi::args::split(st.args.as_bytes())
                .all(|word| core::str::from_utf8(word).is_ok_and(|s| args.push(s)));
            st.args = args;
            ok
        });
        if !pushed {
            let mut d = [0u8; 20];
            self.say(&[st.name, ": аргументы длиннее ", decimal(ARGS_MAX as u64, &mut d), " байт\n"]);
            return None;
        }
        Some(st)
    }

    /// `+имя` для `run` (В-Э4-2): что отдать программе сверх набора по умолчанию. `false` —
    /// сказано, почему нельзя.
    fn extra(&mut self, e: &mut Extra, word: &str) -> bool {
        let (need, have) = match word {
            "+diag" => {
                e.diag |= rights::READ;
                ("Diag", self.diag)
            }
            "+diag-full" => {
                e.diag |= rights::READ | rights::INSPECT;
                ("Diag", self.diag)
            }
            "+log" => {
                e.log = true;
                ("журнала с чтением", self.log_read)
            }
            "+trace" => {
                e.trace = true;
                ("Trace", self.trace)
            }
            "+devices" => {
                e.devices = true;
                ("Devices", self.devices)
            }
            "+std" => {
                e.std = true;
                ("пула для aid-std", self.pool)
            }
            "+power" => {
                self.say(&["run: Power программам не передаётся никогда\n"]);
                return false;
            }
            _ => {
                self.say(&["run: неизвестная capability ", word, " (есть: +diag, +diag-full, +log, +trace, +devices, +std; -- — дальше аргументы)\n"]);
                return false;
            }
        };
        if have == 0 {
            self.say(&["run: ", word, " — нет ", need, " в кошельке оболочки\n"]);
            return false;
        }
        true
    }

    /// Строка с `|` вне кавычек — конвейер (В-Э4-3): звенья — программы.
    fn pipeline(&mut self, w: &Words) {
        let mut stages = [Stage::EMPTY; STAGES_MAX];
        let mut k = 0;
        for r in w.stages() {
            if k == STAGES_MAX {
                let mut d = [0u8; 20];
                self.say(&["канал: звеньев больше ", decimal(STAGES_MAX as u64, &mut d), "\n"]);
                return;
            }
            if r.is_empty() {
                self.say(&["канал: пустое звено\n"]);
                return;
            }
            let Some(st) = self.stage(w, r) else { return };
            stages[k] = st;
            k += 1;
        }
        self.launch(&stages[..k]);
    }

    /// Конвейер `stages` (одна программа — конвейер из одного звена): в подсеансе терминала,
    /// пока все не выйдут (В-Э3-2, В-Э4-3). Подсеанс — у первого звена: его ввод из терминала
    /// (строки, Ctrl+D), Ctrl+C и его ошибки. У каждого `out` — канал к следующему, у последнего —
    /// поток к оболочке, `in` — от предыдущего, `err` звеньев без сеанса — поток к оболочке:
    /// оболочка отдаёт их в терминал своим сеансом (очередь `tty` полна — ждёт, и звено ждёт
    /// места в канале). Каждому — пул на запуск, журнал (WRITE) и часы, монитору — кошелёк, `run` —
    /// ещё запрошенное (`+…`); всё запечатанным. Ctrl+C — первому (`INTR`): остальные получат
    /// конец ввода или разорванный канал; не вышли за `INTR_GRACE_NS` или второй Ctrl+C — оболочка
    /// завершает деревья всех (`PROCESS_TERMINATE` по пулам, код 137). Ненулевые коды — строками
    /// после `POPPED` (кроме 129 у звеньев перед последним: читатель ушёл раньше).
    fn launch(&mut self, stages: &[Stage<'_>]) {
        let k = stages.len();
        // Каналы между звеньями и пересылаемые потоки: (конец оболочки, конец звена).
        let mut ins = [0u64; STAGES_MAX];
        let mut outs = [0u64; STAGES_MAX];
        let mut relays = [(0u64, 0u64); RELAYS];
        let mut made = true;
        if k > 1 {
            for i in 0..k - 1 {
                let [st, w, r, _] = call1(sys::CHANNEL_CREATE, 0);
                made &= st == 0;
                (outs[i], ins[i + 1]) = (w, r);
            }
            for i in (1..k).chain([STAGES_MAX]) {
                let [st, mine, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
                made &= st == 0;
                relays[i] = (mine, theirs);
            }
        }
        // Подсеанс: один конец — `tty` (он станет верхним читателем), другой — первому звену.
        let [st, ours, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
        let close_all = |ins: &[u64], outs: &[u64], relays: &[(u64, u64)]| {
            for &h in ins.iter().chain(outs).chain(relays.iter().flat_map(|e| [&e.0, &e.1])) {
                if h != 0 {
                    close(h);
                }
            }
        };
        if st != 0 || !made {
            close_all(&ins, &outs, &relays);
            for h in [ours, theirs] {
                if h != 0 {
                    close(h);
                }
            }
            self.failed(stages[0].name, if st != 0 { st } else { Error::NoResources.status() as u64 });
            return;
        }
        let Some(id) = self.push(theirs) else {
            // Отказ `tty` или Ctrl+C раньше запуска: программам не бывать.
            close(ours);
            close_all(&ins, &outs, &relays);
            return;
        };
        let mut children: [Option<Child>; STAGES_MAX] = [None, None, None, None];
        let mut started = true;
        for i in 0..k {
            // Вывод последнего звена конвейера — оболочке (слот `STAGES_MAX`).
            let out = if i + 1 == k && k > 1 { core::mem::take(&mut relays[STAGES_MAX].1) } else { core::mem::take(&mut outs[i]) };
            let mut streams = [(0u64, role::NONE); 3];
            let mut n = 0;
            for (h, r) in [(core::mem::take(&mut ins[i]), role::IN), (out, role::OUT), (core::mem::take(&mut relays[i].1), role::ERR)] {
                if h != 0 {
                    streams[n] = (h, r);
                    n += 1;
                }
            }
            let session = if i == 0 { Some(ours) } else { None };
            match self.spawn(&stages[i], session, &streams[..n]) {
                Ok(c) => children[i] = Some(c),
                Err(st) => {
                    self.failed(stages[i].name, st);
                    started = false;
                    // Прочие концы звеньев — закрыть: начатые увидят конец потока.
                    for j in i + 1..k {
                        for h in [ins[j], outs[j], relays[j].1] {
                            if h != 0 {
                                close(h);
                            }
                        }
                        (ins[j], outs[j], relays[j].1) = (0, 0, 0);
                    }
                    if relays[STAGES_MAX].1 != 0 {
                        close(core::mem::take(&mut relays[STAGES_MAX].1));
                    }
                    break;
                }
            }
        }
        if !started {
            for c in children.iter().flatten() {
                self.kill(c.pool);
            }
        }
        self.wait_children(stages, &mut children, &mut relays, id);
    }

    fn failed(&mut self, name: &str, st: u64) {
        let mut d = [0u8; 21];
        self.say(&[name, ": не запустилась, статус ", signed(st as i64, &mut d), "\n"]);
    }

    /// Подсеанс `end` — `tty`; ответ — его номер. `None` — отказ (`end` закрыт) или Ctrl+C,
    /// пришедший раньше ответа (подсеанс тогда закрыт и снят).
    fn push(&mut self, end: u64) -> Option<u32> {
        if !self.sess.push(end) {
            close(end);
            self.gone = true;
            return None;
        }
        let mut msg = [0u8; MSG_MAX];
        let mut cancelled = false;
        loop {
            match self.sess.wait(&mut msg, 0) {
                Next::Event(FromServer::Pushed { id, status }) => {
                    if status != 0 {
                        self.failed("подсеанс", status as i64 as u64);
                        return None;
                    }
                    return (!cancelled).then_some(id);
                }
                Next::Event(FromServer::Line(text)) => self.keep(text),
                Next::Event(FromServer::Eof) => self.eof = true,
                Next::Event(FromServer::Intr) => {
                    self.interrupted();
                    cancelled = true;
                }
                Next::Closed => {
                    self.gone = true;
                    return None;
                }
                _ => {}
            }
        }
    }

    /// Запуск звена: пул на запуск (у оболочки — с TERMINATE: им завершается дерево программы),
    /// конец подсеанса (`session`) и потоки (`streams`: конец и роль), журнал, часы, монитору —
    /// кошелёк, `run` — запрошенное. Отказ — статус; всё, что не ушло, закрыто (концы тоже).
    fn spawn(&self, st: &Stage<'_>, session: Option<u64>, streams: &[(u64, u16)]) -> Result<Child, u64> {
        let given: [u64; 4] = [session.unwrap_or(0), 0, 0, 0];
        let close_given = || {
            for &h in given.iter().chain(streams.iter().map(|s| &s.0)) {
                if h != 0 {
                    close(h);
                }
            }
        };
        // Модулю доступны только обычные потоки и часы. В частности,
        // `+std` дал бы ссылку с MANAGE на собственный процесс.
        if st.name == "wasm" && (st.extra.std || st.extra.devices || st.extra.log
            || st.extra.diag != 0 || st.extra.trace)
        {
            close_given();
            return Err(Error::AccessDenied.status() as u64);
        }
        let quota = if session.is_some() { &RUN_QUOTA } else { &RUN_QUOTA_STREAM };
        let p = syscall8(
            sys::POOL_CREATE,
            [self.pool, RUN_LIMIT, 0, quota.as_ptr() as u64, quota.len() as u64, 0, 0, 0],
        );
        if p[0] != 0 {
            close_given();
            return Err(p[0]);
        }
        let pool = p[1];
        // Программе — пул без TERMINATE (ALLOC).
        let own = new_handle(syscall(sys::HANDLE_DUP, [pool, u64::from(rights::WRITE | rights::TRANSFER), 0, 0]));
        let end = match session {
            Some(s) => narrow(s, rights::READ | rights::WRITE | rights::TRANSFER),
            None => 0,
        };
        if own == 0 || (session.is_some() && end == 0) {
            for h in [own, end, pool] {
                close(h);
            }
            for &(h, _) in streams {
                close(h);
            }
            return Err(Error::NoResources.status() as u64);
        }
        let mut caps = [0u32; SPAWN_CAPS];
        let mut roles = 0u32;
        let mut n = 0;
        let mut add = |h: u64, r: u16| {
            if h != 0 && n < SPAWN_CAPS {
                caps[n] = h as u32;
                roles = role::with(roles, n, r);
                n += 1;
            }
        };
        add(own, role::NONE);
        add(end, role::NONE);
        for &(h, r) in streams {
            add(h, r);
        }
        let log_rights = if st.wallet || st.extra.log { rights::WRITE | rights::READ } else { rights::WRITE };
        let diag_rights = if st.wallet { rights::READ | rights::INSPECT } else { st.extra.diag };
        let trace = st.wallet || st.extra.trace;
        for (h, mask, wanted) in [
            (self.log, log_rights | rights::TRANSFER, true),
            (self.clock, rights::READ | rights::TRANSFER, true),
            (self.diag, diag_rights | rights::TRANSFER, diag_rights != 0),
            (self.trace, rights::READ | rights::TRANSFER, trace),
            (self.devices, rights::INSPECT | rights::TRANSFER, st.extra.devices),
        ] {
            if h != 0 && wanted {
                add(new_handle(syscall(sys::HANDLE_DUP, [h, u64::from(mask), 0, 0])), role::NONE);
            }
        }
        let setup = if st.extra.std {
            let Some((tx, rx)) = aid_sys::runtime::Setup::prepare() else {
                for &h in &caps[..n] {
                    close(u64::from(h));
                }
                close(pool);
                return Err(Error::NoResources.status() as u64);
            };
            add(rx, role::NONE);
            Some(tx)
        } else {
            None
        };
        if st.name == "wasm" {
            let Some(module) = aid_sys::wasm::source(self.pkg, None) else {
                for &h in &caps[..n] {
                    close(u64::from(h));
                }
                close(pool);
                return Err(Error::NotFound.status() as u64);
            };
            // Последняя запись — только чтение; обычные каналы
            // и роли aid.stream до неё переданы без изменений.
            add(module, role::NONE);
        }
        let Some(block) = SpawnBlock::with_roles(st.args.as_bytes(), roles) else {
            for &h in &caps[..n] {
                close(u64::from(h));
            }
            close(pool);
            return Err(Error::InvalidArgs.status() as u64);
        };
        let r = syscall8(
            sys::PROCESS_SPAWN,
            [
                self.pkg,
                st.name.as_ptr() as u64,
                st.name.len() as u64,
                caps.as_ptr() as u64,
                seal::spawn_count(n, ((1u32 << n) - 1) as u16),
                0,
                0,
                block.addr(),
            ],
        );
        if r[0] != 0 {
            // Целиком или никак: перемещаемое осталось у оболочки.
            for &h in &caps[..n] {
                close(u64::from(h));
            }
            close(pool);
            return Err(r[0]);
        }
        // Если начальная настройка сорвалась, aid-std получит закрытие канала
        // и выйдет с ошибкой. Оболочка по-прежнему наблюдает за процессом.
        if let Some(tx) = setup {
            let [_, online, _, _] = call1(sys::TOPOLOGY_INFO, self.topo);
            tx.finish(r[1], online, quota[aid_abi::pool::THREAD]);
        } else if trace && self.trace != 0 {
            // С `Trace` нужен собственный процесс для отображения буфера.
            let mask = rights::MANAGE | rights::INSPECT | rights::TRANSFER;
            let me = new_handle(syscall(sys::HANDLE_DUP, [r[1], u64::from(mask), 0, 0]));
            if me != 0 && syscall(sys::HANDLE_GIVE, [r[1], me, seal::GIVE, 0])[0] != 0 {
                close(me);
            }
        }
        Ok(Child {
            process: r[1],
            thread: r[2],
            pool,
        })
    }

    /// Поток ошибок звена (конец `end`): всё, что в нём есть, — в терминал. `false` — поток
    /// кончился (конец закрыт).
    fn relay(&mut self, end: u64) -> bool {
        let mut msg = [0u8; DATA_MAX];
        loop {
            let r = syscall8(sys::CHANNEL_READ, [end, msg.as_mut_ptr() as u64, DATA_MAX as u64, 0, 0, 0, 0, 0]);
            if r[0] as i64 == Error::WouldBlock.status() {
                return true;
            }
            let data = if r[0] == 0 { stream::parse(&msg[..(r[1] as usize).min(DATA_MAX)], r[2] as usize).ok() } else { None };
            match data {
                Some(d) => self.gone |= !self.sess.write(d),
                None => {
                    close(end);
                    return false;
                }
            }
        }
    }

    /// Конвейер работает: ждать выхода всех звеньев и снятия подсеанса `id` (В-Э4-3), пересылая
    /// потоки звеньев в терминал. Ctrl+C у первого (`CHILD_INTR`) или у оболочки (подсеанс уже
    /// снят, а звенья живы) — срок `INTR_GRACE_NS`; не вышли или второй Ctrl+C — завершить их
    /// деревья. Строки, пришедшие оболочке, — запомнить; `EOF` — выйти после.
    fn wait_children(&mut self, stages: &[Stage<'_>], children: &mut [Option<Child>; STAGES_MAX], errs: &mut [(u64, u64); RELAYS], id: u32) {
        let k = stages.len();
        let port = self.sess.port();
        // Ключи пакетов этого запуска: выходы звеньев и потоки ошибок.
        self.runs += 1;
        let base = KEY_SESSION + self.runs * KEYS_PER_RUN;
        let mut bound = true;
        for (i, c) in children.iter().enumerate() {
            if let Some(c) = c {
                bound &= syscall(sys::PORT_BIND, [port, c.process, base + i as u64, 0])[0] == 0;
            }
        }
        for (i, e) in errs.iter_mut().enumerate() {
            if e.0 != 0 && syscall(sys::PORT_BIND, [port, e.0, base + (STAGES_MAX + i) as u64, 0])[0] != 0 {
                close(e.0);
                e.0 = 0;
            }
        }
        let mut msg = [0u8; MSG_MAX];
        let mut codes: [Option<i32>; STAGES_MAX] = [None; STAGES_MAX];
        let alive = |codes: &[Option<i32>; STAGES_MAX], children: &[Option<Child>; STAGES_MAX]| {
            (0..k).any(|i| children[i].is_some() && codes[i].is_none())
        };
        // Подсеанс снят, почему оболочка завершила программы (не завершала — пусто).
        let (mut popped, mut killed) = (false, "");
        // Срок после Ctrl+C (0 — не взведён) и когда перестать ждать снятия подсеанса.
        let (mut deadline, mut pop_by) = (0u64, u64::MAX);
        if !alive(&codes, children) {
            pop_by = self.now().saturating_add(POP_WAIT_NS);
        }
        while bound && !self.gone && (alive(&codes, children) || (!popped && self.now() < pop_by)) {
            let now = self.now();
            let running = alive(&codes, children);
            if running && deadline != 0 && now >= deadline {
                if self.kill_all(children, &codes) {
                    killed = "не вышла за 2 с после Ctrl+C, завершена";
                }
                deadline = 0;
                continue;
            }
            let wake = match (running, deadline) {
                (true, 0) => 0,
                (true, d) => d.saturating_sub(now).max(1),
                (false, _) => pop_by.saturating_sub(now).max(1),
            };
            let interrupted = match self.sess.wait(&mut msg, wake) {
                Next::Other { key: kk, info } if kk >= base && kk < base + KEYS_PER_RUN => {
                    let i = (kk - base) as usize;
                    if i < STAGES_MAX {
                        if let Some(c) = &children[i]
                            && codes[i].is_none()
                            && process_dead(c.process)
                        {
                            codes[i] = Some(port::value(info) as i32);
                            if !alive(&codes, children) {
                                pop_by = self.now().saturating_add(POP_WAIT_NS);
                            }
                        }
                    } else if errs[i - STAGES_MAX].0 != 0 && !self.relay(errs[i - STAGES_MAX].0) {
                        errs[i - STAGES_MAX].0 = 0;
                    }
                    false
                }
                Next::Event(FromServer::ChildIntr(i)) => {
                    self.interrupted();
                    i == id
                }
                Next::Event(FromServer::Intr) => {
                    self.interrupted();
                    popped
                }
                Next::Event(FromServer::Popped(p)) => {
                    popped |= p == id;
                    false
                }
                Next::Event(FromServer::Line(text)) => {
                    self.keep(text);
                    false
                }
                Next::Event(FromServer::Eof) => {
                    self.eof = true;
                    false
                }
                Next::Closed => {
                    self.gone = true;
                    false
                }
                _ => false,
            };
            if interrupted && alive(&codes, children) {
                if deadline != 0 {
                    // Второй Ctrl+C — не ждать.
                    if self.kill_all(children, &codes) {
                        killed = "второй Ctrl+C, завершена сразу";
                    }
                    deadline = 0;
                } else {
                    deadline = self.now().saturating_add(INTR_GRACE_NS).max(1);
                }
            }
        }
        // Остаток потоков ошибок — в терминал, привязки — снять.
        for e in errs.iter_mut() {
            if e.0 != 0 {
                self.relay(e.0);
                syscall(sys::PORT_BIND, [0, e.0, 0, 0]);
                close(e.0);
                e.0 = 0;
            }
        }
        for c in children.iter().flatten() {
            syscall(sys::PORT_BIND, [0, c.process, 0, 0]);
            for h in [c.process, c.thread, c.pool] {
                close(h);
            }
        }
        let mut d = [0u8; 21];
        if !bound {
            self.say(&[stages[k - 1].name, ": не дождаться — выход не привязан к порту\n"]);
        }
        for (i, code) in codes.iter().enumerate().take(k) {
            let last = i + 1 == k;
            match *code {
                Some(0) | None => {}
                Some(c) if !last && c == aid_abi::exit::HANGUP => {}
                Some(c) if !killed.is_empty() && c == aid_abi::exit::KILLED => {
                    self.say(&[stages[i].name, ": код ", signed(i64::from(c), &mut d), " — ", killed, "\n"]);
                }
                Some(c) => self.say(&[stages[i].name, ": код ", signed(i64::from(c), &mut d), "\n"]),
            }
        }
        for c in children.iter_mut() {
            *c = None;
        }
    }

    /// Завершить деревья ещё живых звеньев: ответ — завершение началось хоть у одного процесса.
    fn kill_all(&self, children: &[Option<Child>; STAGES_MAX], codes: &[Option<i32>; STAGES_MAX]) -> bool {
        let mut any = false;
        for (c, code) in children.iter().zip(codes) {
            if let Some(c) = c
                && code.is_none()
            {
                any |= self.kill(c.pool);
            }
        }
        any
    }

    /// `caps`: свои capabilities (`HANDLE_LIST`, В-Э4-4) — что оболочке дали и что из этого она
    /// может передать дальше.
    fn caps(&mut self) {
        use aid_abi::handle_list::RECORD;
        let mut list = [0u8; RECORD * 32];
        let [st, got, _, _] = syscall(sys::HANDLE_LIST, [list.as_mut_ptr() as u64, list.len() as u64, 0, 0]);
        let mut out = Text { buf: [0; 4096], len: 0 };
        if st != 0 || aid_diag::view::caps(&mut out, &list[..(got as usize * RECORD).min(list.len())]).is_err() {
            self.say(&["caps: HANDLE_LIST не удался\n"]);
            return;
        }
        self.gone |= !self.sess.write(&out.buf[..out.len]);
    }

    /// Завершить дерево программы (её пул): ответ — завершение началось хоть у одного процесса
    /// (программа могла успеть выйти сама).
    fn kill(&self, pool: u64) -> bool {
        let [st, count, _, _] = syscall(sys::PROCESS_TERMINATE, [pool, aid_abi::exit::KILLED as u64, 0, 0]);
        st == 0 && count != 0
    }
}

/// Процесс завершён (событие о завершении — не запоздавший пакет).
fn process_dead(h: u64) -> bool {
    let [st, state, _, _] = call1(sys::PROCESS_INFO, h);
    st == 0 && state == aid_abi::process_state::DEAD
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на стартовое сообщение (его кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(session), Some(clock), Some(topo)) = (
        info.find(obj::LOG),
        info.find(obj::CHANNEL),
        info.find(obj::CLOCK),
        info.find(obj::TOPOLOGY),
    ) else {
        exit(91)
    };
    let h = |kind| info.find(kind).map_or(0, u64::from);
    let log = u64::from(log);
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    let Some(sess) = Session::open(u64::from(session), port, KEY_SESSION, HELLO_WAIT_NS).filter(|_| port != 0) else {
        write(log, "shell: сеанс терминала не начат (нет HELLO от tty)");
        exit(92)
    };
    let mut sh = Shell {
        sess,
        directory: info.find(obj::ENDPOINT).map(|d| aidfs_client::Reference::from_handle(u64::from(d))),
        ahead: [0; AHEAD_BYTES],
        ahead_len: 0,
        eof: false,
        gone: false,
        runs: 0,
        clock: u64::from(clock),
        topo: u64::from(topo),
        power: h(obj::POWER),
        log,
        log_read: if call1(sys::HANDLE_INSPECT, log)[2] & u64::from(rights::READ) != 0 { log } else { 0 },
        pool: h(obj::POOL),
        pkg: h(obj::BOOT_PACKAGE),
        diag: h(obj::DIAG),
        trace: h(obj::TRACE),
        devices: h(obj::DEVICES),
    };
    write(sh.log, "shell: оболочка запущена");
    // Читатель строк: набранное до приглашения (в том числе пока шла прежняя оболочка) — сюда;
    // историю строк ведёт `tty` (↑/↓, Э4).
    sh.sess.mode(session::MODE_LINE, session::HISTORY | session::COMPLETE);
    sh.say(&["оболочка AID — help для списка команд\n"]);
    let mut msg = [0u8; MSG_MAX];
    let mut line = [0u8; LINE_MAX];
    // Приглашение названо и строка ещё не пришла.
    let mut prompted = false;
    loop {
        // Набранное, пока шла команда, — раньше нового приглашения.
        let len = match sh.take_ahead(&mut line) {
            Some(len) => len,
            None => {
                if sh.gone {
                    exit(2);
                }
                if sh.eof {
                    sh.say(&["до свидания\n"]);
                    exit(0);
                }
                // Приглашение — только когда ждать нечего: строка, набранная заранее и уже
                // лежащая в канале, выполняется без него (иначе оно мелькнуло бы перед её
                // выводом). Опрос — срок в 1 нс.
                let event = match sh.sess.wait(&mut msg, 1) {
                    Next::Timeout => {
                        if !prompted {
                            sh.sess.prompt(PROMPT);
                            prompted = true;
                        }
                        sh.sess.wait(&mut msg, 0)
                    }
                    event => event,
                };
                match event {
                    Next::Event(FromServer::Line(text)) => {
                        line[..text.len()].copy_from_slice(text.as_bytes());
                        text.len()
                    }
                    Next::Event(FromServer::Eof) => {
                        sh.eof = true;
                        continue;
                    }
                    // Строка ещё набирается: приглашение уже стоит.
                    Next::Event(FromServer::Tab { rev, cursor, text }) => {
                        sh.complete(rev, cursor, text);
                        continue;
                    }
                    // Ctrl+C: строку `tty` уже сбросил — новое приглашение.
                    Next::Event(FromServer::Intr) => {
                        sh.interrupted();
                        prompted = false;
                        continue;
                    }
                    Next::Closed => exit(2),
                    // Прочие события сеанса и запоздавшие пакеты потомков — не сюда.
                    _ => continue,
                }
            }
        };
        prompted = false;
        let text = core::str::from_utf8(&line[..len]).unwrap_or("");
        if !sh.run(text.trim()) {
            exit(0);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
