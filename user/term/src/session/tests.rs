// SPDX-License-Identifier: Apache-2.0
use std::collections::VecDeque;

use aid_abi::term::key;
use aid_abi::term::session::Key;

use super::*;
use crate::oracle::Screen;

/// Поддельные каналы: очереди отправленного автоматом, закрытия, принятые дескрипторы.
struct Fake {
    queues: Vec<(Ep, VecDeque<Vec<u8>>)>,
    /// Сообщений в очереди канала не больше.
    cap: usize,
    /// Собеседник этих точек ушёл: отправка — `Gone`.
    gone: Vec<Ep>,
    closed: Vec<Ep>,
    adopted: Vec<(Source, Ep)>,
    /// `adopt` отказывает (не канал, не те права).
    refuse: bool,
    timer: Option<u64>,
    notes: Vec<Note>,
}

impl Fake {
    fn new() -> Fake {
        Fake { queues: Vec::new(), cap: 16, gone: Vec::new(), closed: Vec::new(), adopted: Vec::new(), refuse: false, timer: None, notes: Vec::new() }
    }

    fn queue(&mut self, ep: Ep) -> &mut VecDeque<Vec<u8>> {
        if !self.queues.iter().any(|(e, _)| *e == ep) {
            self.queues.push((ep, VecDeque::new()));
        }
        &mut self.queues.iter_mut().find(|(e, _)| *e == ep).expect("очередь").1
    }

    /// Собеседник прочёл всё, что ему отправлено.
    fn take(&mut self, ep: Ep) -> Vec<Vec<u8>> {
        self.queue(ep).drain(..).collect()
    }
}

impl Io for Fake {
    fn send(&mut self, ep: Ep, msg: &[u8]) -> Sent {
        assert!(!self.closed.contains(&ep), "отправка закрытой точке {ep:?}");
        assert!(!msg.is_empty() && msg.len() <= DATA_MAX);
        if self.gone.contains(&ep) {
            return Sent::Gone;
        }
        let cap = self.cap;
        let q = self.queue(ep);
        if q.len() >= cap {
            return Sent::Full;
        }
        q.push_back(msg.to_vec());
        Sent::Ok
    }

    fn close(&mut self, ep: Ep) {
        assert!(!self.closed.contains(&ep), "двойное закрытие {ep:?}");
        self.closed.push(ep);
        self.queues.retain(|(e, _)| *e != ep);
        self.gone.retain(|e| *e != ep);
    }

    fn adopt(&mut self, from: Source, ep: Ep) -> bool {
        if self.refuse {
            return false;
        }
        self.closed.retain(|e| *e != ep);
        self.adopted.push((from, ep));
        true
    }

    fn timer(&mut self, deadline: Option<u64>) {
        self.timer = deadline;
    }

    fn note(&mut self, note: Note) {
        self.notes.push(note);
    }
}

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

const ROOT: Ep = Ep::Session(0, 0);

/// Сервер с поддельными каналами.
struct Rig {
    s: Box<Server>,
    io: Fake,
    now: u64,
}

impl Rig {
    fn new() -> Rig {
        let mut r = Rig { s: Box::new(Server::new()), io: Fake::new(), now: 1_000 };
        r.s.start(&mut r.io, false);
        r
    }

    /// Терминал 0 с устройством (`flags`, `cols`) и корневым сеансом — читателем строк;
    /// приветствия прочитаны.
    fn booted(flags: u8, cols: u16) -> Rig {
        let mut r = Rig::new();
        assert!(r.ctl(ToTty::Device { terminal: 0, handle: 7 }));
        r.info(0, flags, cols);
        // Экран — с начала строки, как на порту со щитом (`GUARDED`): перевод строки перед первым
        // выводом проверяет свой тест.
        r.s.terms[0].term.home();
        assert!(r.ctl(ToTty::Session { terminal: 0, handle: 8 }));
        r.settle();
        assert_eq!(r.client(ROOT), [format!("{:?}", FromServer::Hello(Hello { kind: device::UART, caps: flags & 1, cols, rows: 24, id: 1 }))]);
        assert_eq!(r.control(), [FromTty::Ready { terminals: 3 }, FromTty::Opened { terminal: 0, id: 1 }]);
        r.reads(ROOT);
        r
    }

    /// Сеанс объявил себя читателем строк (`MODE LINE`).
    fn reads(&mut self, ep: Ep) {
        self.cli(ep, FromClient::Mode { mode: session::MODE_LINE, flags: 0 });
    }

    fn ctl(&mut self, m: ToTty) -> bool {
        let mut b = [0u8; 16];
        let n = m.encode(&mut b).expect("сообщение");
        self.s.control(&mut self.io, &b[..n], 0)
    }

    fn dev(&mut self, t: u8, m: FromDriver<'_>) {
        let mut b = [0u8; 512];
        let n = m.encode(&mut b).expect("сообщение");
        self.s.device(&mut self.io, t, &b[..n], 0, self.now);
    }

    fn info(&mut self, t: u8, flags: u8, cols: u16) {
        self.dev(t, FromDriver::Info(device::Info { kind: device::UART, flags, cols, rows: 24, chunk: 0 }));
    }

    fn input(&mut self, bytes: &[u8]) {
        self.dev(0, FromDriver::Input(bytes));
    }

    fn cli(&mut self, ep: Ep, m: FromClient<'_>) {
        let Ep::Session(t, slot) = ep else { panic!("не сеанс") };
        let mut b = [0u8; DATA_MAX];
        let n = m.encode(&mut b).expect("сообщение");
        assert!(self.s.accepts(ep), "буфер терминала полон");
        self.s.session(&mut self.io, t, slot, &b[..n], usize::from(m == FromClient::Push));
    }

    fn write(&mut self, ep: Ep, text: &str) {
        self.cli(ep, FromClient::Write(text.as_bytes()));
    }

    fn settle(&mut self) {
        assert!(self.s.settle(&mut self.io));
    }

    /// Что прочёл клиент сеанса.
    fn client(&mut self, ep: Ep) -> Vec<String> {
        self.io.take(ep).iter().map(|m| format!("{:?}", session::parse_from_server(m, 0).expect("сообщение сеанса"))).collect()
    }

    /// Что прочёл init.
    fn control(&mut self) -> Vec<FromTty> {
        self.io.take(Ep::Control).iter().map(|m| control::parse_from_tty(m, 0).expect("сообщение управления")).collect()
    }

    /// Что получило устройство после `settle`: данные `OUTPUT` подряд, барьер — `<B>`.
    fn out(&mut self, t: u8) -> String {
        self.settle();
        let mut text = String::new();
        for m in self.io.take(Ep::Device(t)) {
            match device::parse_to_driver(&m, 0).expect("сообщение устройству") {
                ToDriver::Output(d) => text.push_str(&show(d)),
                ToDriver::Barrier => text.push_str("<B>"),
            }
        }
        text
    }

    /// Подсеанс поверх `from` — читатель строк; ответ — его точка (приветствия прочитаны).
    fn push(&mut self, from: Ep, id: u32) -> Ep {
        let child = self.push_quiet(from, id);
        self.reads(child);
        child
    }

    /// Подсеанс поверх `from`, ввода не читающий (программа без `MODE` и `PROMPT`).
    fn push_quiet(&mut self, from: Ep, id: u32) -> Ep {
        let before = self.io.adopted.len();
        self.cli(from, FromClient::Push);
        let (_, child) = *self.io.adopted.get(before).expect("подсеанс принят");
        assert_eq!(self.client(from), [format!("{:?}", FromServer::Pushed { id, status: 0 })]);
        assert_eq!(self.client(child).len(), 1, "HELLO подсеанса");
        child
    }
}

fn line(text: &str) -> String {
    format!("{:?}", FromServer::Line(text))
}

fn msg(m: FromServer<'_>) -> String {
    format!("{m:?}")
}

const ANSI: u8 = device::ANSI;

#[test]
fn hello_is_first_and_waits_for_device_info() {
    let mut r = Rig::new();
    assert!(r.ctl(ToTty::Session { terminal: 0, handle: 8 }));
    r.settle();
    // Устройство ещё не назвалось: сеанс открыт (init знает), приветствия нет.
    assert_eq!(r.control(), [FromTty::Ready { terminals: 3 }, FromTty::Opened { terminal: 0, id: 1 }]);
    assert_eq!(r.client(ROOT), Vec::<String>::new());
    assert!(r.ctl(ToTty::Device { terminal: 0, handle: 7 }));
    assert_eq!(r.io.adopted, [(Source::Given(8), ROOT), (Source::Given(7), Ep::Device(0))]);
    r.info(0, ANSI | device::HAS_BREAK, 100);
    let hello = Hello { kind: device::UART, caps: session::CAP_ANSI, cols: 100, rows: 24, id: 1 };
    assert_eq!(r.client(ROOT), [msg(FromServer::Hello(hello))]);
    // Устройство обязано назваться первым.
    let mut r = Rig::new();
    assert!(r.ctl(ToTty::Device { terminal: 1, handle: 7 }));
    r.dev(1, FromDriver::Input(b"x"));
    assert_eq!(r.io.notes, [Note::Violation(Ep::Device(1), Violation::Op)]);
    assert_eq!(r.io.closed, [Ep::Device(1)]);
    r.settle();
    assert_eq!(r.control()[1..], [FromTty::HungUp { terminal: 1, reason: control::DEVICE_GONE }]);
}

#[test]
fn typed_line_is_echoed_edited_and_delivered() {
    let mut r = Rig::booted(ANSI, 80);
    r.input(b"ab\x7fc\r");
    // Строка без приглашения — с текущего места: курсор показан (после смены устройства его
    // видимость неизвестна), правее и ниже — чисто. Стирание — шагом назад.
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[Jab\x08 \x08c\r\n"));
    assert_eq!(r.client(ROOT), [line("ac")]);
    // Ctrl+D на пустой строке — EOF, на непустой — ничего; Ctrl+U стирает строку.
    r.input(b"\x04x\x04y\x15z\r");
    assert_eq!(r.out(0), show(b"\x1b[Jxy\x08\x08  \x08\x08z\r\n"));
    assert_eq!(r.client(ROOT), [msg(FromServer::Eof), line("z")]);
    // Знак шире столбца стирается по ширине; знак с комбинирующим — вместе с ним, по ширине
    // самого знака.
    r.input("a中\x7f".as_bytes());
    assert_eq!(r.out(0), show("\x1b[Ja中\x08\x08  \x08\x08".as_bytes()));
    r.input("е\u{301}".as_bytes());
    assert_eq!(r.out(0), show("е\u{301}".as_bytes()));
    r.input(b"\x7f\r");
    assert_eq!(r.out(0), show(b"\x08 \x08\r\n"));
    assert_eq!(r.client(ROOT), [line("a")]);
}

#[test]
fn prompt_is_drawn_and_survives_foreign_output() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Prompt("> "));
    // Строка ввода: курсор показан, правее и ниже — чисто, приглашение.
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[J> "));
    r.input(b"ls");
    assert_eq!(r.out(0), "ls");
    // Вывод при открытой строке: строка снята, вывод, строка заново.
    r.write(ROOT, "job done\n");
    assert_eq!(r.out(0), show(b"\x1b[G\x1b[Kjob done\r\n\x1b[J> ls"));
    // Вывод без перевода строки — приглашение с новой строки; несколько кусков — одна перерисовка.
    r.write(ROOT, "tick");
    r.write(ROOT, "tock");
    assert_eq!(r.out(0), show(b"\x1b[G\x1b[Kticktock\r\n\x1b[J> ls"));
    // Вывод, который ничего не напечатал, строку с места не сдвигает.
    r.write(ROOT, "\x1b]0;title\x07");
    assert_eq!(r.out(0), show(b"\x1b[G\x1b[K\x1b[J> ls"));
    r.input(b"\r");
    assert_eq!(r.out(0), show(b"\r\n"));
    assert_eq!(r.client(ROOT), [line("ls")]);
    // Приглашение после вывода без перевода строки — с новой строки; набранное заранее — за ним.
    r.write(ROOT, "partial");
    r.input(b"ty");
    r.cli(ROOT, FromClient::Prompt("@> "));
    assert_eq!(r.out(0), show(b"partial\x1b[Jty\x1b[8G\x1b[K\r\n\x1b[J\\@> ty"));
}

#[test]
fn stale_text_never_poses_as_typed() {
    // Программа оставила текст в строке и вернула курсор в её начало: приглашение оболочки
    // встаёт поверх, а остаток выглядел бы набранной командой.
    let mut r = Rig::booted(ANSI, 80);
    let mut screen = Screen::new(true, false, 80);
    let mut see = |r: &mut Rig| {
        r.settle();
        for m in r.io.take(Ep::Device(0)) {
            if let ToDriver::Output(d) = device::parse_to_driver(&m, 0).expect("сообщение") {
                screen.message(d).expect("экран");
            }
        }
        screen.term.text_from(screen.term.row, 0)
    };
    r.write(ROOT, "ok\nxx rm -rf /\r");
    assert_eq!(see(&mut r), "xxrm-rf/");
    r.cli(ROOT, FromClient::Prompt("> "));
    assert_eq!(see(&mut r), ">");
    // То же с набором без приглашения и с текстом строкой ниже.
    r.input(b"\r");
    r.write(ROOT, "top\nbelow\x1b[A\r");
    assert_eq!(see(&mut r), "topbelow");
    r.input(b"a");
    assert_eq!(see(&mut r), "a");
}

#[test]
fn wrapped_line_is_erased_across_rows() {
    let mut r = Rig::booted(ANSI, 4);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"abc");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[J> abc"));
    // «c» — одна на второй строке экрана, где она встала, известно: шагом назад там же.
    r.input(b"\x7f");
    assert_eq!(r.out(0), show(b"\x08 \x08"));
    // «b» — на строке выше: вверх и в её столбец, стереть до конца экрана; «a» — шагом.
    r.input(b"\x7f\x7f");
    assert_eq!(r.out(0), show(b"\x1b[A\x1b[4G\x1b[J\x08 \x08"));
    // Широкий знак, ушедший на новую строку экрана, стирается шагом назад от того места, где он
    // встал (обе его клетки), — не до столбца соседа сверху; следующий — уже строкой выше.
    let mut r = Rig::booted(ANSI, 3);
    r.input("a中中".as_bytes());
    assert_eq!(r.out(0), show("\x1b[?25h\x1b[Ja中中".as_bytes()));
    r.input(b"\x7f");
    assert_eq!(r.out(0), show(b"\x08\x08  \x08\x08"));
    r.input(b"\x7f");
    assert_eq!(r.out(0), show(b"\x1b[A\x1b[2G\x1b[J"));
    assert_eq!(r.s.terms[0].term.cursor(), (1, false));
}

#[test]
fn cursor_edits_redraw_from_the_edit_point_and_return_the_cursor() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"abcd");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[J> abcd"));
    // ← ←: шагом назад; знак у курсора — хвост заново, курсор — за вставленным.
    r.input(b"\x1b[D\x1b[D");
    assert_eq!(r.out(0), show(b"\x08\x08"));
    r.input(b"X");
    assert_eq!(r.out(0), show(b"Xcd\x08\x08"));
    // Delete — знак у курсора, остаток прежнего — пробелом; Home и End; Ctrl+K — до конца.
    r.input(b"\x1b[3~");
    assert_eq!(r.out(0), show(b"d \x08\x08"));
    r.input(b"\x1b[H");
    assert_eq!(r.out(0), show(b"\x08\x08\x08"));
    // Вправо — CHA к запомненному месту, не перепечаткой (как встанут знаки заново, решает и
    // `Guard` ядра).
    r.input(b"\x1b[F");
    assert_eq!(r.out(0), show(b"\x1b[7G"));
    r.input(b"\x01\x1b[C\x0b");
    assert_eq!(r.out(0), show(b"\x08\x08\x08\x08\x1b[4G   \x08\x08\x08"));
    // Enter при курсоре внутри строки: строка — целиком, перевод строки — после неё.
    r.input(b"\x1b[D");
    r.out(0);
    r.input(b"\r");
    assert_eq!(r.out(0), show(b"\x1b[4G\r\n"));
    assert_eq!(r.client(ROOT), [line("a")]);
    // Знак с комбинирующим — одна клетка: ← проходит его целиком.
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input("е\u{301}x\x1b[D\x1b[D".as_bytes());
    assert_eq!(r.s.terms[0].line.cursor(), 0);
}

#[test]
fn plain_terminal_has_no_cursor_inside_the_line() {
    // Простой терминал: стрелки не двигают курсор (показать его там нечем), Home — тоже.
    let mut r = Rig::booted(0, 80);
    r.input(b"ab\x1b[D\x01c\r");
    assert_eq!(r.client(ROOT), [line("abc")]);
}

#[test]
fn history_recalls_lines_and_keeps_the_draft() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    r.input(b"one\rtwo\r");
    assert_eq!(r.client(ROOT), [line("one"), line("two")]);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.out(0);
    // Начатая строка — черновик; ↑ ↑ — «two», «one»; дальше старее нет; ↓ ↓ — черновик.
    r.input(b"dr\x1b[A");
    assert_eq!(r.out(0), show(b"dr\x08\x08two"));
    r.input(b"\x1b[A\x1b[A");
    assert_eq!(r.out(0), show(b"\x08\x08\x08one"));
    r.input(b"\x1b[B\x1b[B");
    assert_eq!(r.out(0), show(b"\x08\x08\x08two\x08\x08\x08dr \x08"));
    assert_eq!(r.s.terms[0].line.text(), "dr");
    // Вызванная и правленая строка уходит как набранная; повтор новейшей в историю не идёт.
    r.input(b"\x15\x1b[A!\r\x1b[A");
    assert_eq!(r.client(ROOT), [line("two!")]);
    assert_eq!(r.s.terms[0].line.text(), "two!");
    r.input(b"\x15two!\r\x15\x1b[A\x1b[A");
    assert_eq!(r.client(ROOT), [line("two!")]);
    assert_eq!(r.s.terms[0].line.text(), "two");
}

#[test]
fn hidden_line_waiting_for_channel_space_never_enters_history() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    r.input(b"visible\r");
    assert_eq!(r.client(ROOT), [line("visible")]);
    r.io.cap = 0;
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY | session::ECHO_OFF });
    r.input(b"hidden\r");
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    r.io.cap = 16;
    r.s.writable(&mut r.io, ROOT);
    assert_eq!(r.client(ROOT), [line("hidden")]);
    r.input(b"\x1b[A");
    assert_eq!(r.s.terms[0].line.text(), "visible");
}

#[test]
fn hidden_input_is_discarded_when_reader_leaves() {
    let mut r = Rig::booted(ANSI, 80);
    let child = r.push(ROOT, 2);
    r.io.cap = 0;
    r.cli(child, FromClient::Mode { mode: session::MODE_LINE, flags: session::ECHO_OFF });
    r.input(b"hidden\rpart");
    r.io.cap = 16;
    assert!(r.s.closed(&mut r.io, child));
    r.settle();
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(2))]);
    assert!(!r.out(0).contains("part"));
    r.input(b"ok\r");
    assert_eq!(r.client(ROOT), [line("ok")]);
}

#[test]
fn change_reader_preserves_only_visible_input_in_order() {
    let mut r = Rig::booted(ANSI, 80);
    let child = r.push(ROOT, 2);
    r.io.cap = 0;
    r.input(b"first\r");
    r.cli(child, FromClient::Mode { mode: session::MODE_LINE, flags: session::ECHO_OFF });
    r.input(b"hidden\r\x04");
    r.reads(child);
    r.input(b"second\r\x04");
    r.io.cap = 16;
    assert!(r.s.closed(&mut r.io, child));
    r.settle();
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(2)), line("first"), line("second"), msg(FromServer::Eof)]);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::ECHO_OFF });
    r.input(b"part");
    let next = r.push(ROOT, 3);
    r.input(b"ok\r");
    assert_eq!(r.client(next), [line("ok")]);
}

#[test]
fn incomplete_vt_sequence_cannot_consume_input_of_next_reader() {
    let mut r = Rig::booted(ANSI, 80);
    r.input(b"start\x1b[");
    let child = r.push(ROOT, 2);
    r.input(b"end\r");
    assert_eq!(r.client(child), [line("startend")]);
}

#[test]
fn replacement_device_starts_a_new_input_stream_and_reports_size() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.input(b"\x1b[");
    assert!(r.s.closed(&mut r.io, Ep::Device(0)));
    assert!(r.ctl(ToTty::Device { terminal: 0, handle: 10 }));
    r.info(0, ANSI, 120);
    r.input(b"A");
    assert_eq!(r.client(ROOT), [
        msg(FromServer::Resize { cols: 120, rows: 24 }),
        msg(FromServer::Redraw),
        msg(FromServer::Key(Key { code: key::CHAR, mods: 0, ch: 'A' as u32 })),
    ]);
}

#[test]
fn history_never_takes_hidden_lines_or_crosses_sessions() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    r.input(b"visible\r");
    // Пароль (эхо выключено): в историю — нет.
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY | session::ECHO_OFF });
    r.input(b"secret\r");
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    r.input(b"\x1b[A");
    assert_eq!(r.s.terms[0].line.text(), "visible");
    r.input(b"\x1b[A");
    assert_eq!(r.s.terms[0].line.text(), "visible", "старше — ничего");
    r.input(b"\x15");
    assert_eq!(r.client(ROOT), [line("visible"), line("secret")]);
    // Подсеанс со своей историей пуст; снят — новый подсеанс в том же слоте чужого не видит.
    let child = r.push(ROOT, 2);
    r.cli(child, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    r.input(b"\x1b[A");
    assert_eq!(r.s.terms[0].line.text(), "");
    r.input(b"mine\r");
    assert_eq!(r.client(child), [line("mine")]);
    assert!(r.s.closed(&mut r.io, child));
    r.settle();
    r.client(ROOT);
    let next = r.push(ROOT, 3);
    r.cli(next, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    r.input(b"\x1b[A");
    assert_eq!(r.s.terms[0].line.text(), "");
}

/// Что прошло на устройство — на экран оператора; модель `tty` — как экран.
fn to_screen(r: &mut Rig, screen: &mut Screen) {
    r.settle();
    for m in r.io.take(Ep::Device(0)) {
        if let ToDriver::Output(d) = device::parse_to_driver(&m, 0).expect("сообщение") {
            screen.message(d).unwrap_or_else(|e| panic!("{e}: {}", show(d)));
        }
    }
    assert_eq!(r.s.terms[0].term.state(), (screen.term.col, screen.term.wrap, screen.term.unsure, screen.kernel));
}

/// Строка экрана с курсором (без пробелов) и она же до курсора.
fn cursor_row(s: &Screen) -> (String, String) {
    (s.term.text_from(s.term.row, 0), s.term.text_to_cursor(s.term.row, 0))
}

#[test]
fn history_search_has_its_own_prompt_and_ends_with_the_match() {
    let mut r = Rig::booted(ANSI, 80);
    let mut screen = Screen::new(true, false, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    r.input(b"ls -l\rrun hog\r");
    assert_eq!(r.client(ROOT), [line("ls -l"), line("run hog")]);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"dr");
    to_screen(&mut r, &mut screen);
    // Поиск: приглашение — его, строка — найденная, курсор — на совпадении.
    r.input(b"\x12l");
    to_screen(&mut r, &mut screen);
    assert_eq!(cursor_row(&screen), ("поиск«l»:ls-l".into(), "поиск«l»:".into()));
    r.input(b"x");
    to_screen(&mut r, &mut screen);
    assert_eq!(cursor_row(&screen).0, "поиск«lx»—нет:ls-l");
    // Укороченный до пустого запрос — строка до поиска; Ctrl+G — она же с приглашением сеанса.
    r.input(b"\x7f\x7f");
    to_screen(&mut r, &mut screen);
    assert_eq!(cursor_row(&screen), ("поиск«»:dr".into(), "поиск«»:dr".into()));
    r.input(b"\x07");
    to_screen(&mut r, &mut screen);
    assert_eq!(cursor_row(&screen), (">dr".into(), ">dr".into()));
    // Enter при поиске: строка — найденная, на экране остаётся с приглашением сеанса.
    r.input(b"\x12hog\r");
    to_screen(&mut r, &mut screen);
    assert_eq!(r.client(ROOT), [line("run hog")]);
    assert_eq!(screen.term.text_from(screen.term.row - 1, 0), ">runhog");
    // Строка ядра посреди поиска: перерисовка — с приглашением поиска.
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"\x12ru");
    to_screen(&mut r, &mut screen);
    screen.kernel_line();
    r.dev(0, FromDriver::Klines(1));
    to_screen(&mut r, &mut screen);
    assert_eq!(cursor_row(&screen), ("поиск«ru»:runhog".into(), "поиск«ru»:".into()));
    // Подсеанс (ещё не назвал режим): поиск кончается, найденное остаётся строкой нового читателя
    // — без приглашения поиска.
    let child = r.push_quiet(ROOT, 2);
    to_screen(&mut r, &mut screen);
    assert_eq!(r.s.terms[0].line.search(), None);
    assert_eq!(cursor_row(&screen).0, "runhog");
    r.reads(child);
    r.input(b"\r");
    assert_eq!(r.client(child), [line("run hog")]);
}

#[test]
fn tab_asks_the_client_and_only_a_fresh_edit_sets_the_line() {
    let mut r = Rig::booted(ANSI, 80);
    let mut screen = Screen::new(true, false, 80);
    // Без `COMPLETE` Tab ничего не делает.
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"ru\t");
    assert_eq!(r.client(ROOT), Vec::<String>::new());
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::COMPLETE });
    r.input(b"\t");
    let rev = r.s.terms[0].rev;
    assert_eq!(r.client(ROOT), [msg(FromServer::Tab { rev, cursor: 2, text: "ru" })]);
    // Ответ с тем же номером: строка и курсор — его; на экране — она.
    r.cli(ROOT, FromClient::Edit { rev, cursor: 4, text: "run hog" });
    to_screen(&mut r, &mut screen);
    assert_eq!((r.s.terms[0].line.text(), r.s.terms[0].line.cursor()), ("run hog", 4));
    assert_eq!(cursor_row(&screen), (">runhog".into(), ">run".into()));
    // Номер устарел (строка с тех пор правилась) — ответ не действует.
    r.input(b"\t");
    let rev = r.s.terms[0].rev;
    r.client(ROOT);
    r.input(b"x");
    r.cli(ROOT, FromClient::Edit { rev, cursor: 0, text: "stale" });
    assert_eq!(r.s.terms[0].line.text(), "run xhog");
    // Кандидаты — обычным выводом: строка ввода возвращается под ними.
    r.write(ROOT, "hog  hogs\n");
    to_screen(&mut r, &mut screen);
    assert_eq!(cursor_row(&screen), (">runxhog".into(), ">runx".into()));
    assert_eq!(screen.term.text_from(screen.term.row - 1, 0).chars().take(7).collect::<String>(), "hoghogs");
    // Не верхний: подсеанс сверху — ответ корня не действует, и Tab корню не идёт.
    r.input(b"\t");
    let rev = r.s.terms[0].rev;
    r.client(ROOT);
    let child = r.push(ROOT, 2);
    r.cli(ROOT, FromClient::Edit { rev: r.s.terms[0].rev, cursor: 0, text: "root" });
    assert_eq!(r.s.terms[0].line.text(), "run xhog");
    r.input(b"\t");
    assert_eq!(r.client(ROOT), Vec::<String>::new());
    assert_eq!(r.client(child), Vec::<String>::new());
    let _ = rev;
}

#[test]
fn input_line_after_resize_starts_on_a_fresh_line() {
    // Вывод без перевода строки, экран сужен: где курсор, модель не знает (терминал обрезал или
    // перенёс строку заново). Набор — с новой строки: иначе первый широкий знак перенёсся бы,
    // оставив чужой знак в начале строки ввода.
    for flags in [0, ANSI] {
        let mut r = Rig::booted(flags, 132);
        r.write(ROOT, "xx rm -!");
        r.out(0);
        r.info(0, flags, 5);
        assert_eq!(r.out(0), "", "ANSI: {flags}");
        r.input("中x".as_bytes());
        let want = if flags == ANSI { "\x1b[?25h\r\n\x1b[J中x" } else { "\r\n中x" };
        assert_eq!(r.out(0), show(want.as_bytes()), "ANSI: {flags}");
        // Курсор и в начале строки неизвестно где: перенос строки заново мог поставить его ниже
        // (за остатком строки) — опять с новой строки, и чужой вывод тоже.
        r.input(b"\r");
        r.out(0);
        r.info(0, flags, 7);
        r.write(ROOT, "ok");
        // Модель экрана — заново: видимость курсора тоже неизвестна.
        let want = if flags == ANSI { "\x1b[?25h\r\nok" } else { "\r\nok" };
        assert_eq!(r.out(0), show(want.as_bytes()), "ANSI: {flags}");
        // Та же ширина ещё раз — ничего, даже при отложенном переносе.
        r.write(ROOT, "abcde");
        r.out(0);
        assert_eq!(r.s.terms[0].term.cursor(), (6, true));
        r.info(0, flags, 7);
        assert_eq!((r.out(0), r.s.terms[0].term.cursor()), (String::new(), (6, true)), "ANSI: {flags}");
    }
}

#[test]
fn undelivered_output_is_laid_out_again_for_the_new_width() {
    // Канал устройства полон: вывод ждёт в буфере `tty`, разложенный на 80 столбцов (`@` в
    // столбце 4 — без `\`). Экран сузился до 4: тот же вывод — с новой строки и заново, `@`
    // теперь встал бы в столбец 0 — с `\`.
    let mut r = Rig::booted(ANSI, 80);
    r.io.cap = 1;
    r.write(ROOT, "1\n");
    r.settle();
    r.write(ROOT, "abcd@x");
    r.settle();
    let mut screen = Screen::new(true, false, 80);
    let sent = r.io.take(Ep::Device(0));
    assert_eq!(sent.len(), 1);
    let ToDriver::Output(first) = device::parse_to_driver(&sent[0], 0).expect("сообщение") else { panic!("не вывод") };
    assert_eq!(show(first), show(b"\x1b[?25h1\r\n"));
    assert_eq!(screen.message(first), Ok(()));
    r.info(0, ANSI, 4);
    screen.term.resize(4, true);
    r.io.cap = 16;
    r.s.writable(&mut r.io, Ep::Device(0));
    r.settle();
    let mut got = Vec::new();
    for m in r.io.take(Ep::Device(0)) {
        if let ToDriver::Output(d) = device::parse_to_driver(&m, 0).expect("сообщение") {
            assert_eq!(screen.message(d), Ok(()));
            got.extend_from_slice(d);
        }
    }
    assert_eq!(show(&got), show(b"\r\nabcd\\@x"));
    assert_eq!(r.s.terms[0].term.state(), (screen.term.col, screen.term.wrap, screen.term.unsure, screen.kernel));
}

#[test]
fn new_device_kind_or_flags_rebuild_the_screen_model() {
    // Тот же драйвер назвал себя по-другому (простой терминал вместо ANSI): модель — заново,
    // последовательностей больше нет.
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.out(0);
    r.info(0, 0, 80);
    r.write(ROOT, "\x1b[31mred\n");
    assert_eq!(r.out(0), show(b"\r\nred\r\n> "));
}

#[test]
fn plain_terminal_steps_back_and_redraws_on_a_new_line() {
    let mut r = Rig::booted(0, 80);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"ab");
    assert_eq!(r.out(0), "> ab");
    // Знак стирается шагом назад; чужой вывод — с новой строки (снять строку нечем).
    r.input(b"\x7f");
    assert_eq!(r.out(0), show(b"\x08 \x08"));
    r.write(ROOT, "note\n");
    assert_eq!(r.out(0), show(b"\r\nnote\r\n> a"));
    r.input(b"\r");
    assert_eq!(r.out(0), show(b"\r\n"));
    assert_eq!(r.client(ROOT), [line("a")]);
    // Простой терминал: знак на своей строке экрана — шагом назад; знак строкой выше шагом назад
    // не достать — строка заново с новой строки.
    let mut r = Rig::booted(0, 4);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"abc");
    assert_eq!(r.out(0), "> abc");
    r.input(b"\x7f");
    assert_eq!(r.out(0), show(b"\x08 \x08"));
    // Курсор уже в начале строки экрана: строка — там.
    r.input(b"\x7f");
    assert_eq!(r.out(0), "> a");
}

#[test]
fn ctrl_c_drops_line_and_interrupts_top() {
    let mut r = Rig::booted(ANSI, 80);
    r.input(b"ab\x03x\r");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[Jab^C\r\n\x1b[Jx\r\n"));
    // У корня поставившего нет: только `INTR`.
    assert_eq!(r.client(ROOT), [msg(FromServer::Intr), line("x")]);
    let child = r.push(ROOT, 2);
    r.input(b"\x03");
    assert_eq!(r.client(child), [msg(FromServer::Intr)]);
    assert_eq!(r.client(ROOT), [msg(FromServer::ChildIntr(2))]);
}

#[test]
fn input_goes_to_top_and_returns_when_it_closes() {
    let mut r = Rig::booted(ANSI, 80);
    let child = r.push(ROOT, 2);
    assert_eq!(r.io.adopted.last(), Some(&(Source::Pushed, child)));
    r.input(b"x\r");
    assert_eq!(r.client(child), [line("x")]);
    assert_eq!(r.client(ROOT), Vec::<String>::new());
    // Писать может любой уровень.
    r.write(ROOT, "bg ");
    r.write(child, "fg\n");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[Jx\r\nbg fg\r\n"));
    // Подсеанс закрылся: `POPPED`, ввод снова корню.
    assert!(r.s.closed(&mut r.io, child));
    assert_eq!(r.io.closed, [child]);
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(2))]);
    r.input(b"y\r");
    assert_eq!(r.client(ROOT), [line("y")]);
}

#[test]
fn push_is_only_for_top_and_stack_is_bounded() {
    let mut r = Rig::booted(ANSI, 80);
    let mut top = ROOT;
    for id in 2..=STACK_MAX as u32 {
        top = r.push(top, id);
    }
    // Девятый уровень — нет места; снизу — нельзя.
    r.cli(top, FromClient::Push);
    assert_eq!(r.client(top), [msg(FromServer::Pushed { id: 0, status: Error::NoResources.status() as i32 })]);
    r.cli(ROOT, FromClient::Push);
    assert_eq!(r.client(ROOT), [msg(FromServer::Pushed { id: 0, status: Error::BadState.status() as i32 })]);
    assert_eq!(r.io.adopted.len(), 2 + STACK_MAX - 1);
    // Не канал или не те права — отказ, уровень не занят.
    assert!(r.s.closed(&mut r.io, top));
    let below = Ep::Session(0, STACK_MAX as u8 - 2);
    assert_eq!(r.client(below), [msg(FromServer::Popped(STACK_MAX as u32))]);
    r.io.refuse = true;
    r.cli(below, FromClient::Push);
    assert_eq!(r.client(below), [msg(FromServer::Pushed { id: 0, status: Error::InvalidArgs.status() as i32 })]);
    r.io.refuse = false;
    // Номер сеанса не переиспользуется.
    r.push(below, STACK_MAX as u32 + 1);
}

#[test]
fn middle_level_leaves_its_child_to_the_level_below() {
    let mut r = Rig::booted(ANSI, 80);
    let a = r.push(ROOT, 2);
    let b = r.push(a, 3);
    // Средний уровень закрылся: верхний остаётся, по Ctrl+C его ведёт корень.
    assert!(r.s.closed(&mut r.io, a));
    assert_eq!(r.client(ROOT), Vec::<String>::new());
    r.input(b"\x03");
    assert_eq!(r.client(b), [msg(FromServer::Intr)]);
    assert_eq!(r.client(ROOT), [msg(FromServer::ChildIntr(3))]);
    assert!(r.s.closed(&mut r.io, b));
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(3))]);
}

#[test]
fn client_output_goes_through_the_filter() {
    let mut r = Rig::booted(ANSI, 80);
    r.write(ROOT, "\x1b]0;t\x07\x1b[6n\x1b_x\x1b\\a\x1b[1G@\x1b[31mb");
    assert_eq!(r.out(0), show(b"\x1b[?25ha\x1b[G\\@\x1b[31mb\x1b[0m"));
    // Приглашение не верхнего — обычный вывод, и тоже через фильтр.
    let child = r.push(ROOT, 2);
    r.cli(ROOT, FromClient::Prompt("@root "));
    assert_eq!(r.out(0), show(b"\x1b[31m@root \x1b[0m"));
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.cli(child, FromClient::Prompt("@keys"));
    assert_eq!(r.out(0), "@keys");
}

#[test]
fn kernel_lines_redraw_the_input_line() {
    let mut r = Rig::booted(ANSI | device::GUARDED, 80);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"ls");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[J> ls"));
    // Строка была на экране: её копия осталась выше строк ядра — возврат каретки, стирание,
    // строка заново.
    r.dev(0, FromDriver::Klines(2));
    assert_eq!(r.out(0), show(b"\r\x1b[J> ls"));
    // Читателю клавиш — `REDRAW`: и от строк ядра, и от чужого вывода.
    let child = r.push(ROOT, 2);
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.dev(0, FromDriver::Klines(1));
    r.dev(0, FromDriver::Klines(1));
    r.settle();
    assert_eq!(r.client(child), [msg(FromServer::Redraw)]);
    r.write(ROOT, "bg");
    r.write(child, "own");
    r.settle();
    assert_eq!(r.client(child), [msg(FromServer::Redraw)]);
}

#[test]
fn break_is_sak_in_any_mode_and_hangup_is_silent() {
    let mut r = Rig::booted(ANSI | device::HAS_BREAK, 80);
    let child = r.push(ROOT, 2);
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: session::INTR_AS_KEY });
    r.dev(0, FromDriver::Break);
    assert_eq!(r.io.closed, [ROOT, child]);
    r.settle();
    assert_eq!(r.control(), [FromTty::Sak(0)]);
    // Следующему сеансу — видимый курсор (его видимость после смены устройства неизвестна).
    assert_eq!(r.out(0), show(b"\x1b[?25h"));
    // Повторный BREAK и ввод без сеанса — ничего.
    r.dev(0, FromDriver::Break);
    r.input(b"lost\r\x03");
    assert_eq!(r.out(0), "");
    assert_eq!(r.control(), []);
    // Новый корневой сеанс: набранное до него не досталось.
    assert!(r.ctl(ToTty::Session { terminal: 0, handle: 9 }));
    r.reads(ROOT);
    r.input(b"ok\r");
    assert_eq!(r.client(ROOT), [msg(FromServer::Hello(Hello { kind: device::UART, caps: 1, cols: 80, rows: 24, id: 3 })), line("ok")]);
    assert_eq!(r.control(), [FromTty::Opened { terminal: 0, id: 3 }]);
    // `HANGUP` от init — то же без `SAK`.
    r.settle();
    assert!(r.ctl(ToTty::Hangup(0)));
    r.settle();
    assert_eq!(r.control(), []);
    assert_eq!(r.io.closed.last(), Some(&ROOT));
}

#[test]
fn protocol_violation_closes_the_channel() {
    let mut r = Rig::booted(ANSI, 80);
    let child = r.push(ROOT, 2);
    // Неизвестная операция подсеанса: он закрыт, ввод вернулся корню.
    r.s.session(&mut r.io, 0, 1, &[0x7f, 0, 0, 0], 0);
    assert_eq!(r.io.notes, [Note::Violation(child, Violation::Op)]);
    assert_eq!(r.io.closed, [child]);
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(2))]);
    // Сервер жив.
    assert!(r.ctl(ToTty::Ping(41)));
    assert_eq!(r.control(), [FromTty::Pong(41)]);
    // Нарушение корня — обрыв стека и `HUNG_UP PROTOCOL`; закрытие корня — `CLOSED`.
    r.s.session(&mut r.io, 0, 0, &[session::HELLO, 0, 0, 0], 0);
    r.settle();
    assert_eq!(r.control(), [FromTty::HungUp { terminal: 0, reason: control::PROTOCOL }]);
    assert!(r.ctl(ToTty::Session { terminal: 0, handle: 9 }));
    assert_eq!(r.client(ROOT).len(), 1);
    let child = r.push(ROOT, 4);
    assert!(r.s.closed(&mut r.io, ROOT));
    r.settle();
    assert_eq!(r.io.closed, [ROOT, child]);
    assert_eq!(r.control(), [FromTty::Opened { terminal: 0, id: 3 }, FromTty::HungUp { terminal: 0, reason: control::CLOSED }]);
    // Нарушение init — работа кончена.
    assert!(!r.s.control(&mut r.io, &[control::PING, 0, 0, 0], 0));
    assert!(!r.s.settle(&mut r.io));
}

#[test]
fn stalled_server_does_not_answer_ping() {
    let mut r = Rig { s: Box::new(Server::new()), io: Fake::new(), now: 0 };
    r.s.start(&mut r.io, true);
    assert!(r.ctl(ToTty::Ping(1)));
    r.settle();
    assert_eq!(r.control(), [FromTty::Ready { terminals: 3 }]);
}

#[test]
fn device_queue_full_holds_output_but_not_input() {
    let mut r = Rig::booted(ANSI, 80);
    r.io.cap = 2;
    let chunk = "x".repeat(WRITE_MAX);
    let mut written = 0;
    // Канал устройства берёт два сообщения; остальное ждёт в буфере, пока в нём есть место.
    while r.s.accepts(ROOT) {
        r.write(ROOT, &chunk);
        written += WRITE_MAX;
        r.settle();
    }
    assert!((2 * WRITE_MAX..=OUT_CAP + 2 * WRITE_MAX).contains(&written), "{written}");
    // Ввод читается и при полном буфере: Ctrl+C доходит.
    r.io.cap = 16;
    let before = r.io.queue(Ep::Device(0)).len();
    r.io.cap = before;
    r.input(b"\x03");
    assert_eq!(r.client(ROOT), [msg(FromServer::Intr)]);
    // Место появилось — вывод пошёл дальше и дошёл весь.
    r.io.cap = 2;
    let mut got = 0;
    for _ in 0..200 {
        for m in r.io.take(Ep::Device(0)) {
            if let ToDriver::Output(d) = device::parse_to_driver(&m, 0).expect("сообщение") {
                got += d.iter().filter(|&&b| b == b'x').count();
            }
        }
        r.s.writable(&mut r.io, Ep::Device(0));
        r.settle();
    }
    assert_eq!(got, written);
    assert!(r.s.accepts(ROOT));
    assert!(!r.s.terms[0].out.lost);
}

#[test]
fn full_client_queue_holds_lines_and_keeps_control_messages() {
    let mut r = Rig::booted(ANSI, 80);
    r.io.cap = 1;
    r.input(b"a\rb\rc\r");
    // Первая строка в очереди клиента; остальные ждут в `tty`, а не теряются.
    assert_eq!(r.client(ROOT), [line("a")]);
    r.s.writable(&mut r.io, ROOT);
    assert_eq!(r.client(ROOT), [line("b")]);
    r.s.writable(&mut r.io, ROOT);
    assert_eq!(r.client(ROOT), [line("c")]);
    assert_eq!(r.s.dropped(0), 0);
    // Ctrl+C: набранное заранее сброшено, `INTR` ждёт места и не теряется.
    r.input(b"d\re\r\x03f\r");
    assert_eq!(r.client(ROOT), [line("d")]);
    r.s.writable(&mut r.io, ROOT);
    assert_eq!(r.client(ROOT), [msg(FromServer::Intr)]);
    // Пока управляющее сообщение ждёт, ввод его не обгоняет.
    r.s.writable(&mut r.io, ROOT);
    assert_eq!(r.client(ROOT), [line("f")]);
    // Набранного больше, чем `tty` держит: лишнее — прочь со счётом.
    r.io.cap = 0;
    for _ in 0..5 {
        // Строка из 1000 знаков — кусками по 250 (сообщение `INPUT` — до 256 байт).
        for _ in 0..4 {
            r.input(&[b'x'; 250]);
        }
        r.input(b"\r");
    }
    assert_eq!((r.s.dropped(0), r.io.notes.len()), (1, 1));
    r.io.cap = 16;
    r.s.writable(&mut r.io, ROOT);
    assert_eq!(r.client(ROOT).len(), 4);
}

#[test]
fn lines_typed_for_a_program_that_reads_none_go_to_the_shell_after_it() {
    let mut r = Rig::booted(ANSI, 80);
    // Программа ввод не читает (ни `MODE`, ни `PROMPT`): набранное — эхо, строки ждут в `tty`.
    let child = r.push_quiet(ROOT, 2);
    r.input(b"ls\rcd\r\x04");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[Jls\r\n\x1b[Jcd\r\n"));
    assert_eq!((r.client(child), r.client(ROOT)), (vec![], vec![]));
    // Она вышла — строки и `EOF` достаются оболочке, по порядку, после `POPPED`.
    assert!(r.s.closed(&mut r.io, child));
    r.settle();
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(2)), line("ls"), line("cd"), msg(FromServer::Eof)]);
    // Ctrl+C сбрасывает набранное заранее; `INTR` — верхнему, хоть он ввод и не читает.
    let child = r.push_quiet(ROOT, 3);
    r.input(b"rm\r\x03");
    assert_eq!(r.client(child), [msg(FromServer::Intr)]);
    assert_eq!(r.client(ROOT), [msg(FromServer::ChildIntr(3))]);
    assert!(r.s.closed(&mut r.io, child));
    r.settle();
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(3))]);
    // Программа объявила себя читателем — строки ей; читатель клавиш строк не получает: они ждут
    // следующего читателя строк.
    let child = r.push_quiet(ROOT, 4);
    r.input(b"one\r");
    r.reads(child);
    r.settle();
    assert_eq!(r.client(child), [line("one")]);
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.dev(0, FromDriver::Input(b"k"));
    r.cli(child, FromClient::Mode { mode: session::MODE_LINE, flags: 0 });
    r.input(b"two\r");
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.settle();
    let k = |c: char| msg(FromServer::Key(Key { code: key::CHAR, mods: 0, ch: c as u32 }));
    assert_eq!(r.client(child), [k('k'), line("two")]);
    r.input(b"x");
    r.settle();
    assert_eq!(r.client(child), [k('x')]);
    // Подсеанс, ещё не объявивший себя, и `PROMPT` как объявление.
    let grand = r.push_quiet(child, 5);
    r.cli(child, FromClient::Mode { mode: session::MODE_LINE, flags: 0 });
    r.input(b"three\r");
    r.cli(grand, FromClient::Prompt("> "));
    r.settle();
    assert_eq!(r.client(grand), [line("three")]);
}

#[test]
fn line_goes_to_the_next_level_when_top_is_dead() {
    let mut r = Rig::booted(ANSI, 80);
    let child = r.push(ROOT, 2);
    // Верхний умер, а событие о закрытии ещё не пришло: строка достаётся уровню ниже.
    r.io.gone.push(child);
    r.input(b"z\r");
    assert_eq!(r.io.closed, [child]);
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(2)), line("z")]);
}

#[test]
fn key_does_not_fall_to_a_line_reader_when_top_is_dead() {
    let mut r = Rig::booted(ANSI, 80);
    let child = r.push(ROOT, 2);
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    // Читатель клавиш умер, а событие о закрытии ещё не пришло: клавиша не достаётся читателю
    // строк ниже — ни клавишей, ни строкой.
    r.io.gone.push(child);
    r.input(b"q");
    r.settle();
    assert_eq!(r.io.closed, [child]);
    assert_eq!(r.client(ROOT), [msg(FromServer::Popped(2))]);
}

#[test]
fn barrier_waits_for_the_device() {
    let mut r = Rig::booted(ANSI, 80);
    r.write(ROOT, "bye\n");
    r.cli(ROOT, FromClient::Barrier);
    r.io.cap = 0;
    r.settle();
    // Вывод ещё не у драйвера — барьера нет.
    assert_eq!(r.io.take(Ep::Device(0)).len(), 0);
    r.io.cap = 16;
    r.s.writable(&mut r.io, Ep::Device(0));
    assert_eq!(r.out(0), show(b"\x1b[?25hbye\r\n<B>"));
    assert_eq!(r.client(ROOT), Vec::<String>::new());
    r.dev(0, FromDriver::Barrier);
    assert_eq!(r.client(ROOT), [msg(FromServer::Barrier)]);
    // Ответ без вопроса — нарушение устройства.
    r.dev(0, FromDriver::Barrier);
    assert_eq!(r.io.notes, [Note::Violation(Ep::Device(0), Violation::Op)]);
}

#[test]
fn sessions_survive_device_restart() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"ls");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[J> ls"));
    // Драйвер упал: init узнаёт, сеанс жив, вывод ждёт.
    assert!(r.s.closed(&mut r.io, Ep::Device(0)));
    r.settle();
    assert_eq!(r.control(), [FromTty::HungUp { terminal: 0, reason: control::DEVICE_GONE }]);
    r.write(ROOT, "late @\n");
    r.settle();
    // Новый драйвер: с новой строки, невыданное — заново через модель нового экрана, строка
    // ввода — заново; курсор показан снова — прежний драйвер мог оставить его спрятанным.
    assert!(r.ctl(ToTty::Device { terminal: 0, handle: 9 }));
    r.info(0, ANSI, 132);
    assert_eq!(r.client(ROOT), [msg(FromServer::Resize { cols: 132, rows: 24 })]);
    assert_eq!(r.out(0), show(b"\r\nlate @\r\n\x1b[?25h\x1b[J> ls"));
    r.input(b"\r");
    assert_eq!(r.client(ROOT), [line("ls")]);
    // Смена размера — `RESIZE` сеансам и строка заново, с новой строки; модель экрана — заново,
    // видимость курсора — тоже.
    r.cli(ROOT, FromClient::Prompt("> "));
    r.settle();
    r.info(0, ANSI, 100);
    assert_eq!(r.client(ROOT), [msg(FromServer::Resize { cols: 100, rows: 24 })]);
    assert_eq!(r.out(0), show(b"\r\n\x1b[J> \r\n\x1b[?25h\x1b[J> "));
    // Только число строк — `RESIZE`, а экран тот же.
    r.dev(0, FromDriver::Info(device::Info { kind: device::UART, flags: ANSI, cols: 100, rows: 50, chunk: 0 }));
    assert_eq!(r.client(ROOT), [msg(FromServer::Resize { cols: 100, rows: 50 })]);
    assert_eq!(r.out(0), "");
}

#[test]
fn keyboard_events_edit_and_route_without_escape_bytes() {
    let mut r = Rig::booted(ANSI, 80);
    let send = |r: &mut Rig, k| r.dev(0, FromDriver::Keys(k));
    let ch = |c: char| Key { code: key::CHAR, mods: 0, ch: c as u32 };
    let ctrl = |c| Key { mods: key::CTRL, ..ch(c) };
    let special = |code| Key { code, mods: 0, ch: 0 };
    r.dev(0, FromDriver::Info(device::Info { kind: device::SCREEN, flags: ANSI, cols: 80, rows: 24, chunk: 0 }));
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY });
    for k in [ch('а'), ch('в'), special(key::LEFT), ch('б'), special(key::ENTER), special(key::UP),
              special(key::HOME), special(key::DELETE), special(key::END), special(key::BACKSPACE),
              special(key::ENTER), ctrl('d')] {
        send(&mut r, k);
    }
    assert_eq!(r.client(ROOT), [line("абв"), line("б"), msg(FromServer::Eof)]);
    let child = r.push(ROOT, 2);
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    let k = Key { mods: key::ALT | key::SHIFT, ..special(key::F12) };
    send(&mut r, k);
    send(&mut r, ctrl('c'));
    assert_eq!(r.client(child), [msg(FromServer::Key(k)), msg(FromServer::Intr)]);
    assert_eq!(r.client(ROOT), [msg(FromServer::ChildIntr(2))]);
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: session::INTR_AS_KEY });
    send(&mut r, ctrl('c'));
    assert_eq!(r.client(child), [msg(FromServer::Key(ctrl('c')))]);
    r.dev(0, FromDriver::Break);
    r.settle();
    assert_eq!(r.control(), [FromTty::Sak(0)]);
    assert_eq!(r.io.timer, None);
}

#[test]
fn keys_go_to_the_top_even_when_the_one_below_reads_keys() {
    // Оба читают клавиши (оболочка-редактор и полноэкранная программа над ней): клавиши — только
    // верхнему, после его снятия — снова нижнему.
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    let child = r.push(ROOT, 2);
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.input(b"a");
    let a = msg(FromServer::Key(Key { code: key::CHAR, mods: 0, ch: 'a' as u32 }));
    assert_eq!((r.client(ROOT), r.client(child)), (vec![], vec![a.clone()]));
    assert!(r.s.closed(&mut r.io, child));
    r.input(b"a");
    let got = r.client(ROOT);
    assert_eq!(got.last(), Some(&a), "{got:?}");
}

#[test]
fn utf8_survives_slow_packets_in_names_and_keys() {
    // UART может отдать разные байты знака в разных сообщениях.
    // Обработчик сроков вызывается и по таймеру другого терминала.
    let mut r = Rig::booted(ANSI, 80);
    let name = "fs cat 'комната 1/мой текст — 📁'";
    for &byte in name.as_bytes() {
        r.input(&[byte]);
        r.now += 3 * ESC_NS;
        r.s.timeout(&mut r.io, r.now);
    }
    r.input(b"\r");
    assert_eq!(r.client(ROOT), [line(name)]);
    // Ошибку завершения даёт следующий несовместимый байт.
    r.input(b"\xd0");
    r.now += 3 * ESC_NS;
    r.s.timeout(&mut r.io, r.now);
    r.input(b"x\r");
    assert_eq!(r.client(ROOT), [line("?x")]);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    for &byte in "я—📁".as_bytes() {
        r.input(&[byte]);
        r.now += 3 * ESC_NS;
        r.s.timeout(&mut r.io, r.now);
    }
    let ch = |c: char| msg(FromServer::Key(Key { code: key::CHAR, mods: 0, ch: c as u32 }));
    assert_eq!(r.client(ROOT), [ch('я'), ch('—'), ch('📁')]);
    r.input(b"\x1b\xd0");
    r.now += 3 * ESC_NS;
    r.s.timeout(&mut r.io, r.now);
    r.input(b"\xaf");
    assert_eq!(r.client(ROOT), [msg(FromServer::Key(Key {
        code: key::CHAR, mods: key::ALT, ch: 'Я' as u32,
    }))]);
}

#[test]
fn keys_after_redraw_in_one_batch() {
    // Один BATCH обвязки: KLINES или чужой вывод, затем INPUT до settle.
    // Очередь свободна. Управление должно уйти перед клавишей даже при
    // доставке ESC [ A и Ctrl+C одним пакетом.
    for kernel in [true, false] {
        for split in 0..=4 {
            let mut r = Rig::booted(ANSI, 80);
            let child = r.push(ROOT, 2);
            r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
            if kernel {
                r.dev(0, FromDriver::Klines(1));
                r.dev(0, FromDriver::Klines(2));
            } else {
                r.write(ROOT, "сообщение\n");
            }
            let bytes = b"\x1b[A\x03";
            for part in [&bytes[..split], &bytes[split..]] {
                if !part.is_empty() {
                    r.input(part);
                }
            }
            r.settle();
            assert_eq!(r.s.dropped(0), 0, "kernel={kernel}, split={split}");
            let up = Key { code: key::UP, mods: 0, ch: 0 };
            assert_eq!(r.client(child), [
                msg(FromServer::Redraw), msg(FromServer::Key(up)), msg(FromServer::Intr),
            ]);
            assert_eq!(r.client(ROOT), [msg(FromServer::ChildIntr(2))]);
            assert!(r.io.notes.is_empty());
        }
    }
}

#[test]
fn full_queue_keeps_redraw_and_interrupt_but_counts_lost_key() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.io.cap = 1;
    r.dev(0, FromDriver::Klines(1));
    r.input(b"\x1b[A\x03");
    assert_eq!(r.client(ROOT), [msg(FromServer::Redraw)]);
    assert_eq!(r.io.notes, [Note::Dropped(0)]);
    r.s.writable(&mut r.io, ROOT);
    assert_eq!(r.client(ROOT), [msg(FromServer::Intr)]);
    r.settle();
    assert!(r.client(ROOT).is_empty());
}

#[test]
fn keys_mode_decodes_keys_and_times_out_lone_escape() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.input(b"a\x1b[A\x03");
    let k = |code: u16, mods: u8, ch: char| msg(FromServer::Key(Key { code, mods, ch: if code == key::CHAR { ch as u32 } else { 0 } }));
    assert_eq!(r.client(ROOT), [k(key::CHAR, 0, 'a'), k(key::UP, 0, ' '), msg(FromServer::Intr)]);
    // Эха нет.
    assert_eq!(r.out(0), "");
    // Одиночный ESC — по сроку.
    r.input(b"\x1b");
    r.settle();
    assert_eq!(r.io.timer, Some(r.now + ESC_NS));
    r.s.timeout(&mut r.io, r.now + ESC_NS - 1);
    assert_eq!(r.client(ROOT), Vec::<String>::new());
    r.s.timeout(&mut r.io, r.now + ESC_NS);
    r.settle();
    assert_eq!((r.client(ROOT), r.io.timer), (vec![k(key::ESC, 0, ' ')], None));
    // `INTR_AS_KEY`: Ctrl+C — клавиша.
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_KEYS, flags: session::INTR_AS_KEY });
    r.input(b"\x03");
    assert_eq!(r.client(ROOT), [k(key::CHAR, key::CTRL, 'c')]);
    // В LINE одиночный ESC по сроку забыт: следующий знак — не «Alt+знак».
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: 0 });
    r.input(b"\x1b");
    r.s.timeout(&mut r.io, r.now + ESC_NS);
    r.input(b"l\r");
    assert_eq!(r.client(ROOT), [line("l")]);
}

#[test]
fn echo_off_and_local_echo_print_nothing_typed() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::ECHO_OFF });
    r.cli(ROOT, FromClient::Prompt("pw: "));
    r.input(b"secret\x7f\r");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[Jpw: \r\n"));
    assert_eq!(r.client(ROOT), [line("secre")]);
    // Терминал отражает сам: `tty` молчит.
    let mut r = Rig::booted(ANSI | device::LOCAL_ECHO, 80);
    r.input(b"ls\r");
    assert_eq!(r.out(0), "");
    assert_eq!(r.client(ROOT), [line("ls")]);
}

#[test]
fn echo_change_and_new_reader_redraw_the_line() {
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Prompt("> "));
    r.input(b"ab");
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[J> ab"));
    // Эхо выключено посреди строки: набранное с экрана убрано, дальнейшее не отражается.
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::ECHO_OFF });
    assert_eq!(r.out(0), show(b"\x1b[G\x1b[K\x1b[J> "));
    r.input(b"c");
    assert_eq!(r.out(0), "");
    // Эхо включено: на экране — всё набранное.
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: 0 });
    assert_eq!(r.out(0), show(b"\x1b[G\x1b[K\x1b[J> abc"));
    // Набранное без эха и без приглашения появляется, когда эхо включено.
    let mut r = Rig::booted(ANSI, 80);
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: session::ECHO_OFF });
    r.input(b"xy");
    assert_eq!(r.out(0), "");
    r.cli(ROOT, FromClient::Mode { mode: session::MODE_LINE, flags: 0 });
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[Jxy"));
    // Начатую строку получает новый читатель строк: она переведена и нарисована заново — ему;
    // Enter отдаёт её ему же.
    let child = r.push(ROOT, 2);
    assert_eq!(r.out(0), show(b"\r\n\x1b[Jxy"));
    r.input(b"z\r");
    assert_eq!(r.out(0), show(b"z\r\n"));
    assert_eq!((r.client(child), r.client(ROOT)), (vec![line("xyz")], vec![]));
    // Читателю клавиш начатая строка не нужна: при возврате к строкам её нет.
    r.input(b"left");
    r.cli(child, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 });
    r.cli(child, FromClient::Mode { mode: session::MODE_LINE, flags: 0 });
    r.input(b"\r");
    assert_eq!(r.client(child).last(), Some(&line("")));
}

#[test]
fn echo_goes_through_the_output_filter() {
    // Знаки направления письма и разделители строк Unicode в строку попадают (их набрал
    // оператор), но на экран — нет: эхо проходит тот же фильтр, что и вывод клиента.
    let mut r = Rig::booted(ANSI, 80);
    r.input("a\u{202e}b\u{2028}c\x7f\r".as_bytes());
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[Jabc\x08 \x08\r\n"));
    assert_eq!(r.client(ROOT), [line("a\u{202e}b\u{2028}")]);
}

#[test]
fn terminals_do_not_mix() {
    let mut r = Rig::booted(ANSI, 80);
    assert!(r.ctl(ToTty::Device { terminal: 1, handle: 17 }));
    r.info(1, 0, 40);
    assert!(r.ctl(ToTty::Session { terminal: 1, handle: 18 }));
    let other = Ep::Session(1, 0);
    assert_eq!(r.client(other).len(), 1);
    r.reads(other);
    r.dev(1, FromDriver::Input(b"one\r"));
    r.input(b"zero\r");
    r.write(other, "\x1b[31mplain\n");
    assert_eq!((r.client(ROOT), r.client(other)), (vec![line("zero")], vec![line("one")]));
    assert_eq!(r.out(0), show(b"\x1b[?25h\x1b[Jzero\r\n"));
    // Второй терминал — без щита порта: где на нём курсор, неизвестно — с новой строки.
    assert_eq!(r.out(1), show(b"\r\none\r\nplain\r\n"));
    // BREAK одного терминала другой не трогает.
    r.dev(1, FromDriver::Break);
    assert_eq!(r.io.closed, [other]);
    r.input(b"still\r");
    assert_eq!(r.client(ROOT), [line("still")]);
}

#[test]
fn guarded_port_model_matches_the_screen() {
    let mut r = Rig::booted(ANSI | device::GUARDED, 20);
    let mut screen = Screen::new(true, true, 20);
    let feed = |r: &mut Rig, screen: &mut Screen| {
        r.settle();
        for m in r.io.take(Ep::Device(0)) {
            if let ToDriver::Output(d) = device::parse_to_driver(&m, 0).expect("сообщение") {
                screen.message(d).unwrap_or_else(|e| panic!("{e}: {}", show(d)));
            }
        }
        assert_eq!(r.s.terms[0].term.state(), (screen.term.col, screen.term.wrap, screen.term.unsure, screen.kernel));
    };
    r.cli(ROOT, FromClient::Prompt("@Нина> "));
    feed(&mut r, &mut screen);
    for typed in ["мех@лес и ещё @@@ много букв до края", "\x7f\x7f\x7f", "\x17", "  @x\r"] {
        r.input(typed.as_bytes());
        feed(&mut r, &mut screen);
    }
    r.write(ROOT, "\r\x1b[5C@вывод\x1b[K@\n  @\x1b[31mх@\n");
    feed(&mut r, &mut screen);
    assert!(screen.inserted > 0);
}

/// Мир модельного фаззера: сервер, поддельные каналы, экран оператора и своя модель стека.
struct World {
    r: Rig,
    screen: Screen,
    flags: u8,
    cols: u16,
    chunk: u16,
    /// Стек терминала 0 по модели: точки и номера сеансов снизу вверх.
    stack: Vec<(Ep, u32)>,
    next_id: u32,
    device_up: bool,
    /// Очереди клиентов не переполняются и читаются после каждого события: сверяется всё.
    strict: bool,
    /// Кто уже получил первое сообщение (оно — `HELLO`).
    greeted: Vec<Ep>,
    /// Объявили себя читателями (`MODE`, `PROMPT`) и из них — читатели клавиш.
    readers: Vec<Ep>,
    keyed: Vec<Ep>,
    /// Читатели строк с дополнением (`COMPLETE`): им — `TAB`.
    completing: Vec<Ep>,
    handles: u32,
    /// Что init прочёл за это событие.
    ctl: Vec<FromTty>,
    /// Ещё столько событий устройство не пишет (вывод копится в канале и в буфере `tty`).
    hold: u8,
}

impl World {
    fn top(&self) -> Option<Ep> {
        self.stack.last().map(|s| s.0)
    }

    fn pick(&self, b: u8) -> Option<(usize, Ep)> {
        (!self.stack.is_empty()).then(|| {
            let i = usize::from(b) % self.stack.len();
            (i, self.stack[i].0)
        })
    }

    fn send(&mut self, ep: Ep, m: FromClient<'_>) {
        let Ep::Session(t, slot) = ep else { return };
        if !self.r.s.accepts(ep) {
            return;
        }
        match m {
            FromClient::Mode { mode, flags } => {
                self.readers.push(ep);
                self.keyed.retain(|e| *e != ep);
                self.completing.retain(|e| *e != ep);
                if mode == session::MODE_KEYS {
                    self.keyed.push(ep);
                } else if flags & session::COMPLETE != 0 {
                    self.completing.push(ep);
                }
            }
            FromClient::Prompt(_) => self.readers.push(ep),
            _ => {}
        }
        let mut b = [0u8; DATA_MAX];
        let n = m.encode(&mut b).expect("сообщение");
        self.r.s.session(&mut self.r.io, t, slot, &b[..n], usize::from(m == FromClient::Push));
    }

    fn connect(&mut self) {
        self.handles += 1;
        assert!(self.r.ctl(ToTty::Device { terminal: 0, handle: self.handles }));
        self.r.dev(0, FromDriver::Info(device::Info { kind: device::UART, flags: self.flags, cols: self.cols, rows: 24, chunk: self.chunk }));
        self.screen = Screen::new(self.flags & ANSI != 0, self.flags & device::GUARDED != 0, self.cols);
        // Что оставили на экране прошивка, загрузчик или прежний драйвер: курсор не в начале
        // строки. Порт со щитом (`GUARDED`) начинает с новой строки сам (`port::Shield::start`).
        if self.flags & device::GUARDED == 0 {
            self.screen.message(b"fw>").expect("экран");
        }
        self.device_up = true;
    }

    /// init читает канал управления, пока в нём что-то есть.
    fn pump(&mut self) {
        for _ in 0..16 {
            self.r.settle();
            let got = self.r.control();
            if got.is_empty() {
                break;
            }
            self.ctl.extend(got);
            self.r.s.writable(&mut self.r.io, Ep::Control);
        }
    }

    /// Сеанс ушёл из стека по модели: корень — весь стек.
    fn gone(&mut self, i: usize) {
        if i == 0 {
            self.stack.clear();
        } else {
            self.stack.remove(i);
        }
    }

    /// Всё, что устройство получило, — на экран; барьер — сразу подтвердить.
    fn drain_device(&mut self) {
        for _ in 0..64 {
            if !self.drain_channel() {
                break;
            }
            self.r.s.writable(&mut self.r.io, Ep::Device(0));
            self.r.settle();
        }
    }

    /// Что уже в канале устройства, — на экран, барьеры — подтвердить; места в канале `tty` не
    /// узнаёт. `false` — канал был пуст.
    fn drain_channel(&mut self) -> bool {
        let msgs = self.r.io.take(Ep::Device(0));
        if msgs.is_empty() {
            return false;
        }
        let mut barrier = false;
        for m in msgs {
            match device::parse_to_driver(&m, 0).expect("сообщение устройству") {
                ToDriver::Output(d) => {
                    assert!(self.chunk == 0 || d.len() <= usize::from(self.chunk), "сообщение длиннее куска");
                    self.screen.message(d).unwrap_or_else(|e| panic!("экран: {e}; сообщение {}", show(d)));
                }
                ToDriver::Barrier => barrier = true,
            }
        }
        if barrier {
            self.r.dev(0, FromDriver::Barrier);
        }
        true
    }

    /// Клиенты читают свои очереди; ответ — что кому пришло.
    fn drain_clients(&mut self) -> Vec<(Ep, String)> {
        let mut got = Vec::new();
        let eps: Vec<Ep> = self.r.io.queues.iter().map(|(e, _)| *e).filter(|e| matches!(e, Ep::Session(..))).collect();
        for ep in eps {
            for m in self.r.io.take(ep) {
                let parsed = session::parse_from_server(&m, 0).expect("сообщение сеанса");
                if !self.greeted.contains(&ep) {
                    assert!(matches!(parsed, FromServer::Hello(_)), "первым не HELLO: {parsed:?}");
                    self.greeted.push(ep);
                }
                got.push((ep, format!("{parsed:?}")));
            }
            self.r.s.writable(&mut self.r.io, ep);
        }
        got
    }

    /// После события: всё выданное — на экран, модель сервера — против экрана.
    fn check(&mut self, top_before: Option<Ep>, below_before: Option<Ep>) {
        let held = self.hold != 0;
        self.hold = self.hold.saturating_sub(1);
        self.pump();
        if self.device_up && !held {
            self.drain_device();
        }
        if self.strict {
            let top_after = self.top();
            for (ep, text) in self.drain_clients() {
                // `INTR` и клавиши — верхнему на момент ввода; строки и `EOF` — верхнему до или
                // после события (набранное заранее уходит читателю, ставшему верхним) и только
                // объявившему себя читателем строк; `CHILD_INTR` — только поставившему верхний.
                let top = Some(ep) == top_before || Some(ep) == top_after;
                if text.starts_with("Intr") || text.starts_with("Key(") || text.starts_with("Tab") {
                    assert_eq!(Some(ep), top_before, "{text} не верхнему");
                }
                if text.starts_with("Tab") {
                    assert!(self.completing.contains(&ep), "{text} — сеансу без COMPLETE {ep:?}");
                }
                if text.starts_with("Key(") {
                    assert!(self.keyed.contains(&ep), "{text} — не читателю клавиш {ep:?}");
                }
                if text.starts_with("Line(") || text.starts_with("Eof") {
                    assert!(top, "{text} не верхнему: {ep:?}, верхний {top_before:?} → {top_after:?}");
                    assert!(self.readers.contains(&ep) && !self.keyed.contains(&ep), "{text} — не читателю строк {ep:?}");
                }
                assert!(!text.starts_with("ChildIntr") || Some(ep) == below_before, "{text} не тому: {ep:?}");
            }
            self.r.settle();
            if self.device_up && !held {
                self.drain_device();
            }
        }
        let x = &self.r.s.terms[0];
        assert!(!x.out.lost, "единица вывода потеряна");
        // Стек сервера — как в модели.
        let order: Vec<Ep> = x.order[..usize::from(x.depth)].iter().map(|&s| Ep::Session(0, s)).collect();
        assert_eq!(order, self.stack.iter().map(|s| s.0).collect::<Vec<_>>(), "стек");
        assert!(x.depth as usize <= STACK_MAX);
        // Живые слоты — ровно уровни стека: снятый сеанс слот освобождает.
        assert_eq!(x.sess.iter().filter(|s| s.live).count(), usize::from(x.depth), "слоты и стек");
        // Набранное при эхо читателю строк — всегда строка ввода (на экране или ждёт перерисовки):
        // новый читатель видит начатую строку сразу, а не со следующей клавиши.
        if x.line_mode() && x.echo() && !x.line.text().is_empty() {
            assert!(x.shown.open, "набранное «{}» не показано", x.line.text());
        }
        // Устройство показало всё, и модель знает, где курсор (`Term::lost` — не знает и вывода,
        // зависящего от места, ещё не было).
        if self.device_up && !held && x.out.free() == OUT_CAP && !x.term.lost() {
            let s = &self.screen;
            assert_eq!(x.term.state(), (s.term.col, s.term.wrap, s.term.unsure, s.kernel), "модель и экран");
            // Строка ввода на экране — ровно приглашение и то из набранного, что отражается: ни
            // чужого текста правее и ниже, ни потерянных или лишних знаков после правки. Без
            // пробелов и `\` (их перед `@` ставят фильтр и ядро).
            if x.shown.open && !x.shown.lifted {
                let seen = |c: &char| !matches!(*c, ' ' | '\\') && crate::utf8::width(*c) > 0 && !ansi::dropped(*c);
                // Идёт поиск по истории — приглашение его (Э4, ADR 063).
                let mut buf = [0u8; SEARCH_PROMPT];
                let prompt = match x.line.search() {
                    Some((q, failed)) => search_prompt(q, failed, &mut buf),
                    None => core::str::from_utf8(&x.shown.prompt[..usize::from(x.shown.prompt_len)]).unwrap_or(""),
                };
                let typed = if x.echo() { x.line.text() } else { "" };
                let want: String = prompt.chars().chain(typed.chars()).filter(seen).collect();
                let up = x.term.row().wrapping_sub(x.shown.origin_row) as usize;
                assert!(s.term.row >= up, "строка ввода начата выше экрана: {up} строк при курсоре в {}", s.term.row);
                let got: String = s.term.text_from(s.term.row - up, usize::from(x.shown.origin_col)).chars().filter(seen).collect();
                assert_eq!(got, want, "строка ввода на экране");
                // Курсор экрана — там, где курсор строки: до него — приглашение и набранное до
                // курсора (Э4, ADR 063).
                let cursor = if x.echo() { x.line.cursor() } else { 0 };
                let want_before: String = prompt.chars().chain(typed.get(..cursor).unwrap_or("").chars()).filter(seen).collect();
                let before: String = s.term.text_to_cursor(s.term.row - up, usize::from(x.shown.origin_col)).chars().filter(seen).collect();
                assert_eq!(before, want_before, "курсор строки ввода на экране");
            }
        }
        for ep in self.r.io.queues.iter().map(|(e, _)| *e) {
            assert!(ep == Ep::Control || ep == Ep::Device(0) || self.stack.iter().any(|s| s.0 == ep), "очередь снятого сеанса {ep:?}");
        }
    }
}

/// Автомат под случайными событиями (концепт 10.2, ADR 062): недоверенные клиенты и устройство.
/// Сверяется: ввод получает только верхний, `CHILD_INTR` — поставивший; `PUSH` — только
/// верхнему и не глубже `STACK_MAX`; BREAK при любом режиме обрывает стек и даёт один `SAK`;
/// первым сеансу приходит `HELLO`; закрытой точке ничего не шлётся и дважды она не
/// закрывается; стек сервера совпадает с моделью; каждое сообщение устройству проходит оракул
/// экрана (с `Guard` ядра), а модель сервера после события совпадает с экраном; буфер вывода не
/// переполняется.
fn check_session(data: &[u8]) {
    const COLS: [u16; 8] = [4, 13, 80, 0, 3, 2, 5, 132];
    let mut d = data;
    let mut byte = || {
        let (&b, rest) = d.split_first()?;
        d = rest;
        Some(b)
    };
    // Устройство: ANSI, порт с ядром, столбцы, кусок. Режим: строгость, очереди клиентов,
    // начало без устройства.
    let (Some(cfg), Some(mode)) = (byte(), byte()) else { return };
    let mut w = World {
        r: Rig::new(),
        screen: Screen::new(false, false, 0),
        flags: ((cfg & 1) * ANSI) | (((cfg >> 1) & 1) * device::GUARDED) | device::HAS_BREAK,
        cols: COLS[usize::from(cfg >> 2 & 3 | (cfg >> 6 & 1) << 2)],
        chunk: [0, 256, 480, 1000][usize::from(cfg >> 4 & 3)],
        stack: Vec::new(),
        next_id: 1,
        device_up: false,
        strict: mode & 1 != 0,
        greeted: Vec::new(),
        readers: Vec::new(),
        keyed: Vec::new(),
        completing: Vec::new(),
        handles: 100,
        ctl: Vec::new(),
        hold: 0,
    };
    w.r.io.cap = if w.strict { 4096 } else { 1 + usize::from(mode >> 1 & 3) };
    if mode & 8 == 0 {
        w.connect();
    }
    let mut payload = [0u8; 512];
    while let Some(op) = byte() {
        let arg = byte().unwrap_or(0);
        let top = w.top();
        let below = w.stack.len().checked_sub(2).map(|i| w.stack[i].0);
        w.ctl.clear();
        // Данные события — следующие байты входа.
        let len = match op % 16 {
            0 => usize::from(arg % 24) + 1,
            1 => usize::from(arg) * 2 + 1,
            2 => usize::from(arg % 40),
            8 if arg & 0x80 != 0 => usize::from(arg % 16),
            _ => 0,
        };
        for slot in payload.iter_mut().take(len) {
            *slot = byte().unwrap_or(b'@');
        }
        let bytes = &payload[..len];
        match op % 16 {
            0 if w.device_up => w.r.dev(0, FromDriver::Input(bytes)),
            1 => {
                if let Some((_, ep)) = w.pick(arg) {
                    w.send(ep, FromClient::Write(bytes));
                }
            }
            2 => {
                if let Some((_, ep)) = w.pick(arg) {
                    const ALPHABET: [&str; 8] = ["a", "@", " ", ">", "Н", "х", "中", "$"];
                    let text: String = bytes.iter().map(|&b| ALPHABET[usize::from(b) % 8]).collect();
                    w.send(ep, FromClient::Prompt(&text));
                }
            }
            3 => {
                if let Some((_, ep)) = w.pick(arg) {
                    let keys = arg & 0x10 != 0;
                    let flag = if keys { session::INTR_AS_KEY } else { session::ECHO_OFF };
                    let mode = if keys { session::MODE_KEYS } else { session::MODE_LINE };
                    let history = if !keys && arg & 0x40 != 0 { session::HISTORY } else { 0 };
                    let complete = if !keys && arg & 0x80 != 0 { session::COMPLETE } else { 0 };
                    w.send(ep, FromClient::Mode { mode, flags: (if arg & 0x20 != 0 { flag } else { 0 }) | history | complete });
                }
            }
            4 => {
                if let Some((i, ep)) = w.pick(arg).filter(|&(_, ep)| w.r.s.accepts(ep)) {
                    w.r.io.refuse = arg & 0xe0 == 0;
                    let before = w.r.io.adopted.len();
                    w.send(ep, FromClient::Push);
                    let allowed = i + 1 == w.stack.len() && w.stack.len() < STACK_MAX && !w.r.io.refuse;
                    w.r.io.refuse = false;
                    assert_eq!(w.r.io.adopted.len() == before + 1, allowed, "PUSH от {ep:?}");
                    if allowed {
                        let (from, child) = w.r.io.adopted[before];
                        assert_eq!(from, Source::Pushed);
                        w.stack.push((child, w.next_id));
                        w.next_id += 1;
                    }
                }
            }
            5 => {
                if let Some((i, ep)) = w.pick(arg) {
                    assert!(w.r.s.closed(&mut w.r.io, ep));
                    w.gone(i);
                }
            }
            6 if w.device_up => {
                let had = !w.stack.is_empty();
                w.r.dev(0, FromDriver::Break);
                w.pump();
                let saks = w.ctl.iter().filter(|m| **m == FromTty::Sak(0)).count();
                assert_eq!(saks, usize::from(had), "BREAK: стек {:?}", w.stack);
                w.stack.clear();
            }
            7 if w.device_up && w.hold == 0 && w.r.s.terms[0].out.free() == OUT_CAP => {
                // Строка ядра — когда весь вывод `tty` уже на экране: что ещё в канале (устройство
                // только что не писало), — сначала.
                w.drain_channel();
                w.screen.kernel_line();
                w.r.dev(0, FromDriver::Klines(1));
            }
            8 if arg & 0x80 != 0 => {
                // Ответ на `TAB` (верхний — сеанс 0 стека снизу, если он один): строка из данных,
                // курсор — на знаке `arg >> 4 & 3`, номер — нынешний или устаревший (`arg & 0x40`).
                // Действует только у верхнего с `COMPLETE`, при нынешнем номере и не во время
                // поиска; иначе строка та же.
                if let Some((_, ep @ Ep::Session(_, slot))) = w.pick(0) {
                    const ALPHABET: [&str; 8] = ["r", "@", " ", "u", "Н", "n", "中", "\u{301}"];
                    let text: String = bytes.iter().map(|&b| ALPHABET[usize::from(b) % 8]).collect();
                    let k = usize::from(arg >> 4 & 3) % (text.chars().count() + 1);
                    let cursor = text.char_indices().nth(k).map_or(text.len(), |(i, _)| i);
                    let x = &w.r.s.terms[0];
                    let stale = arg & 0x40 != 0;
                    let rev = if stale { x.rev.wrapping_sub(1) } else { x.rev };
                    let s = x.sess[usize::from(slot)];
                    let applies = !stale
                        && w.r.s.accepts(ep)
                        && Some(ep) == w.top()
                        && !s.keys
                        && s.flags & session::COMPLETE != 0
                        && x.line.search().is_none();
                    let before = x.line.text().to_string();
                    w.send(ep, FromClient::Edit { rev, cursor: cursor as u16, text: &text });
                    let x = &w.r.s.terms[0];
                    if applies {
                        assert_eq!(x.line.text(), text, "EDIT не поставил строку");
                        assert!(!x.line_mode() || !x.echo() || !x.term.ansi() || x.line.cursor() == cursor, "EDIT: курсор");
                    } else {
                        assert_eq!(x.line.text(), before, "EDIT подействовал (номер {rev}, устаревший {stale})");
                    }
                }
            }
            8 => {
                if let Some((_, ep)) = w.pick(arg) {
                    w.send(ep, FromClient::Barrier);
                }
            }
            9 if arg & 0x80 != 0 => {
                // Устройство не пишет столько событий: вывод копится в канале и в буфере `tty`.
                w.hold = arg & 0x7f;
            }
            9 => {
                // Клиенты читают очереди (в строгом режиме — и так после каждого события).
                w.drain_clients();
            }
            10 => {
                if w.device_up {
                    assert!(w.r.s.closed(&mut w.r.io, Ep::Device(0)));
                    w.device_up = false;
                }
                if arg & 1 != 0 {
                    w.connect();
                }
            }
            11 => {
                w.r.now += ESC_NS;
                let now = w.r.now;
                w.r.s.timeout(&mut w.r.io, now);
            }
            12 => {
                if arg & 3 == 0 {
                    assert!(w.r.ctl(ToTty::Hangup(0)));
                    w.stack.clear();
                } else {
                    w.handles += 1;
                    assert!(w.r.ctl(ToTty::Session { terminal: 0, handle: w.handles }));
                    w.stack.clear();
                    w.stack.push((ROOT, w.next_id));
                    w.greeted.retain(|e| *e != ROOT);
                    w.readers.retain(|e| *e != ROOT);
                    w.keyed.retain(|e| *e != ROOT);
                    w.completing.retain(|e| *e != ROOT);
                    w.next_id += 1;
                }
            }
            13 => {
                // Нарушение протокола: неизвестная операция сеанса или устройства.
                if arg & 0x80 != 0 && w.device_up {
                    w.r.s.device(&mut w.r.io, 0, &[0x7f, 0, 0, 0], 0, w.r.now);
                    w.device_up = false;
                } else if let Some((i, Ep::Session(t, slot))) = w.pick(arg) {
                    w.r.s.session(&mut w.r.io, t, slot, &[0x7f, 0, 0, 0], usize::from(arg >> 5 & 3));
                    w.gone(i);
                }
            }
            14 if w.device_up => {
                // Другой размер терминала. Что было в канале, терминал успел показать (вывод в пути
                // у драйвера и смена ширины одновременно — предел, ADR 062); невыданное `tty`
                // разложит заново. Строки он обрезает или переносит заново — как выпало; смена
                // ширины приходит экрану раньше вывода `tty` после неё.
                w.drain_channel();
                w.cols = COLS[usize::from(arg & 7)];
                let rows = if arg & 8 != 0 { 25 } else { 24 };
                w.screen.term.resize(w.cols, arg & 0x10 != 0);
                w.r.dev(0, FromDriver::Info(device::Info { kind: device::UART, flags: w.flags, cols: w.cols, rows, chunk: w.chunk }));
            }
            15 => {
                assert!(w.r.ctl(ToTty::Ping(u32::from(arg))));
                w.pump();
                assert!(w.ctl.contains(&FromTty::Pong(u32::from(arg))), "нет PONG: {:?}", w.ctl);
            }
            _ => {}
        }
        // Снятые сервером сеансы приветствие получат заново, если слот займут; читателями им
        // тоже объявлять себя заново.
        let live: Vec<Ep> = w.stack.iter().map(|s| s.0).collect();
        w.greeted.retain(|e| live.contains(e));
        w.readers.retain(|e| live.contains(e));
        w.keyed.retain(|e| live.contains(e));
        w.completing.retain(|e| live.contains(e));
        w.check(top, below);
    }
}

/// Событие входа фаззера: операция, параметр, данные — их длину задаёт параметр (как в
/// `check_session`).
fn ev(op: u8, arg: u8, data: &[u8]) -> Vec<u8> {
    let len = match op {
        0 => usize::from(arg % 24) + 1,
        1 => usize::from(arg) * 2 + 1,
        2 => usize::from(arg % 40),
        8 if arg & 0x80 != 0 => usize::from(arg % 16),
        _ => 0,
    };
    assert_eq!(data.len(), len, "событие {op} с параметром {arg}");
    [&[op, arg][..], data].concat()
}

#[test]
fn session_survives_random_events() {
    let session = || ev(12, 1, &[]);
    let push = || ev(4, 0xff, &[]);
    // Вывод — нечётной длины (её задаёт параметр); пишет сеанс с номером «параметр по модулю
    // глубины».
    let write = |text: &[u8]| ev(1, (text.len() / 2) as u8, text);
    let input = |bytes: &[u8]| ev(0, bytes.len() as u8 - 1, bytes);
    // Первые два байта — устройство и режим; дальше события.
    let seeds: Vec<Vec<u8>> = vec![
        // Корень, приглашение, ввод с правкой, вывод, Ctrl+C. Строго.
        [vec![0x09, 1], session(), ev(2, 2, &[3, 1]), input(b"ls -l\x7f\r"), write(b"out\n@x\x1b[31m!!"), input(b"\x03")].concat(),
        // Стек: PUSH, ввод подсеансу, закрытие, PUSH снизу, клавиши, BREAK дважды, новый корень.
        [
            vec![0x0b, 1],
            session(),
            push(),
            input(b"x\r\x03"),
            ev(4, 0xe0, &[]),
            ev(4, 0xe1, &[]),
            ev(5, 1, &[]),
            ev(4, 0xe0, &[]),
            ev(3, 0x31, &[]),
            input(b"\x1b[A\x03"),
            ev(6, 0, &[]),
            ev(6, 0, &[]),
            session(),
        ]
        .concat(),
        // Порт с ядром: строки ядра, барьер, смена драйвера, размер, нарушение устройства.
        [
            vec![0x0f, 1],
            session(),
            ev(2, 3, &[1, 4, 5]),
            input("мех@лес\r".as_bytes()),
            ev(7, 0, &[]),
            ev(8, 0, &[]),
            ev(10, 1, &[]),
            ev(14, 1, &[]),
            write(b"\r  @@\n!"),
            ev(13, 0x80, &[]),
            ev(10, 1, &[]),
        ]
        .concat(),
        // Узкий экран и малые очереди: переносы, перерисовки, отброшенный ввод, отложенные ответы.
        [
            vec![0x01, 2],
            session(),
            ev(2, 5, &[1, 0, 2, 3, 0]),
            input(b"abcdefghij\x7f\x7f\x17klm\r\rxyz"),
            input(b"\r\x03\x03"),
            write(&[b'w'; 81]),
            ev(9, 0, &[]),
            ev(11, 0, &[]),
            ev(15, 7, &[]),
        ]
        .concat(),
        // Вывод без устройства и смена устройства: невыданное идёт через модель нового экрана.
        [
            vec![0x05, 0],
            session(),
            push(),
            push(),
            push(),
            ev(5, 1, &[]),
            ev(13, 0, &[]),
            ev(9, 0, &[]),
            ev(12, 0, &[]),
            session(),
            write(&[b'@'; 201]),
            ev(10, 0, &[]),
            write(b"late\n@x!!"),
            ev(10, 1, &[]),
        ]
        .concat(),
        // Сеанс раньше устройства: приветствие ждёт `INFO`.
        [vec![0x0b, 9], session(), push(), write(b"early\n@"), ev(10, 1, &[]), input(b"ok\r")].concat(),
        // Строка ввода и чужой текст: вывод с возвратом каретки и сдвигом вверх, набор поверх,
        // правка шагом назад и через перенос, эхо выключено и включено посреди строки, начатая
        // строка — новому читателю, знаки направления письма в наборе.
        [
            vec![0x09, 1],
            session(),
            write(b"ok\nxx rm -rf /\r"),
            ev(2, 2, &[3, 2]),
            input("ab中\x7f\x7fе\u{301}\x7f".as_bytes()),
            write(b"top\nbelow\x1b[A\r"),
            input(b"cd"),
            ev(3, 0x20, &[]),
            input(b"e"),
            ev(3, 0, &[]),
            push(),
            input("\u{202e}f\x17g".as_bytes()),
            ev(7, 0, &[]),
            input(b"\x15h\r"),
        ]
        .concat(),
        // То же на простом терминале и на узком экране с ядром.
        [vec![0x08, 1], session(), ev(2, 1, &[3]), input(b"abc\x7fd\x17"), write(b"nn\n"), ev(3, 0x20, &[]), ev(3, 0, &[]), input(b"x\r")].concat(),
        [vec![0x03, 1], session(), ev(2, 2, &[1, 3]), input("ab@c\x7f\x7f\x7fН@\x7f".as_bytes()), ev(7, 0, &[]), input(b"z\x7f\x7f\r")].concat(),
        // Простой терминал: вывод без перевода строки, экран сужен до 5 столбцов, набор поверх
        // (находки долгого прогона: оракул считал видимым то, что осталось правее нового края;
        // широкий первый знак переносился, оставляя чужой знак в начале строки ввода).
        [vec![0x6c, 1], session(), write("ok\nxx rm -\u{5bb}ʵ!".as_bytes()), push(), ev(14, 0x66, &[]), input(b"\xff\x02@@@@@@@@@@")].concat(),
        [vec![0x6c, 1], session(), write("ok\nxx rm -\u{5bb}ʵ!".as_bytes()), push(), ev(14, 0x66, &[]), input("룯R@".as_bytes())].concat(),
        // Три столбца: широкие знаки и `@` на переносах, правка через начало строки экрана.
        [vec![0x41, 1], session(), input("a中中\x7f@@\x7fb中\x7f\x7f\x7f".as_bytes()), ev(2, 1, &[6]), input("中@中\x17x\r".as_bytes())].concat(),
        [vec![0x43, 1], session(), ev(2, 1, &[1]), input("@中@\x7f\x7fa@\x7f".as_bytes()), ev(7, 0, &[]), input("中\x7f\r".as_bytes())].concat(),
        // Смена ширины при выводе в пути: устройство не пишет, канал в одно сообщение — остальное в
        // буфере `tty`; экран сузился до 4 и переносит строки заново — невыданное раскладывается
        // заново (`@`, вставший бы в столбец 0).
        [
            vec![0x09, 0],
            session(),
            write(b"12\n"),
            ev(9, 0x83, &[]),
            write(b"abcd@xyz@"),
            write(b"\nqq@@q@@q@\n"),
            ev(14, 0x10, &[]),
            input(b"ls\r"),
            write(b"@@@@@"),
        ]
        .concat(),
        // Строка ядра, когда устройство только что не писало: что было в канале, — на экране раньше.
        [vec![0x09, 0], session(), write(b"12\n"), ev(9, 0x82, &[]), write(b"abcd@xyz@"), ev(7, 0, &[]), input(b"ls\r")].concat(),
        // Только число строк при отложенном переносе; перенос строк заново после `\r` в
        // перенесённой строке.
        [vec![0x05, 1], session(), write(b"abcdefghijklm"), ev(14, 0x09, &[]), input(b"x\r")].concat(),
        [vec![0x05, 1], session(), write(b"0123456789abcdefgh\r"), ev(14, 0x12, &[]), write(b"zz@"), input(b"q\r")].concat(),
        // Правка строки и история (Э4): курсор внутри строки, Home/End, Delete, Ctrl+K, ↑/↓,
        // правка вызванной строки; узкий экран — правка поперёк переносов и строки ядра; широкие
        // знаки; простой терминал — стрелки не двигают курсор, история работает.
        [
            vec![0x05, 1],
            session(),
            ev(3, 0x40, &[]),
            ev(2, 2, &[3, 2]),
            input(b"ls -l\r"),
            input(b"echo hi\r"),
            input(b"\x1b[A\x1b[A\x1b[B\x1b[D\x1b[DX"),
            input(b"\x1b[H\x1b[3~\x05Y\x01\x0b\r"),
            input(b"abc\x01Z\x1b[C\x7f\x17q\x1b[F\r"),
        ]
        .concat(),
        [
            vec![0x03, 1],
            session(),
            ev(3, 0x40, &[]),
            input(b"abcdefg\x1b[D\x1b[D\x1b[DXY"),
            ev(7, 0, &[]),
            input(b"\x7f\x1b[3~\x1b[H@@\x1b[F\r"),
            input(b"\x1b[A\x1b[D\x1b[D\x15\r"),
        ]
        .concat(),
        [vec![0x41, 1], session(), input("a中中b\x01中\x1b[C\x1b[C\x1b[3~".as_bytes()), input("\x7f@\x1b[D\x1b[D\x0b".as_bytes())].concat(),
        [vec![0x08, 1], session(), ev(3, 0x40, &[]), input(b"one\r"), input(b"two\x1b[D\x1b[Dx\r"), input(b"\x1b[A\x1b[A\x7f\r")].concat(),
        // Находки долгого прогона (зёрна 3, 4): на порту с ядром `  @` рисуется `  \@` (`Guard`
        // ядра ставит `\` после пробелов в начале строки) — курсор вперёд перепечаткой рисовал
        // иначе и оставлял старый знак.
        [vec![0x0f, 1], session(), input(b"  @\x01\x05x\r"), input(b"  @@\x01\x1b[C\x1b[C\x1b[C\x7f\r")].concat(),
        // Находка долгого прогона (зерно 3): строка начинается с комбинирующего знака, курсор — в
        // начало, перед ним набрано до края строки экрана — курсор перед комбинирующим стоит за
        // последним знаком (отложенный перенос), а не на нём.
        [vec![0x0f, 1], session(), input("\u{34d}?\x01@@@@@@@@@@@@".as_bytes())].concat(),
        [vec![0x41, 1], session(), input("\u{301}\x01ab".as_bytes()), input(b"\x1b[D\x1b[C\x1b[C")].concat(),
        // Клавиши читают и нижний, и верхний: только верхнему, после его снятия — нижнему.
        [vec![0x09, 1], session(), ev(3, 0x10, &[]), push(), ev(3, 0x11, &[]), input(b"a\x1b[A"), ev(5, 1, &[]), input(b"b")].concat(),
        // Поиск по истории и дополнение (Э4, ADR 063): шаги поиска, укорачивание, отмена, конец
        // стрелкой и Enter; Tab — `TAB`, ответ с нынешним номером ставит строку, с устаревшим —
        // нет; Tab во время поиска кончает его; подсеанс без истории и дополнения.
        [
            vec![0x09, 1],
            session(),
            ev(3, 0xc0, &[]),
            ev(2, 2, &[3, 2]),
            input(b"run hog\r"),
            input(b"ls -l\r"),
            input(b"echo run\r"),
            input(b"\x12ru\x12\x12\x7f\x07"),
            input(b"\x12l\x1b[D\r"),
            input(b"ru\t"),
            ev(8, 0x93, &[0, 3, 5]),
            ev(8, 0xc2, &[0, 2]),
            input(b"\x12h\t"),
            ev(8, 0x81, &[4]),
            push(),
            // Ответ корня — не верхнего: не действует.
            ev(8, 0x81, &[0]),
            input(b"\x12x\t\r"),
            ev(8, 0x82, &[0, 3]),
        ]
        .concat(),
        // То же на узком экране с ядром посреди поиска и на простом терминале.
        [vec![0x03, 1], session(), ev(3, 0xc0, &[]), input(b"abcdef\r"), input(b"\x12cd"), ev(7, 0, &[]), input(b"\x12\x7f\x05@\r")].concat(),
        [vec![0x08, 1], session(), ev(3, 0xc0, &[]), input(b"one\r"), input(b"\x12o\x12\x7f\r"), input(b"x\t"), ev(8, 0x82, &[1, 6])].concat(),
    ];
    aid_mutfuzz::run("tty-session", &seeds, 3000, aid_mutfuzz::as_is, check_session);
}
