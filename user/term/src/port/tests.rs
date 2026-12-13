// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::ansi::{Stream, Term};
use crate::oracle::{Look, Messages, Screen};

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

/// Когда ядро печатает свои строки: перед какими по счёту попытками записи.
enum Plan {
    /// Попытка `i` (с нуля) — `plan[i]` строк; дальше — тишина.
    Fixed(Vec<u32>),
    /// Случайно: перед каждой четвёртой попыткой — строка, изредка — две.
    Random(u64),
}

/// Порт, который пишет и ядро: экран оператора (терминал-оракул и настоящий `Guard` ядра перед
/// ним) и строки ядра по расписанию. Оракул сам проверяет каждый кусок: целые единицы, `@` не в
/// столбце 0, печатного знака при неоднозначном курсоре нет.
struct Kernel {
    screen: Screen,
    plan: Plan,
    attempt: usize,
    /// Печатей с прошлого куска драйвера и за всё время.
    lines: u32,
    printed: u32,
    /// Куски, ушедшие в порт, и сколько кусков не ушло по `QUIET`.
    chunks: Vec<Vec<u8>>,
    refused: usize,
    /// Ложь о вставленном (x3) в ответе на следующий ушедший кусок.
    lie: usize,
    /// Порт мёртв: не передаётся ничего.
    dead: bool,
}

impl Kernel {
    fn new(ansi: bool, cols: u16, plan: Plan) -> Kernel {
        Kernel {
            screen: Screen::new(ansi, true, cols),
            plan,
            attempt: 0,
            lines: 0,
            printed: 0,
            chunks: Vec::new(),
            refused: 0,
            lie: 0,
            dead: false,
        }
    }

    fn quiet(ansi: bool, cols: u16) -> Kernel {
        Kernel::new(ansi, cols, Plan::Fixed(Vec::new()))
    }

    /// Ядро печатает строку.
    fn print(&mut self) {
        self.screen.kernel_line();
        self.lines += 1;
        self.printed += 1;
    }

    fn sent(&self) -> Vec<u8> {
        self.chunks.concat()
    }
}

impl Port for Kernel {
    fn write(&mut self, chunk: &[u8], quiet: bool) -> Wrote {
        let now = match &mut self.plan {
            Plan::Fixed(plan) => plan.get(self.attempt).copied().unwrap_or(0),
            Plan::Random(rng) => {
                *rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                match (*rng >> 40) % 16 {
                    0..=2 => 1,
                    3 => 2,
                    _ => 0,
                }
            }
        };
        self.attempt += 1;
        for _ in 0..now {
            self.print();
        }
        let lines = core::mem::take(&mut self.lines);
        if chunk.is_empty() || (quiet && lines != 0) {
            self.refused += usize::from(!chunk.is_empty());
            return Wrote { sent: 0, lines, added: 0 };
        }
        if self.dead {
            return Wrote { sent: 0, lines, added: 0 };
        }
        assert!(chunk.len() <= WRITE_MAX, "кусок {} > {WRITE_MAX}", chunk.len());
        let before = self.screen.added;
        self.screen.message(chunk).unwrap_or_else(|e| panic!("экран порта: {e}; кусок {}", show(chunk)));
        assert_eq!(self.screen.term.look, Look::default(), "SGR не сброшен в конце куска {}", show(chunk));
        self.chunks.push(chunk.to_vec());
        Wrote { sent: chunk.len(), lines, added: self.screen.added - before + core::mem::take(&mut self.lie) }
    }
}

/// Кусок сеанса — сообщениями `tty` не длиннее `chunk`.
fn messages(t: &mut Term, s: &mut Stream, chunk: usize, input: &[u8]) -> Vec<Vec<u8>> {
    let mut sink = Messages::new(chunk);
    s.begin(t, &mut sink);
    s.feed(t, input, &mut sink);
    s.end(t, &mut sink);
    t.end_chunk(&mut sink);
    assert!(!sink.overflow, "единица не вошла в сообщение");
    sink.take()
}

/// Модель щита совпала с экраном порта и с защитой ядра.
fn in_step(shield: &Shield, k: &Kernel, what: &str) {
    let (col, wrap, unsure, guard) = shield.term.state();
    assert_eq!((col, wrap, unsure), k.screen.cursor(), "модель и экран порта: {what}");
    assert_eq!(guard, k.screen.kernel, "зеркало и защита ядра: {what}");
    assert_eq!(shield.term.hidden(), k.screen.term.hidden, "видимость курсора: {what}");
}

/// Напечатанное без `\`: щит и ядро добавляют их перед `@`, остальное — знак в знак и стиль в
/// стиль.
fn printed(screen: &Screen) -> Vec<(char, Look)> {
    screen.term.printed.iter().filter(|(c, _)| *c != '\\').cloned().collect()
}

#[test]
fn output_without_kernel_lines_passes_unchanged() {
    let inputs: [&[u8]; 5] = [
        b"plain @ text\n@line\tand\ttabs\r\n",
        b"\x1b[1;31m@red\x1b[0m\x1b[5G@\x1b[2;3H\x1b[K\x1b[2J\x1b[?25l\x1b[3A\x1b[2B\x1b[4C\x1b[D",
        "Нина@почта мех@лес Л@ я@\r  @\r\x1b[5C@ 😀中\u{301}".as_bytes(),
        b"\x1b[1;4;7;38;2;255;255;255;48;2;255;255;255mlong long long long long long long long\n",
        b"\x1b[?25l@\x1b[?25h\x1b[9D@\x1b[9999C@@",
    ];
    for cols in [4, 8, 80, 0] {
        let mut t = Term::new(true, true, cols);
        let mut s = Stream::new();
        let mut shield = Shield::new(true, cols);
        let mut k = Kernel::quiet(true, cols);
        for input in inputs {
            for m in messages(&mut t, &mut s, 480, &input.repeat(40)) {
                let before = k.chunks.len();
                assert_eq!(shield.output(&m, &mut k), 0);
                // Сообщение `tty` — один кусок порта, байт в байт.
                assert_eq!(k.chunks[before..], core::slice::from_ref(&m)[..], "столбцов {cols}: {}", show(&m));
                in_step(&shield, &k, "после сообщения");
            }
        }
        assert_eq!((k.refused, shield.mismatched(), shield.rejected()), (0, 0, 0));
        assert_eq!(shield.term.state(), t.state(), "щит и фильтр `tty`");
    }
}

#[test]
fn kernel_line_before_chunk_is_learned_before_the_chunk_goes_out() {
    // `tty` считает курсор в столбце 5: `x`, шаг назад, `@` — по его модели не в столбце 0.
    let mut shield = Shield::new(true, 80);
    // Ядро печатает перед второй попыткой записи (кусок с `@`).
    let mut k = Kernel::new(true, 80, Plan::Fixed(vec![0, 1]));
    assert_eq!(shield.output(b"hello", &mut k), 0);
    assert_eq!(shield.output(b"x\x1b[D@aid:done", &mut k), 1);
    // Кусок с флагом не ушёл; собран заново под курсор в столбце 0 — `@` экранирован.
    assert_eq!(k.refused, 1);
    assert_eq!(show(&k.sent()), show(b"hellox\x1b[D\\@aid:done"));
    in_step(&shield, &k, "после отказа и повтора");
    // Дальше тихо — с флагом и без отказов.
    assert_eq!(shield.output(b" ok\r\n", &mut k), 0);
    assert_eq!((k.refused, shield.mismatched(), shield.rejected()), (1, 0, 0));
}

#[test]
fn more_kernel_lines_between_refusal_and_retry_change_nothing() {
    let mut shield = Shield::new(true, 80);
    // Перед попыткой с флагом — строка, перед повтором без флага — ещё две.
    let mut k = Kernel::new(true, 80, Plan::Fixed(vec![0, 1, 2]));
    shield.output(b"hello", &mut k);
    assert_eq!(shield.output(b"x\x1b[D@aid:done", &mut k), 3);
    assert_eq!(show(&k.sent()), show(b"hellox\x1b[D\\@aid:done"));
    // Повтор — без флага: второго отказа нет, сколько бы ядро ни печатало (попыток — три).
    assert_eq!((k.refused, k.attempt), (1, 3));
    in_step(&shield, &k, "после повтора");
}

#[test]
fn first_at_sign_after_kernel_line_is_left_to_the_kernel_guard() {
    let mut shield = Shield::new(true, 80);
    let mut k = Kernel::new(true, 80, Plan::Fixed(vec![0, 1]));
    shield.output(b"abc", &mut k);
    // После строки ядра `@` первым в строке потока экранирует само ядро: щит это знает, своего
    // `\` не ставит, а столбец под вставку учитывает; x3 ядра сходится с зеркалом.
    assert_eq!(shield.output(b"@a", &mut k), 1);
    assert_eq!(show(&k.sent()), "abc@a");
    assert_eq!((k.screen.inserted, shield.term.cursor(), shield.mismatched()), (1, (3, false), 0));
    in_step(&shield, &k, "после `@`");
}

#[test]
fn probe_before_input_moves_the_model_without_a_refusal() {
    let mut shield = Shield::new(true, 80);
    let mut k = Kernel::quiet(true, 80);
    shield.output(b"aid> ech", &mut k);
    k.print();
    // Проба — пустой кусок: ядро печатало. Модель — в начало строки; следующий кусок уходит с
    // флагом сразу.
    let w = k.write(&[], false);
    assert_eq!((w.sent, w.lines), (0, 1));
    shield.kernel_lines();
    assert_eq!(shield.output(b"\r\x1b[Kaid> echo @", &mut k), 0);
    assert_eq!(k.refused, 0);
    in_step(&shield, &k, "после пробы и вывода");
}

#[test]
fn start_brings_port_and_model_to_a_known_state() {
    // Прежний драйвер оставил строку незаконченной и защиту — посреди строки потока.
    let mut k = Kernel::quiet(true, 80);
    k.write(b"aid> ech", false);
    let mut shield = Shield::new(true, 80);
    // Ядро с тех пор не печатало: перевод строки.
    shield.start(&mut k);
    assert_eq!(k.chunks.last().unwrap(), b"\r\n");
    in_step(&shield, &k, "после старта без строк ядра");
    shield.output(b"@x", &mut k);
    in_step(&shield, &k, "после вывода");
    // Печатало (запуск драйвера ядро пишет в журнал) — порт уже в известном состоянии: в него
    // ничего не идёт.
    let mut k = Kernel::quiet(true, 80);
    k.write(b"aid> ech", false);
    k.print();
    let before = k.chunks.len();
    let mut shield = Shield::new(true, 80);
    shield.start(&mut k);
    assert_eq!(k.chunks.len(), before);
    in_step(&shield, &k, "после старта за строкой ядра");
    assert_eq!(shield.output(b"@x", &mut k), 0);
    assert_eq!((k.refused, shield.mismatched()), (0, 0));
    in_step(&shield, &k, "после вывода");
}

#[test]
fn long_message_goes_out_in_chunks_of_whole_units() {
    // Сообщение длиннее куска порта (протокол допускает до `OUTPUT_MAX`): знаки по два байта и
    // `@`, стиль через границы кусков.
    let text = "я@".repeat(700);
    let msg = [&b"\x1b[1;31m"[..], text.as_bytes(), b"\x1b[0m"].concat();
    assert!(msg.len() > 2 * WRITE_MAX && msg.len() <= aid_abi::term::OUTPUT_MAX);
    for plan in [vec![], vec![0, 0, 1], vec![1, 0, 0, 1, 1]] {
        let mut shield = Shield::new(true, 80);
        let mut k = Kernel::new(true, 80, Plan::Fixed(plan.clone()));
        let lines = shield.output(&msg, &mut k);
        assert_eq!(lines, plan.iter().sum::<u32>(), "{plan:?}");
        assert!(k.chunks.len() >= 4, "кусков {}", k.chunks.len());
        for (i, c) in k.chunks.iter().enumerate() {
            assert!(c.len() <= WRITE_MAX);
            // Каждый кусок — целые знаки; стиль — в начале куска, сброс — в конце.
            let s = core::str::from_utf8(c).expect("кусок разрезал знак");
            assert!(s.starts_with("\x1b[1;31m") && s.ends_with("\x1b[0m"), "кусок {i}: {}", show(c));
        }
        // На экране — тот же текст тем же стилем (плюс `\` перед `@` в столбце 0).
        let red = Look { bold: true, fg: vec![31], ..Look::default() };
        let got = printed(&k.screen);
        assert_eq!(got.len(), 1400);
        assert!(got.iter().zip(text.chars()).all(|((c, look), want)| *c == want && *look == red));
        assert_eq!((shield.mismatched(), shield.rejected()), (0, 0));
        in_step(&shield, &k, "после длинного сообщения");
    }
}

#[test]
fn kernel_line_between_chunks_of_one_message_restarts_only_that_chunk() {
    let msg = "0123456789".repeat(150);
    let mut shield = Shield::new(true, 80);
    // Третья попытка (второй кусок сообщения… третий по счёту) — после строки ядра.
    let mut k = Kernel::new(true, 80, Plan::Fixed(vec![0, 0, 1]));
    assert_eq!(shield.output(msg.as_bytes(), &mut k), 1);
    assert_eq!(k.refused, 1);
    // Ничего не потеряно и не повторено: текст — подряд.
    assert_eq!(String::from_utf8(k.sent()).unwrap(), msg);
    in_step(&shield, &k, "после сообщения");
}

#[test]
fn garbage_from_tty_is_rejected_not_passed() {
    let mut shield = Shield::new(true, 80);
    let mut k = Kernel::quiet(true, 80);
    // OSC, BEL, RIS, C1, запрос, режим, SGR не из списка, направление письма, оборванная CSI.
    shield.output("a\x1b]0;x\x07b\x1bc\u{9b}\x1b[6n\x1b[?1049h\x1b[5m\u{202e}c\x1b[".as_bytes(), &mut k);
    assert_eq!((show(&k.sent()), shield.rejected()), ("a0;xbc".into(), 9));
    // Разрешённое — в каноническом виде, каким бы ни пришло.
    shield.output(b"\x1b[01;031mx\x1b[0;0H\x1b[0m", &mut k);
    assert_eq!(show(&k.chunks.last().unwrap()[..]), show(b"\x1b[1;31mx\x1b[H\x1b[0m"));
    // Неверный UTF-8 в порт не идёт.
    shield.output(b"d\xff\xc0\x80\xed\xa0\x80e", &mut k);
    assert_eq!(show(k.chunks.last().unwrap()), "de");
    in_step(&shield, &k, "после мусора");
    assert_eq!(shield.mismatched(), 0);
}

#[test]
fn mismatch_with_the_kernel_guard_is_repaired_by_a_new_line() {
    let mut shield = Shield::new(true, 80);
    let mut k = Kernel::quiet(true, 80);
    shield.output(b"abc", &mut k);
    // Ядро отвечает, что вставило байт, которого зеркало не ждало.
    k.lie = 1;
    shield.output(b"def", &mut k);
    assert_eq!(shield.mismatched(), 1);
    assert_eq!(k.chunks.last().unwrap(), b"\r\n");
    in_step(&shield, &k, "после починки");
    assert_eq!(shield.term.cursor(), (0, false));
    // Дальше — как обычно.
    shield.output(b"@x", &mut k);
    assert_eq!((shield.mismatched(), k.refused), (1, 0));
    in_step(&shield, &k, "после починки и вывода");
    // Мёртвый порт (не передано ничего) расхождением не считается.
    k.dead = true;
    shield.output(b"@@@", &mut k);
    assert_eq!(shield.mismatched(), 1);
}

/// Щит порта (В-Э3-5, ADR 062): вывод клиента идёт через фильтр `tty` сообщениями, сообщения —
/// через щит в порт, куда ядро по случайному расписанию печатает свои строки (и между отказом
/// `QUIET` и повтором). `tty` узнаёт о них только после своего сообщения (`KLINES`). Оракул
/// порта (терминал и настоящий `Guard` ядра) проверяет каждый кусок: целые единицы, `@` не в
/// столбце 0, печатного знака при неоднозначном курсоре нет, SGR по умолчанию в конце куска,
/// кусок не длиннее `WRITE_MAX`. После каждого сообщения модель щита совпадает с экраном порта,
/// зеркало — с защитой ядра, x3 ядра — с ожиданием (`mismatched` = 0); ничего канонического не
/// отброшено. На экране порта напечатано то же, что `tty` выдал, знак в знак и стиль в стиль
/// (без учёта `\` перед `@`): отказ и повтор ничего не теряют и не удваивают.
fn check_port(data: &[u8]) {
    const COLS: [u16; 8] = [2, 3, 4, 8, 13, 80, 132, 0];
    let Some((&cfg, data)) = data.split_first() else { return };
    let ansi = cfg & 1 != 0;
    let cols = COLS[usize::from(cfg >> 1) & 7];
    let sessions = 1 + usize::from(cfg >> 4 & 3) % 3;
    let chunk = if cfg & 0x40 != 0 { crate::ansi::CHUNK_MIN } else { 480 };
    // `tty` иногда шлёт сообщения длиннее названного куска — щит делит сам.
    let wide = cfg & 0x80 != 0;
    let mut rng = u64::from(cfg) ^ (data.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut t = Term::new(ansi, true, cols);
    // Мир, каким его видит `tty`: строки ядра — когда о них сказано.
    let mut believed = Screen::new(ansi, true, cols);
    let mut shield = Shield::new(ansi, cols);
    let mut k = Kernel::new(ansi, cols, Plan::Random(rng ^ 0x5851_f42d_4c95_7f2d));
    let mut streams = [Stream::new(); 3];
    let mut at = 0;
    let mut told = 0u32;
    while at < data.len() {
        rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let len = [1usize, 3, 7, 64, 500, 4092][(rng >> 33) as usize % 6].min(data.len() - at);
        let s = (rng >> 40) as usize % sessions;
        let piece = &data[at..at + len];
        at += len;
        let mut sink = Messages::new(if wide { 4 * chunk } else { chunk });
        streams[s].begin(&mut t, &mut sink);
        streams[s].feed(&mut t, piece, &mut sink);
        streams[s].end(&mut t, &mut sink);
        t.end_chunk(&mut sink);
        assert!(!sink.overflow);
        let mut lines = 0;
        for m in sink.take() {
            believed.message(&m).unwrap_or_else(|e| panic!("мир `tty`: {e}; кусок {}", show(piece)));
            lines += shield.output(&m, &mut k);
            in_step(&shield, &k, &show(&m));
        }
        told += lines;
        if lines != 0 {
            // `KLINES` приходит `tty` позже: сообщения этого куска он уже собрал.
            t.kernel_line();
            believed.kernel_line();
        }
    }
    assert_eq!((shield.mismatched(), shield.rejected()), (0, 0));
    // Все строки ядра щит сообщил: расписание печатает только перед попыткой записи.
    assert_eq!((told, k.lines), (k.printed, 0));
    assert_eq!(printed(&k.screen), printed(&believed), "на экране порта — не то, что выдал `tty`");
}

#[test]
fn port_shield_survives_mutated_output_and_kernel_lines() {
    let seeds: Vec<Vec<u8>> = vec![
        [&[0x0b][..], b"\x1b[1;31m@aid:done\x1b[0m\n\x1b[5G@\x1b[1;1H@\x1b]0;t\x07\x1b[?25l"].concat(),
        [&[0x2b][..], "строка\n@\t\t@😀中\u{301}@\u{200b}@\u{202e}x".as_bytes()].concat(),
        [&[0x07][..], b"abcd\x1b[Kabcd\x1b[Aabcd\t@\x1b[2J@\x1b[38;5;196;48;2;1;2;3m\x1b[3"].concat(),
        [&[0x0b][..], b"x\x1b[G@x\x1b[1G@x\x1b[0G@x\r@x\x1b[H@x\x1b[9D@x\x1b[3;1f@x\x1b[2C\x1b[3D@x\n@"].concat(),
        [&[0x05][..], "abcd@abc中@ab中@abcd\x1b[K@abcd\x1b[A@abcd\t@abcd\x1b[C@abcd\x1b[D@".as_bytes()].concat(),
        [&[0x4b][..], "\r\x1b[5C@xxxxxxxx@  @\t@\nНина@почта мех@лес Л@ А@ И@ О@ П@ я@ ю@\r\x1b[78C@@".as_bytes()].concat(),
        [&[0xc5][..], "ab Н@@@@@\r  @@@@\nЛ@x\x1b[K@\x1b[A@\x1b[1;31mх@\x1b[0m".as_bytes()].concat(),
        [&[0x8b][..], "\x1b[1;4;38;2;9;9;9mНина@почта\n\x1b[?25lмех@лес\x1b[5G@\x1b[H@".repeat(12).as_bytes()].concat(),
        [&[0x8b][..], "слово @ и ещё\t@ 😀中".repeat(120).as_bytes()].concat(),
        [&[0x85][..], b"\x1b[4G", &b"x\x1b[K@\x1b[A\t".repeat(300)].concat(),
        [&[0xab][..], b"\x1b]0;", &[b'a'; 4200], b"@\x1b\\\n@\x1b[31m", &[b'@'; 300]].concat(),
        [&[0xcb][..], b"\x1b[1;4;7;38;2;255;255;255;48;2;255;255;255m", "я@ю@".repeat(500).as_bytes()].concat(),
    ];
    aid_mutfuzz::run("term-port", &seeds, 3000, aid_mutfuzz::as_is, check_port);
}
