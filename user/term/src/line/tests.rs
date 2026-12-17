// SPDX-License-Identifier: Apache-2.0
use super::*;

fn feed(l: &mut Line, bytes: &[u8]) -> Vec<Edit> {
    bytes.iter().flat_map(|&b| l.feed(b, NO_HISTORY)).collect()
}

/// История для поиска: с новейшей.
const HIST: &[&str] = &["run hog emit 3", "ls -l", "echo run", "run mon"];

fn feed_h(l: &mut Line, bytes: &[u8]) -> Vec<Edit> {
    bytes.iter().flat_map(|&b| l.feed(b, HIST)).collect()
}

fn enters(edits: &[Edit]) -> usize {
    edits.iter().filter(|e| **e == Edit::Enter).count()
}

#[test]
fn typed_line_is_inserted_and_entered() {
    let mut l = Line::new();
    assert_eq!(feed(&mut l, b"ls\r"), [Edit::Insert('l'), Edit::Insert('s'), Edit::Enter]);
    assert_eq!(l.text(), "ls");
    // Готовая строка видна до следующего байта, он начинает новую.
    assert_eq!(feed(&mut l, b"x"), [Edit::Insert('x')]);
    assert_eq!(l.text(), "x");
}

#[test]
fn taken_line_is_gone_but_crlf_is_still_one_enter() {
    let mut l = Line::new();
    assert_eq!(feed(&mut l, b"ab\r").last(), Some(&Edit::Enter));
    l.take();
    assert_eq!(l.text(), "");
    assert_eq!(feed(&mut l, b"\nc"), [Edit::Insert('c')]);
    assert_eq!(l.text(), "c");
}

#[test]
fn cr_lf_and_crlf_are_one_line_each() {
    let mut l = Line::new();
    assert_eq!(enters(&feed(&mut l, b"a\r\nb\r\n")), 2);
    assert_eq!(enters(&feed(&mut l, b"\n\n")), 2);
    assert_eq!(enters(&feed(&mut l, b"\r\r")), 2);
    // LF пропускается только сразу за CR.
    assert_eq!(enters(&feed(&mut l, b"\rx\n")), 2);
    assert_eq!(l.text(), "x");
}

#[test]
fn bad_utf8_becomes_question_mark_and_c1_is_dropped() {
    let mut l = Line::new();
    feed(&mut l, "жё".as_bytes());
    assert_eq!(l.text(), "жё");
    let cases: [(&[u8], &str); 5] = [
        (b"a\xffb", "a?b"),
        (b"\xd0a", "?a"),
        (b"\xc0\x80", "??"),
        (b"a\xed\xa0\x80b", "a???b"),
        ("a\u{85}b\u{9c}c".as_bytes(), "abc"),
    ];
    for (bytes, want) in cases {
        let mut l = Line::new();
        feed(&mut l, bytes);
        assert_eq!(l.text(), want, "{bytes:x?}");
    }
}

#[test]
fn backspace_erases_whole_char_with_its_marks() {
    let mut l = Line::new();
    feed(&mut l, "aж".as_bytes());
    assert_eq!(feed(&mut l, b"\x7f"), [Edit::Erase]);
    assert_eq!(l.text(), "a");
    // «е» с ударением (U+0301) — одно нажатие.
    feed(&mut l, "е\u{301}\u{302}".as_bytes());
    assert_eq!(feed(&mut l, b"\x08"), [Edit::Erase]);
    assert_eq!(l.text(), "a");
    assert_eq!(feed(&mut l, b"\x08"), [Edit::Erase]);
    assert_eq!(feed(&mut l, b"\x08"), []);
    // Строка из одних комбинирующих — стирается целиком.
    feed(&mut l, "\u{301}\u{302}".as_bytes());
    assert_eq!(feed(&mut l, b"\x7f"), [Edit::Erase]);
    assert_eq!(l.text(), "");
}

#[test]
fn ctrl_u_erases_line_and_ctrl_w_erases_word() {
    let mut l = Line::new();
    feed(&mut l, b"ls -la  ");
    assert_eq!(feed(&mut l, b"\x17"), [Edit::Erase]);
    assert_eq!(l.text(), "ls ");
    assert_eq!(feed(&mut l, b"\x17"), [Edit::Erase]);
    assert_eq!(l.text(), "");
    assert_eq!(feed(&mut l, b"\x17"), []);
    feed(&mut l, "мир\u{a0}труд".as_bytes());
    feed(&mut l, b"\x17");
    assert_eq!(l.text(), "мир\u{a0}");
    assert_eq!(feed(&mut l, b"\x15"), [Edit::Erase]);
    assert_eq!(l.text(), "");
    assert_eq!(feed(&mut l, b"\x15"), []);
}

#[test]
fn ctrl_c_drops_line_even_inside_escape() {
    let mut l = Line::new();
    assert_eq!(feed(&mut l, b"abc\x03").last(), Some(&Edit::Intr));
    assert_eq!(l.text(), "");
    assert_eq!(feed(&mut l, b"ab\x1b[1;\x03"), [Edit::Insert('a'), Edit::Insert('b'), Edit::Intr]);
    assert_eq!(l.text(), "");
    assert_eq!(feed(&mut l, b"z"), [Edit::Insert('z')]);
}

#[test]
fn ctrl_d_is_eof_only_on_empty_line() {
    let mut l = Line::new();
    assert_eq!(feed(&mut l, b"\x04"), [Edit::Eof]);
    assert_eq!(feed(&mut l, b"a\x04"), [Edit::Insert('a')]);
    assert_eq!(l.text(), "a");
}

#[test]
fn tab_ctrl_backslash_ctrl_z_and_other_controls_do_nothing() {
    let mut l = Line::new();
    assert_eq!(feed(&mut l, b"\t\x1c\x1a\x00\x07\x0bz"), [Edit::Insert('z')]);
    assert_eq!(l.text(), "z");
}

#[test]
fn escape_sequences_are_dropped_whole() {
    let mut l = Line::new();
    // Стрелка (CSI A), F1 в SS3, Del (CSI 3 ~), Ctrl+→ (CSI 1;5C), Alt+x, Alt+ж, C1 CSI.
    let input = "a\x1b[A\x1bOP\x1b[3~\x1b[1;5C\x1bx\x1bж\u{9b}Db";
    let got = feed(&mut l, input.as_bytes());
    assert_eq!(got, [Edit::Insert('a'), Edit::Insert('b')]);
    assert_eq!(l.text(), "ab");
}

#[test]
fn long_csi_parameter_does_not_wrap_or_select_a_different_key() {
    let mut l = Line::new();
    l.set_keys(true, true, false);
    feed(&mut l, b"ab");
    // В u16 это 1 и 3. Не превращать в Home или Delete.
    assert_eq!(feed(&mut l, b"\x1b[65537~\x1b[65539~\x1b[9999999999999~"), []);
    assert_eq!((l.text(), l.cursor()), ("ab", 2));
}

#[test]
fn control_inside_escape_breaks_it_and_runs() {
    let mut l = Line::new();
    assert_eq!(feed(&mut l, b"ab\x1b\r").last(), Some(&Edit::Enter));
    assert_eq!(l.text(), "ab");
    assert_eq!(feed(&mut l, b"d\x1b[1\n").last(), Some(&Edit::Enter));
    assert_eq!(l.text(), "d");
    // DEL внутри CSI обрывает её и стирает (строка пуста — нечего).
    assert_eq!(feed(&mut l, b"\x1b[1;\x7fc"), [Edit::Insert('c')]);
    // Неверный байт внутри последовательности — её мусор, не «?».
    assert_eq!(feed(&mut l, b"\x1b\xff\x1b[\xfey"), [Edit::Insert('y')]);
    assert_eq!(l.text(), "cy");
}

#[test]
fn line_is_bounded_and_char_is_never_split() {
    let mut l = Line::new();
    for _ in 0..LINE_MAX - 1 {
        assert_eq!(feed(&mut l, b"x"), [Edit::Insert('x')]);
    }
    // Двухбайтный знак не помещается — отброшен целиком, однобайтный — помещается.
    assert_eq!(feed(&mut l, "ж".as_bytes()), []);
    assert_eq!(feed(&mut l, b"y"), [Edit::Insert('y')]);
    assert_eq!(feed(&mut l, b"z"), []);
    assert_eq!(l.text().len(), LINE_MAX);
    assert_eq!(feed(&mut l, b"\r"), [Edit::Enter]);
    assert!(aid_abi::term::text(l.text().as_bytes(), LINE_MAX).is_ok());
}

#[test]
fn clear_forgets_line_and_started_parse() {
    let mut l = Line::new();
    feed(&mut l, b"ab\x1b[1");
    l.clear();
    assert_eq!(l.text(), "");
    assert_eq!(feed(&mut l, b"A"), [Edit::Insert('A')]);
    feed(&mut l, b"\xd0");
    l.clear();
    assert_eq!(feed(&mut l, b"q"), [Edit::Insert('q')]);
}

#[test]
fn timeout_forgets_lone_escape_and_broken_char() {
    let mut l = Line::new();
    assert!(!l.pending());
    // Одиночный ESC: без срока следующий знак пропал бы как «Alt+знак».
    assert_eq!(feed(&mut l, b"\x1b"), []);
    assert!(l.pending());
    assert_eq!(l.timeout(NO_HISTORY).collect::<Vec<_>>(), []);
    assert!(!l.pending());
    assert_eq!(feed(&mut l, b"l"), [Edit::Insert('l')]);
    // Оборванная последовательность забыта, оборванный знак — «?» (внутри последовательности —
    // её мусор).
    feed(&mut l, b"\x1b[1");
    assert_eq!(l.timeout(NO_HISTORY).collect::<Vec<_>>(), []);
    assert_eq!(feed(&mut l, b"A\xd0"), [Edit::Insert('A')]);
    assert!(l.pending());
    assert_eq!(l.timeout(NO_HISTORY).collect::<Vec<_>>(), [Edit::Insert('?')]);
    feed(&mut l, b"\x1b\xd0");
    assert_eq!(l.timeout(NO_HISTORY).collect::<Vec<_>>(), []);
    assert_eq!(l.text(), "lA?");
    assert_eq!(l.timeout(NO_HISTORY).collect::<Vec<_>>(), []);
}

#[test]
fn ctrl_r_finds_the_newest_match_and_steps_older() {
    let mut l = Line::new();
    l.set_keys(true, true, false);
    assert_eq!(feed_h(&mut l, b"x\x12"), [Edit::Insert('x'), Edit::Find]);
    assert_eq!((l.search(), l.text()), (Some(("", false)), "x"));
    // Новейшая с запросом, курсор — на совпадении; дописанный знак ищет с неё же.
    assert_eq!(feed_h(&mut l, b"r"), [Edit::Find]);
    assert_eq!((l.text(), l.cursor()), ("run hog emit 3", 0));
    assert_eq!(feed_h(&mut l, b"u"), [Edit::Find]);
    assert_eq!(l.text(), "run hog emit 3");
    assert_eq!(feed_h(&mut l, b"\x12"), [Edit::Find]);
    assert_eq!((l.text(), l.cursor()), ("echo run", 5));
    assert_eq!(feed_h(&mut l, b"\x12"), [Edit::Find]);
    assert_eq!(l.text(), "run mon");
    // Старше нет — неудача, строка та же.
    assert_eq!(feed_h(&mut l, b"\x12"), [Edit::Find]);
    assert_eq!((l.search(), l.text()), (Some(("ru", true)), "run mon"));
    // Enter — конец поиска, строка — найденная.
    assert_eq!(feed_h(&mut l, b"\r"), [Edit::FindEnd, Edit::Enter]);
    assert_eq!((l.search(), l.text()), (None, "run mon"));
    // Без курсора внутри строки — курсор в конце; пустой запрос шагает по всем записям.
    let mut l = Line::new();
    l.set_keys(false, true, false);
    feed_h(&mut l, b"\x12\x12\x12");
    assert_eq!((l.text(), l.cursor()), ("ls -l", 5));
}

#[test]
fn search_backspace_and_ctrl_g_return_to_the_line_before_it() {
    let mut l = Line::new();
    l.set_keys(true, true, false);
    feed_h(&mut l, "черн\x1b[D".as_bytes());
    feed_h(&mut l, b"\x12ls");
    assert_eq!((l.text(), l.cursor()), ("ls -l", 0));
    // Короче запрос — поиск снова с новейшей; пустой — строка до поиска.
    assert_eq!(feed_h(&mut l, b"\x7f"), [Edit::Find]);
    assert_eq!((l.search(), l.text()), (Some(("l", false)), "ls -l"));
    assert_eq!(feed_h(&mut l, b"\x08"), [Edit::Find]);
    assert_eq!((l.search(), l.text()), (Some(("", false)), "черн"));
    assert_eq!(feed_h(&mut l, b"\x7f"), []);
    // Ctrl+G — отмена: строка до поиска, курсор в конце.
    feed_h(&mut l, b"zzz");
    assert_eq!(l.search(), Some(("zzz", true)));
    assert_eq!(feed_h(&mut l, b"\x07"), [Edit::FindEnd]);
    assert_eq!((l.search(), l.text(), l.cursor()), (None, "черн", "черн".len()));
    // Запрос ограничен, знак не делится.
    feed_h(&mut l, b"\x12");
    feed_h(&mut l, &[b'q'; QUERY_MAX - 1]);
    assert_eq!(feed_h(&mut l, "ж".as_bytes()), []);
    assert_eq!(feed_h(&mut l, b"q"), [Edit::Find]);
    assert_eq!(feed_h(&mut l, b"q"), []);
    assert_eq!(l.search().map(|s| s.0.len()), Some(QUERY_MAX));
}

#[test]
fn keys_end_the_search_with_the_match_and_then_run() {
    let mut l = Line::new();
    l.set_keys(true, true, true);
    feed_h(&mut l, b"\x12mon");
    assert_eq!((l.text(), l.cursor()), ("run mon", 4));
    assert_eq!(feed_h(&mut l, b"\x1b[D"), [Edit::FindEnd, Edit::Move]);
    assert_eq!((l.search(), l.text(), l.cursor()), (None, "run mon", 3));
    feed_h(&mut l, b"\x12hog");
    assert_eq!(feed_h(&mut l, b"\x01"), [Edit::FindEnd, Edit::Move]);
    assert_eq!((l.text(), l.cursor()), ("run hog emit 3", 0));
    feed_h(&mut l, b"\x12echo");
    assert_eq!(feed_h(&mut l, b"\t"), [Edit::FindEnd, Edit::Tab]);
    feed_h(&mut l, b"\x12ls");
    assert_eq!(feed_h(&mut l, b"\x03"), [Edit::FindEnd, Edit::Intr]);
    assert_eq!(l.text(), "");
    // Alt+знак и одиночный ESC по сроку — конец поиска.
    feed_h(&mut l, b"\x12ls");
    assert_eq!(feed_h(&mut l, b"\x1bx"), [Edit::FindEnd]);
    assert_eq!(l.text(), "ls -l");
    feed_h(&mut l, b"\x12echo");
    assert_eq!(feed_h(&mut l, b"\x1b"), []);
    assert_eq!(l.timeout(HIST).collect::<Vec<_>>(), [Edit::FindEnd]);
    assert_eq!((l.search(), l.text()), (None, "echo run"));
    // Неверный байт — «?» в запрос, сам байт (Ctrl+E) — конец поиска и клавиша.
    feed_h(&mut l, b"\x12");
    assert_eq!(feed_h(&mut l, b"\xd0\x05"), [Edit::Find, Edit::FindEnd, Edit::Move]);
    assert_eq!((l.text(), l.cursor()), ("echo run", 8));
    // История выключена — поиск окончен, найденное остаётся; Ctrl+R без истории — ничего.
    feed_h(&mut l, b"\x12run h");
    l.set_keys(true, false, true);
    assert_eq!((l.search(), l.text()), (None, "run hog emit 3"));
    assert_eq!(feed_h(&mut l, b"\x12"), []);
}

#[test]
fn tab_goes_to_the_client_only_when_completion_is_on() {
    let mut l = Line::new();
    l.set_keys(true, true, false);
    assert_eq!(feed(&mut l, b"ru\t"), [Edit::Insert('r'), Edit::Insert('u')]);
    l.set_keys(true, true, true);
    assert_eq!(feed(&mut l, b"\t"), [Edit::Tab]);
    assert_eq!(l.text(), "ru");
    // Ответ клиента: строка и курсор (граница знака, иначе — конец; без курсора — конец).
    l.set_at("run жё", 4);
    assert_eq!((l.text(), l.cursor()), ("run жё", 4));
    l.set_at("run жё", 5);
    assert_eq!(l.cursor(), "run жё".len());
    l.set_keys(false, true, true);
    l.set_at("run x", 2);
    assert_eq!(l.cursor(), 5);
    l.set_at("bad\x1b", 0);
    assert_eq!(l.text(), "run x");
}

/// Н5 (ADR 059, 062): строку ведёт недоверенное устройство. Строка всегда проходит строгий
/// разбор протокола (`text`: UTF-8 без C0, DEL, C1, не длиннее `LINE_MAX`); курсор — на границе
/// знака, не дальше конца, а без включённого курсора (бит 1 режима) — в конце; `Insert` — ровно
/// добавленный в конец знак, `Erase` укорачивает с конца (курсор в конце), `Change(from)` не
/// трогает строку до `from`, `Move`, `Older`, `Newer` строку не меняют (последние два — только с
/// историей, бит 2), `Tab` — только с дополнением (бит 3), `Intr` очищает, `Eof` — только на
/// пустой, `Enter` строку не меняет. Поиск (Ctrl+R, только с историей): запрос — текст до
/// `QUERY_MAX`, строка — до поиска или запись истории, удачный шаг — запись с запросом (курсор на
/// нём), поиск идёт — итоги только `Find`, кончился — был `FindEnd` (строка — найденная или, у
/// одной отмены, до поиска); байт даёт не больше трёх итогов.
#[test]
fn line_survives_mutated_input() {
    let seeds: Vec<Vec<u8>> = vec![
        // Поиск, оборванный UTF-8 и Enter одним байтом дают три итога.
        b"\x06draft\x12\xe4\x8c\r\xd9".to_vec(),
        b"ab\x1b[65537~\x1b[999999999999~\r".to_vec(),
        b"\0ls -l\r".to_vec(),
        "\x01привет\x7f\x7fмир\r\n".as_bytes().to_vec(),
        b"\0a\x1b[A\x1bOP\x1b[3~\x1bxb\x08\x08c\n".to_vec(),
        [0u8].into_iter().chain([b'x'; 1030]).chain(*b"\r").collect(),
        b"\x01\x1b[1;5C\x03\x04\x15\x17\t\r\r\n\n\x1b\x1b[\x7f".to_vec(),
        "\0е\u{301}\u{302}ж😀\u{9b}A\u{85}\x08\x08word  \x17".as_bytes().to_vec(),
        b"\x01\xff\xc0\x80\xed\xa0\x80\xf4\x90\x80\x80\xd0".to_vec(),
        // Курсор и история: правка в середине, Home/End, Delete, Ctrl+K/U/W у курсора.
        "\x06abc\x1b[D\x1b[DX\x1b[3~\x01Y\x05Z\x1b[H\x0b\x1b[A\x1b[B\x1bOD\x1b[1~\x1b[4~е\u{301}\x1b[D\x7f\x15\x17".as_bytes().to_vec(),
        [b"\x02".to_vec(), [b'q'; 1022].to_vec(), b"\x1b[D\x1b[D\xd0\xb6ab\x1b[C\x1b[F\r".to_vec()].concat(),
        // Поиск: шаги, укорачивание, отмена, конец клавишами, «?» в запросе, Tab.
        [
            "\x0eчерн\x12ru\x12\x12\x12\x7f\x7f\x7fx\x07\x12mon\x1b[D\x12h\x01\x12e\t\x12l\x03\x12".as_bytes(),
            b"\xd0\x01\x12ab\x1bx\x12q\x1b",
        ]
        .concat(),
        [b"\x0f\x12".to_vec(), [b'z'; 70].to_vec(), "ж\x08\x12\r".as_bytes().to_vec()].concat(),
    ];
    // История поиска: с новейшей (пустая запись и «@» — тоже записи).
    const FUZZ_HIST: &[&str] = &["run hog emit 3", "ls -l", "", "echo жё 中", "run mon", "a@b ru"];
    aid_mutfuzz::run("term-line", &seeds, 4000, aid_mutfuzz::as_is, |data| {
        let Some((&mode, data)) = data.split_first() else { return };
        let (nav, history, tab) = (mode & 2 != 0, mode & 4 != 0, mode & 8 != 0);
        let mut l = Line::new();
        l.set_keys(nav, history, tab);
        let mut done = false;
        // Строка до поиска (по модели).
        let mut draft = String::new();
        let searching = |l: &Line, draft: &str| {
            let Some((q, failed)) = l.search() else { return };
            let (now, cur) = (l.text(), l.cursor());
            assert!(history, "поиск без истории");
            assert!(q.len() <= QUERY_MAX && aid_abi::term::text(q.as_bytes(), QUERY_MAX).is_ok(), "запрос {q:?}");
            assert!(now == draft || FUZZ_HIST.contains(&now), "в поиске строка {now:?} — ни черновик {draft:?}, ни запись");
            if !failed && !q.is_empty() {
                assert!(now.contains(q), "найдено {now:?} без {q:?}");
                assert!(!nav || now[cur..].starts_with(q), "курсор {cur} не на {q:?} в {now:?}");
            }
        };
        for &b in data {
            // Медленная линия: срок после каждого байта, начавшего разбор.
            if mode & 1 != 0 && l.pending() {
                let before = l.text().to_string();
                let at = l.cursor();
                let was = l.search().is_some();
                let late: Vec<Edit> = l.timeout(FUZZ_HIST).collect();
                match late[..] {
                    [] => assert_eq!(l.text(), before),
                    [Edit::Insert('?')] | [Edit::Change(_)] => {
                        assert!(!was);
                        assert_eq!(late, [if at == before.len() { Edit::Insert('?') } else { Edit::Change(at) }]);
                        assert_eq!(l.text(), format!("{}?{}", &before[..at], &before[at..]));
                    }
                    [Edit::Find] => assert!(was && l.search().is_some()),
                    [Edit::FindEnd] => assert!(was && l.search().is_none() && l.text() == before),
                    _ => panic!("по сроку {late:?}"),
                }
                searching(&l, &draft);
                assert!(!l.pending());
            }
            let before = if done { String::new() } else { l.text().to_string() };
            let at = if before.is_empty() { 0 } else { l.cursor() };
            let was = l.search().is_some();
            let edits: Vec<Edit> = l.feed(b, FUZZ_HIST).collect();
            // Find перед FindEnd может изменить строку непредсказуемо для
            // модели. Следующий Enter всё равно начинает новую строку.
            done = edits.last() == Some(&Edit::Enter);
            assert!(edits.len() <= 3, "{edits:?}");
            let now = l.text().to_string();
            let cur = l.cursor();
            assert!(cur <= now.len() && now.is_char_boundary(cur), "курсор {cur} в {now:?}");
            assert!(nav || cur == now.len(), "без курсора — в конце: {cur} в {now:?}");
            let after = l.search().is_some();
            // Неверный байт до самого: «?» в строку (у курсора) или в запрос — затем байт.
            let mut i = 0;
            let mut prev = Some((before.clone(), at));
            if edits.len() >= 2 && !was && (edits[0] == Edit::Insert('?') && at == before.len() || edits[0] == Edit::Change(at)) {
                prev = Some((format!("{}?{}", &before[..at], &before[at..]), at + 1));
                i = 1;
            } else if edits.len() >= 2 && was && edits[0] == Edit::Find {
                prev = None;
                i = 1;
            }
            if !was && after {
                // Поиск начат этим байтом: строка до него — черновик.
                assert_eq!(edits[i..], [Edit::Find], "начало поиска: {edits:?}");
                draft = prev.clone().map_or(now.clone(), |p| p.0);
                assert_eq!(now, draft);
            }
            if after {
                assert!(edits[i..].iter().all(|e| *e == Edit::Find), "поиск идёт, а итоги {edits:?}");
                assert!(edits.len() <= 2);
            } else if was {
                assert!(edits.contains(&Edit::FindEnd), "поиск кончился без FindEnd: {edits:?}");
            } else {
                assert!(!edits.contains(&Edit::Find) && !edits.contains(&Edit::FindEnd), "{edits:?}");
            }
            // Конец поиска с найденным строку не меняет: дальше — сам байт.
            if edits.get(i) == Some(&Edit::FindEnd) && i + 1 < edits.len() {
                i += 1;
            }
            assert_eq!(edits.len().saturating_sub(i), usize::from(!edits.is_empty()), "{edits:?}");
            match (edits.last(), prev) {
                (None, _) => assert_eq!(now, before, "байт {b:#04x} без итога изменил строку"),
                (Some(Edit::Find), _) => assert!(after),
                // Ctrl+G — строка до поиска, прочее — найденная (если строка до байта известна).
                (Some(Edit::FindEnd), p) => {
                    assert!(!after);
                    if b == 0x07 {
                        assert!(now == draft && cur == now.len(), "Ctrl+G: {now:?} при черновике {draft:?}");
                    } else if let Some((p, _)) = p {
                        assert_eq!(now, p, "конец поиска изменил строку");
                    }
                }
                (Some(_), None) => {}
                (Some(&e), Some((prev, prev_at))) => match e {
                    Edit::Insert(c) => {
                        assert_eq!(prev_at, prev.len(), "Insert не в конце");
                        assert_eq!(now, format!("{prev}{c}"), "байт {b:#04x}: {edits:?}");
                    }
                    Edit::Erase => {
                        assert!(now.len() < prev.len() && prev.starts_with(&now[..]) && cur == now.len(), "{prev:?} → {now:?}");
                    }
                    Edit::Change(from) => {
                        assert!(nav || from == now.len(), "Change без курсора: {from}");
                        assert!(from <= now.len() && from <= prev.len() && now[..from] == prev[..from], "{from}: {prev:?} → {now:?}");
                    }
                    Edit::Move => assert!(nav && now == prev, "{e:?}"),
                    Edit::Older | Edit::Newer => assert!(history && now == prev, "{e:?}"),
                    Edit::Tab => assert!(tab && now == prev, "{e:?}"),
                    Edit::Enter => assert_eq!(now, prev),
                    Edit::Intr => assert!(now.is_empty() && cur == 0),
                    Edit::Eof => assert!(prev.is_empty(), "Eof на непустой строке"),
                    Edit::Find | Edit::FindEnd => unreachable!(),
                },
            }
            searching(&l, &draft);
            assert!(aid_abi::term::text(now.as_bytes(), LINE_MAX).is_ok(), "{now:?}");
        }
    });
}
