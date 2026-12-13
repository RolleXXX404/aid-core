// SPDX-License-Identifier: Apache-2.0
extern crate std;

use std::string::String;
use std::vec::Vec;

use super::*;

/// Слова строки: текст и вид (`|` — `"|"` с видом `Pipe`).
fn words(line: &str) -> Vec<(String, Kind)> {
    let w = Words::parse(line).expect("разбор");
    (0..w.len()).map(|i| (String::from(w.get(i).0), w.get(i).1)).collect()
}

fn texts(line: &str) -> Vec<String> {
    words(line).into_iter().map(|(t, k)| if k == Kind::Pipe { "|".into() } else { t }).collect()
}

#[test]
fn plain_words_split_on_spaces() {
    assert_eq!(texts("  run  hog emit 5 "), ["run", "hog", "emit", "5"]);
    assert!(words("run hog").iter().all(|w| w.1 == Kind::Word));
    assert!(Words::parse("").unwrap().is_empty());
    assert!(Words::parse("   ").unwrap().is_empty());
}

#[test]
fn pipes_split_stages_only_outside_quotes() {
    assert_eq!(texts("a|b | c"), ["a", "|", "b", "|", "c"]);
    let w = Words::parse("run a x | run b").unwrap();
    assert!(w.piped());
    assert_eq!(w.stages().collect::<Vec<_>>(), [0..3, 4..6]);
    assert_eq!(texts("echo 'a | b' \"c|d\" e\\|f"), ["echo", "a | b", "c|d", "e|f"]);
    assert!(!Words::parse("echo 'a | b'").unwrap().piped());
    // Пустые звенья видны как пустые диапазоны — оболочка скажет о них.
    let w = Words::parse("| a ||").unwrap();
    assert_eq!(w.stages().collect::<Vec<_>>(), [0..0, 1..2, 3..3, 4..4]);
}

#[test]
fn quotes_and_escapes_make_literal_words() {
    assert_eq!(words("'+diag' -- \"--\" +x"), [
        ("+diag".into(), Kind::Quoted),
        ("--".into(), Kind::Word),
        ("--".into(), Kind::Quoted),
        ("+x".into(), Kind::Word),
    ]);
    // Внутри двойных — `\"` и `\\`, прочее с `\` — как есть; одинарные — буквально всё.
    assert_eq!(texts(r#""a\"b\\c\d" 'x\y'"#), [r#"a"b\c\d"#, r"x\y"]);
    // Слово из частей; пустые кавычки — пустое слово; `\` в конце — сам `\`.
    assert_eq!(texts(r#"ab'c d'"e" '' \"#), ["abc de", "", "\\"]);
    assert_eq!(texts("ё'ж з'"), ["ёж з"]);
}

#[test]
fn unclosed_quote_and_too_many_words_are_errors() {
    assert_eq!(Words::parse("echo 'x").err(), Some(Error::Unclosed));
    assert_eq!(Words::parse("echo \"x\\\"").err(), Some(Error::Unclosed));
    let many = "a ".repeat(WORDS_MAX);
    assert!(Words::parse(&many).is_ok());
    assert_eq!(Words::parse(&format!("{many}b")).err(), Some(Error::TooMany));
}

/// Слово, записанное так, чтобы разбор вернул его буквально, — тремя способами по `how`: в
/// одинарных кавычках (`'` внутри — `'\''`), в двойных (`"` и `\` — с `\`), каждый знак через `\`
/// (пустое — `''`).
fn quote(s: &str, how: usize) -> String {
    match how % 3 {
        0 => format!("'{}'", s.replace('\'', r"'\''")),
        1 => format!("\"{}\"", s.replace('\\', r"\\").replace('"', "\\\"")),
        _ if s.is_empty() => "''".into(),
        _ => s.chars().flat_map(|c| ['\\', c]).collect(),
    }
}

/// Оракул: разобранное, записанное обратно (слова — в кавычках, `|` — как есть), разбирается в
/// те же слова и звенья; строка без кавычек, `\` и `|` — слова по пробелам.
fn check_words(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    let line: String = line.chars().filter(|&c| !aid_abi::term::is_control(c)).take(LINE_MAX / 4).collect();
    let Ok(w) = Words::parse(&line) else { return };
    let mut back = String::new();
    for i in 0..w.len() {
        let (t, k) = w.get(i);
        back.push_str(if k == Kind::Pipe { "|" } else { "" });
        if k != Kind::Pipe {
            back.push_str(&quote(t, i));
        }
        back.push(' ');
    }
    let again = Words::parse(&back).expect("записанное обратно разбирается");
    assert_eq!(again.len(), w.len(), "{line:?} → {back:?}");
    for i in 0..w.len() {
        assert_eq!(again.get(i).0, w.get(i).0, "{line:?} → {back:?}");
        assert_eq!(again.get(i).1 == Kind::Pipe, w.get(i).1 == Kind::Pipe);
    }
    if !line.contains(['\'', '"', '\\', '|']) {
        let plain: Vec<&str> = line.split(' ').filter(|s| !s.is_empty()).collect();
        let got: Vec<&str> = (0..w.len()).map(|i| w.get(i).0).collect();
        assert_eq!(got, plain);
        assert!((0..w.len()).all(|i| w.get(i).1 == Kind::Word));
    }
}

#[test]
fn shell_words_survive_mutated_lines() {
    let seeds: Vec<Vec<u8>> = vec![
        b"run hog emit 5 x | run hog count".to_vec(),
        br#"echo 'a | b' "c\"d\\" e\|f '' ""#.to_vec(),
        "run hog emit 2 'ёлка ель' +diag -- '+x' | mon proc".as_bytes().to_vec(),
        b"a' b'c\"d e\"f\\ g|||".to_vec(),
        // Слов больше предела.
        "w ".repeat(WORDS_MAX + 6).into_bytes(),
    ];
    aid_mutfuzz::run("shell-words", &seeds, 5_000, aid_mutfuzz::as_is, check_words);
}
