// SPDX-License-Identifier: Apache-2.0
//! Мутационный фаззер для хост-тестов разборщиков недоверенного ввода (раздел 21, S6; уроки
//! LFD121 — `AID Labs/Уроки-OpenSSF-LFD121.md`). Стабильный Rust, без внешних крейтов: зерно
//! детерминированное, поэтому провал повторяется; мутации — многобайтные и по полям: биты,
//! «интересные» значения в полях длины и смещения (0, 1, границы знака, все единицы, длина входа
//! рядом), обрезка, удаление, вставка, повтор куска. Разборщик не должен паниковать ни на одном
//! входе: паника ловится, вход сохраняется в `target/mutfuzz/<имя>-<итерация>.bin`, тест падает
//! с зерном и итерацией. `AID_MUTFUZZ_ITERS` — больше итераций (долгий прогон), `AID_MUTFUZZ_SEED`
//! — другое зерно, `AID_MUTFUZZ_INPUT=<файл>` — повтор сохранённого входа: фаззер, чьё имя стоит в
//! имени файла, проверяет только его (паника `check` видна как есть).

use std::ffi::OsString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

/// Генератор xorshift64* — детерминированный, быстрый, без зависимостей.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Число в `0..n` (`n` ≥ 1).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }
}

/// Значения, на которых ломаются проверки пределов.
fn interesting(rng: &mut Rng, len: usize) -> u64 {
    const FIXED: [u64; 12] = [
        0,
        1,
        2,
        0x7f,
        0x80,
        0xff,
        0x7fff,
        0xffff,
        0x7fff_ffff,
        0xffff_ffff,
        0x8000_0000_0000_0000,
        u64::MAX,
    ];
    match rng.below(4) {
        0 => (len as u64).wrapping_add(rng.below(3) as u64).wrapping_sub(1),
        _ => FIXED[rng.below(FIXED.len())],
    }
}

/// Одна мутация `data` на месте.
pub fn mutate_once(rng: &mut Rng, data: &mut Vec<u8>) {
    let len = data.len();
    if len == 0 {
        data.push(rng.next_u64() as u8);
        return;
    }
    match rng.below(9) {
        // Бит.
        0 => {
            let i = rng.below(len);
            data[i] ^= 1 << rng.below(8);
        }
        // Байт — любое значение.
        1 => {
            let i = rng.below(len);
            data[i] = rng.next_u64() as u8;
        }
        // Поле 1/2/4/8 байт (little-endian, по выровненному или любому смещению) —
        // «интересное» значение.
        2 | 3 => {
            let width = 1 << rng.below(4);
            if width <= len {
                let mut at = rng.below(len - width + 1);
                if rng.below(2) == 0 {
                    at -= at % width;
                }
                let v = interesting(rng, len).to_le_bytes();
                data[at..at + width].copy_from_slice(&v[..width]);
            }
        }
        // Обрезка.
        4 => data.truncate(rng.below(len)),
        // Удаление куска.
        5 => {
            let at = rng.below(len);
            let n = rng.below((len - at).min(64)) + 1;
            data.drain(at..at + n);
        }
        // Вставка случайных байтов.
        6 => {
            let at = rng.below(len + 1);
            let n = rng.below(16) + 1;
            let bytes: Vec<u8> = (0..n).map(|_| rng.next_u64() as u8).collect();
            data.splice(at..at, bytes);
        }
        // Повтор куска (структуры, которые идут подряд).
        7 => {
            let at = rng.below(len);
            let n = rng.below((len - at).min(64)) + 1;
            let piece = data[at..at + n].to_vec();
            let to = rng.below(data.len() + 1);
            data.splice(to..to, piece);
        }
        // Перестановка двух кусков по 4 байта.
        _ => {
            if len >= 8 {
                let (a, b) = (rng.below(len - 3), rng.below(len - 3));
                for k in 0..4 {
                    data.swap(a + k, b + k);
                }
            }
        }
    }
}

/// Несколько мутаций подряд (1–8): глубже одной, но вход ещё похож на исходный.
pub fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut data = seed.to_vec();
    for _ in 0..=rng.below(8) {
        mutate_once(rng, &mut data);
    }
    data
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

/// Файл сохранённого входа для фаззера `name`: `<имя>-<итерация>.bin` (имя другого фаззера —
/// не его вход).
fn replay_path(name: &str, input: Option<OsString>) -> Option<PathBuf> {
    let path = PathBuf::from(input?);
    let iter = path.file_name()?.to_str()?.strip_prefix(name)?.strip_prefix('-')?.strip_suffix(".bin")?;
    (!iter.is_empty() && iter.bytes().all(|b| b.is_ascii_digit())).then_some(path)
}

/// Прогнать `iters` мутированных входов (из `seeds` по кругу) через `check`; `prepare` правит
/// мутированный вход перед разбором (пересчитать контрольную сумму — иначе разбор отбросит почти
/// всё на первой проверке). Паника `check` — провал теста: вход сохраняется для повтора.
pub fn run(name: &str, seeds: &[Vec<u8>], iters: usize, prepare: impl Fn(&mut Rng, &mut Vec<u8>), check: impl Fn(&[u8])) {
    assert!(!seeds.is_empty(), "{name}: нет исходных входов");
    if let Some(path) = replay_path(name, std::env::var_os("AID_MUTFUZZ_INPUT")) {
        let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{name}: вход {}: {e}", path.display()));
        return check(&data);
    }
    let iters = env_u64("AID_MUTFUZZ_ITERS").map_or(iters, |n| n as usize);
    let seed = env_u64("AID_MUTFUZZ_SEED").unwrap_or(0x41_49_44_5f_46_55_5a_5a);
    let mut rng = Rng::new(seed ^ name.bytes().fold(0u64, |h, b| h.rotate_left(5) ^ u64::from(b)));
    // Исходные входы — сами по себе тоже должны разбираться без паники.
    for s in seeds {
        check(s);
    }
    for i in 0..iters {
        let mut data = mutate(&mut rng, &seeds[i % seeds.len()]);
        prepare(&mut rng, &mut data);
        if catch_unwind(AssertUnwindSafe(|| check(&data))).is_err() {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/mutfuzz");
            let _ = std::fs::create_dir_all(&dir);
            let file = dir.join(format!("{name}-{i}.bin"));
            let _ = std::fs::write(&file, &data);
            panic!(
                "{name}: паника на мутации {i} (зерно {seed:#x}, AID_MUTFUZZ_SEED); вход — {}",
                file.display()
            );
        }
    }
}

/// Без правки входа (`prepare` для `run`).
pub fn as_is(_: &mut Rng, _: &mut Vec<u8>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_is_deterministic_and_spread() {
        let (mut a, mut b) = (Rng::new(7), Rng::new(7));
        assert!((0..100).all(|_| a.next_u64() == b.next_u64()));
        let mut r = Rng::new(1);
        let mut seen = [false; 10];
        for _ in 0..1000 {
            seen[r.below(10)] = true;
        }
        assert!(seen.iter().all(|&s| s));
        assert_eq!(Rng::new(0).next_u64(), Rng::new(1).next_u64(), "нулевое зерно не вырождается");
    }

    #[test]
    fn mutations_change_input_and_stay_bounded() {
        let seed: Vec<u8> = (0..200u8).collect();
        let mut r = Rng::new(3);
        let mut changed = 0;
        for _ in 0..2000 {
            let m = mutate(&mut r, &seed);
            assert!(m.len() <= seed.len() + 8 * 64, "{}", m.len());
            changed += usize::from(m != seed);
        }
        assert!(changed > 1900, "{changed}");
        let mut empty = Vec::new();
        mutate_once(&mut r, &mut empty);
        assert_eq!(empty.len(), 1);
    }

    #[test]
    fn replay_takes_only_own_saved_input() {
        let path = |name: &str, file: &str| replay_path(name, Some(OsString::from(file)));
        assert_eq!(path("term-ansi", "target/mutfuzz/term-ansi-240.bin"), Some(PathBuf::from("target/mutfuzz/term-ansi-240.bin")));
        // Имя — начало чужого имени, не тот вид файла, без переменной.
        assert_eq!(path("term", "target/mutfuzz/term-ansi-240.bin"), None);
        assert_eq!(path("term-ansi", "term-ansi-.bin"), None);
        assert_eq!(path("term-ansi", "term-ansi-240.txt"), None);
        assert_eq!(path("term-ansi", "term-keys-3.bin"), None);
        assert_eq!(replay_path("term-ansi", None), None);
    }

    #[test]
    fn run_reports_panicking_input() {
        let seeds = vec![vec![0u8; 16]];
        let caught = catch_unwind(|| {
            run("mutfuzz-self", &seeds, 500, as_is, |d| assert!(d.iter().all(|&b| b == 0)));
        });
        assert!(caught.is_err(), "разборщик с паникой должен провалить прогон");
        run("mutfuzz-quiet", &seeds, 200, as_is, |_| {});
    }
}
