// SPDX-License-Identifier: Apache-2.0
//! Выбор домашнего ЦП при запуске (ADR 122). Снимок наблюдательный:
//! параллельные старты могут увидеть одни и те же значения.
#![forbid(unsafe_code)]

/// Имя политики в командной строке и отчёте. Локальные очереди — EEVDF.
pub const BASELINE: &str = "baseline";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub polling: bool,
    /// Все привязанные потоки, включая спящие.
    pub assigned: u32,
}

/// `sample` возвращает `None` для недоступного ЦП. Предпочтение из SchedCtx
/// имеет приоритет даже на ЦП опроса. Остальные кандидаты при равной
/// нагрузке выбираются по кругу, начиная с соседа вызывающего ЦП.
pub fn home(
    current: usize,
    count: usize,
    preferred: Option<usize>,
    mut sample: impl FnMut(usize) -> Option<Candidate>,
) -> Option<usize> {
    if count == 0 {
        return None;
    }
    if let Some(cpu) = preferred.filter(|&cpu| cpu < count && sample(cpu).is_some()) {
        return Some(cpu);
    }
    let here = current % count;
    (here + 1..count)
        .chain(0..=here)
        .filter_map(|cpu| sample(cpu).map(|c| (cpu, c)))
        .min_by_key(|(_, c)| (c.polling, c.assigned))
        .map(|(cpu, _)| cpu)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_preserves_m3_priority_and_circular_ties() {
        // Полный перебор небольших топологий: пропуски, опрос, нагрузка,
        // привязка к отсутствующему ЦП, переход через конец списка.
        let states = [
            None,
            Some(Candidate {
                polling: false,
                assigned: 0,
            }),
            Some(Candidate {
                polling: false,
                assigned: u32::MAX,
            }),
            Some(Candidate {
                polling: true,
                assigned: 0,
            }),
            Some(Candidate {
                polling: true,
                assigned: 3,
            }),
        ];
        assert_eq!(home(0, 0, Some(0), |_| unreachable!()), None);
        for n in 1..=5 {
            for mut layout in 0..states.len().pow(n as u32) {
                let mut cores = [None; 5];
                for c in &mut cores[..n] {
                    *c = states[layout % states.len()];
                    layout /= states.len();
                }
                for me in 0..n {
                    for preferred in (0..=n).map(Some).chain([None]) {
                        let want = (0..n).filter(|&i| cores[i].is_some()).min_by_key(|&i| {
                            let c = cores[i].unwrap();
                            (
                                Some(i) != preferred,
                                c.polling,
                                c.assigned,
                                (n + i - me - 1) % n,
                            )
                        });
                        assert_eq!(home(me, n, preferred, |i| cores[..n][i]), want);
                    }
                }
            }
        }
    }
}
