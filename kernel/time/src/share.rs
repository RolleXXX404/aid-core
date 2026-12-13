// SPDX-License-Identifier: Apache-2.0
//! Доля пользовательских записей очереди таймеров ЦП-ядра (AUD-06). Записи программ (таймауты
//! ожиданий, объекты-таймеры, сон и сроки заявок колец) — общий ресурс ЦП-ядра: без доли одна
//! программа заняла бы их все, и соседи на этом ЦП-ядре получали бы `NO_RESOURCES` на любое
//! ожидание со сроком. Правило: у каждого из владельцев гарантированный минимум `floor`
//! записей; сверх него запись даётся, только если после неё свободных хватает на недобранные
//! минимумы всех остальных. Сумма минимумов не больше предела — гарантия выполнима всегда.

/// Можно ли владельцу `owner` взять ещё одну запись: `held[i]` — сколько записей держит
/// владелец `i` сейчас, `limit` — всех пользовательских записей, `floor` — гарантированный
/// минимум каждого (`floor * held.len() <= limit`). Владелец вне `held` — отказ.
pub fn admit(held: &[u16], owner: usize, limit: usize, floor: usize) -> bool {
    let Some(&mine) = held.get(owner) else {
        return false;
    };
    let used: usize = held.iter().map(|&h| usize::from(h)).sum();
    if used >= limit {
        return false;
    }
    if usize::from(mine) < floor {
        // Свой минимум: место для него оставлено всеми остальными.
        return true;
    }
    let reserved: usize = held
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != owner)
        .map(|(_, &h)| floor.saturating_sub(usize::from(h)))
        .sum();
    used + 1 + reserved <= limit
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Жадный владелец (AUD-06): берёт, пока его пускают, — остальным остаётся их минимум.
    #[test]
    fn greedy_owner_leaves_floors_to_others() {
        let mut held = [0u16; 8];
        let mut took = 0;
        while admit(&held, 3, 96, 8) {
            held[3] += 1;
            took += 1;
        }
        assert_eq!(took, 96 - 7 * 8, "сверх своего — до чужих минимумов");
        for other in [0, 1, 2, 4, 5, 6, 7] {
            for _ in 0..8 {
                assert!(admit(&held, other, 96, 8), "минимум соседа {other}");
                held[other] += 1;
            }
        }
        assert_eq!(held.iter().map(|&h| usize::from(h)).sum::<usize>(), 96, "все записи заняты");
        assert!(!admit(&held, 0, 96, 8), "предел");
    }

    /// Свой минимум даётся всегда (пока его не исчерпали), даже когда другие держат много.
    #[test]
    fn floor_is_guaranteed() {
        let mut held = [0u16; 8];
        held[0] = 40;
        held[1] = 8;
        for k in 0..8 {
            assert!(admit(&held, 2, 96, 8), "{k}-я запись минимума");
            held[2] += 1;
        }
        assert!(!admit(&held, 0, 96, 8), "жадный упёрся в чужие минимумы");
    }

    #[test]
    fn owner_out_of_range_is_refused() {
        assert!(!admit(&[0; 8], 8, 96, 8));
    }
}
