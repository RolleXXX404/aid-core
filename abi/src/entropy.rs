// SPDX-License-Identifier: Apache-2.0
//! Протокол чтения сырых байтов virtio-rng, один запрос за раз. В запросе
//! только размер (u32 LE), в ответе ровно столько байтов. Пустой ответ
//! означает отклонённый размер или формат. Передачи capabilities нет.

pub const DEVICE_ID: u64 = 4;
pub const MAX_BYTES: usize = 256;

pub fn requested(message: &[u8]) -> Option<usize> {
    let n = u32::from_le_bytes(message.try_into().ok()?) as usize;
    (1..=MAX_BYTES).contains(&n).then_some(n)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    #[test]
    fn size_is_exact_and_bounded() {
        for n in 1..=MAX_BYTES {
            assert_eq!(requested(&(n as u32).to_le_bytes()), Some(n));
        }
        for n in [0, MAX_BYTES as u32 + 1, u32::MAX] {
            assert_eq!(requested(&n.to_le_bytes()), None);
        }
        assert_eq!(requested(&[1, 0, 0]), None);
        assert_eq!(requested(&[1, 0, 0, 0, 0]), None);
    }

    #[test]
    fn fuzz_request() {
        let seeds = [vec![1, 0, 0, 0], vec![0, 1, 0, 0]];
        aid_mutfuzz::run("entropy", &seeds, 1500, aid_mutfuzz::as_is, |msg| {
            if let Some(n) = requested(msg) {
                assert!((1..=MAX_BYTES).contains(&n));
                assert_eq!(msg, (n as u32).to_le_bytes());
            }
        });
    }
}
