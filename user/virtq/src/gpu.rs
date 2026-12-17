// SPDX-License-Identifier: Apache-2.0
//! Формат управляющей очереди virtio-gpu 2D. Только команды с подтверждением
//! выполнения (VIRTIO 1.3, §5.7.6.7). Поля little-endian, контекст 3D не используется.

pub const GET_DISPLAY_INFO: u32 = 0x100;
pub const CREATE_2D: u32 = 0x101;
pub const UNREF: u32 = 0x102;
pub const SET_SCANOUT: u32 = 0x103;
pub const FLUSH: u32 = 0x104;
pub const TRANSFER_TO_HOST_2D: u32 = 0x105;
pub const ATTACH_BACKING: u32 = 0x106;
pub const DETACH_BACKING: u32 = 0x107;
pub const B8G8R8X8: u32 = 2;
const FENCE: u32 = 1;
const HEADER: usize = 24;
pub const DISPLAY_BYTES: usize = HEADER + 16 * 24;

pub fn encode(command: u32, fence: u64, fields: &[u32], buffer: &mut [u8]) -> Option<usize> {
    let len = HEADER.checked_add(fields.len().checked_mul(4)?)?;
    let b = buffer.get_mut(..len)?;
    b[..HEADER].fill(0);
    b[..4].copy_from_slice(&command.to_le_bytes());
    b[4..8].copy_from_slice(&FENCE.to_le_bytes());
    b[8..16].copy_from_slice(&fence.to_le_bytes());
    for (&v, dst) in fields.iter().zip(b[HEADER..].as_chunks_mut::<4>().0) {
        *dst = v.to_le_bytes();
    }
    Some(len)
}

fn word(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Для GET_DISPLAY_INFO возвращаем номер включённого выхода. У остальных
/// успешных команд нет данных, возвращаем ноль.
pub fn response(command: u32, fence: u64, b: &[u8]) -> Option<u32> {
    let (expected, bytes) = if command == GET_DISPLAY_INFO {
        (0x1101, DISPLAY_BYTES)
    } else {
        (0x1100, HEADER)
    };
    if b.len() != bytes
        || word(b, 0) != expected
        || word(b, 4) != FENCE
        || b[8..16] != fence.to_le_bytes()
        || word(b, 16) != 0
    {
        return None;
    }
    if command == GET_DISPLAY_INFO {
        let idx =
            b[HEADER..].as_chunks::<24>().0.iter().position(|mode| {
                word(mode, 16) == 1 && word(mode, 8) != 0 && word(mode, 12) != 0
            })?;
        return Some(idx as u32);
    }
    Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> Vec<u8> {
        let mut buf = vec![0; DISPLAY_BYTES];
        encode(0x1101, 42, &[], &mut buf).unwrap();
        let off = HEADER + 24;
        buf[off + 8..off + 12].copy_from_slice(&1024u32.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&768u32.to_le_bytes());
        buf[off + 16] = 1;
        buf
    }

    #[test]
    fn scanout_and_fence_must_match() {
        let mut buf = info();
        assert_eq!(response(GET_DISPLAY_INFO, 42, &buf), Some(1));
        assert_eq!(response(GET_DISPLAY_INFO, 41, &buf), None);
        assert_eq!(response(FLUSH, 42, &buf), None);
        buf[4] = 0;
        assert_eq!(response(GET_DISPLAY_INFO, 42, &buf), None);
        assert_eq!(encode(FLUSH, 42, &[1, 0], &mut buf[..31]), None);
        assert_eq!(encode(FLUSH, 42, &[1, 0], &mut buf), Some(32));
        assert_eq!(&buf[..8], &[4, 1, 0, 0, 1, 0, 0, 0]);
        assert_eq!(word(&buf, 24), 1);
    }

    #[test]
    fn fuzz_response() {
        let mut empty = vec![0; HEADER];
        encode(0x1100, 42, &[], &mut empty).unwrap();
        aid_mutfuzz::run(
            "virtio-gpu",
            &[info(), empty],
            2000,
            aid_mutfuzz::as_is,
            |b| {
                for cmd in [GET_DISPLAY_INFO, FLUSH] {
                    if let Some(id) = response(cmd, 42, b) {
                        assert!(id < 16);
                        assert_eq!(
                            b.len(),
                            if cmd == GET_DISPLAY_INFO {
                                DISPLAY_BYTES
                            } else {
                                HEADER
                            }
                        );
                        assert_eq!(&b[8..16], &42u64.to_le_bytes());
                    }
                }
            },
        );
    }
}
