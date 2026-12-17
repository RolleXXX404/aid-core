// SPDX-License-Identifier: Apache-2.0
//! Пейджер EL0 (ADR 068). Одновременно обрабатывается один запрос объекта.
//! Оба слова ответа помещаются и в завершение кольца.

pub const MAX_PAGES: u64 = 16;
const DIRTY: u64 = 1;
const WRITE: u64 = 2;
const LOW: u64 = 0xfff;

/// Диапазон в байтах. Максимум дополнительных последовательных страниц
/// в конце ответа SUPPLY задан в гранулах машины. Билет повторять нельзя.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Request {
    pub offset: u64,
    pub len: u64,
    pub ticket: u32,
    pub dirty: bool,
    pub write: bool,
    pub ahead: u8,
}

impl Request {
    pub const fn words(self) -> [u64; 2] {
        let flags = (self.dirty as u64) | ((self.write as u64) << 1);
        [
            self.offset,
            ((self.ticket as u64) << 32) | self.len | ((self.ahead as u64) << 4) | flags,
        ]
    }

    pub const fn decode([offset, meta]: [u64; 2]) -> Option<Self> {
        let ticket = (meta >> 32) as u32;
        let len = meta & u32::MAX as u64 & !LOW;
        let ahead = ((meta & LOW) >> 4) as u8;
        let write = meta & WRITE != 0;
        let dirty = meta & DIRTY != 0;
        if ticket == 0
            || meta & 12 != 0
            || offset & LOW != 0
            || len == 0
            || len > MAX_PAGES * (64 << 10)
            || offset.checked_add(len).is_none()
            || ahead as u64 >= MAX_PAGES
            || (dirty && (write || ahead != 0))
        {
            return None;
        }
        Some(Self {
            offset,
            len,
            ticket,
            dirty,
            write,
            ahead,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ring_and_syscall_share_the_same_words() {
        for page in [4096, 16384, 65536] {
            for ticket in [1, u32::MAX] {
                for (dirty, write, ahead) in
                    [(true, false, 0), (false, true, 0), (false, false, 15)]
                {
                    let req = Request {
                        offset: 1 << 43,
                        len: page,
                        ticket,
                        dirty,
                        write,
                        ahead,
                    };
                    assert_eq!(Request::decode(req.words()), Some(req));
                }
            }
        }
        let one = (1 << 32) | 4096;
        for invalid in [
            [0, 0],
            [1, one],
            [0, one | 3],
            [0, one | 4],
            [0, one | 0x100],
            [u64::MAX - 4095, one],
            [0, 4096],
            [0, 1 << 32],
        ] {
            assert_eq!(Request::decode(invalid), None);
        }
    }
}
