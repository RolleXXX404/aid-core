// SPDX-License-Identifier: Apache-2.0
//! Первое сообщение по закрытому после старта каналу AID std.
//! Номер дескриптора относится к пространству получателя (HANDLE_GIVE).
use crate::rights;

pub const PROCESS: u32 = rights::MANAGE | rights::INSPECT | rights::TERMINATE;
pub const RECEIVE: u32 = rights::READ | rights::INSPECT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub owner: u32,
    pub parallelism: u32,
}

impl Start {
    pub const BYTES: usize = 12;
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut b = [0; Self::BYTES];
        b[..4].copy_from_slice(b"std1");
        b[4..8].copy_from_slice(&self.owner.to_le_bytes());
        b[8..].copy_from_slice(&self.parallelism.to_le_bytes());
        b
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let b = bytes.strip_prefix(b"std1")?;
        if b.len() != 8 {
            return None;
        }
        let owner = u32::from_le_bytes(b[..4].try_into().ok()?);
        let parallelism = u32::from_le_bytes(b[4..].try_into().ok()?);
        (owner != 0 && parallelism != 0).then_some(Self { owner, parallelism })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_runtime_message_and_minimal_rights() {
        let a = Start {
            owner: 65537,
            parallelism: 4,
        };
        let b = a.encode();
        assert_eq!(Start::decode(&b), Some(a));
        for n in 0..b.len() {
            assert_eq!(Start::decode(&b[..n]), None);
        }
        assert_eq!(Start::decode(&Start { owner: 0, ..a }.encode()), None);
        assert_eq!(
            Start::decode(
                &Start {
                    parallelism: 0,
                    ..a
                }
                .encode()
            ),
            None
        );
        let mut long = [0; Start::BYTES + 1];
        long[..b.len()].copy_from_slice(&b);
        assert_eq!(Start::decode(&long), None);
        let mut unknown = b;
        unknown[3] = b'2';
        assert_eq!(Start::decode(&unknown), None);
        assert_eq!(
            (PROCESS | RECEIVE) & (rights::TRANSFER | rights::DUPLICATE),
            0
        );
    }
}
