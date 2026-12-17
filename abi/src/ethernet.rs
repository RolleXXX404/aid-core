// SPDX-License-Identifier: Apache-2.0
//! Протокол кадров Ethernet между клиентом и драйвером virtio-net.
//! Один запрос в полёте. INFO возвращает MAC, TRANSMIT — один байт 1,
//! RECEIVE — один кадр или пустое сообщение, если очередь пуста.
//! Отклонённый запрос — один байт 0. Кадры без FCS и без заголовка virtio.

pub const DEVICE_ID: u64 = 1;
pub const INFO: u8 = 0;
pub const TRANSMIT: u8 = 1;
pub const RECEIVE: u8 = 2;
pub const MAX_FRAME: usize = 1514;
pub const HEADER: usize = 14;

#[derive(Debug, PartialEq, Eq)]
pub enum Request<'a> {
    Info,
    Transmit(&'a [u8]),
    Receive,
}

pub fn parse(input: &[u8]) -> Option<Request<'_>> {
    match input {
        [INFO] => Some(Request::Info),
        [RECEIVE] => Some(Request::Receive),
        [TRANSMIT, bytes @ ..] if (HEADER..=MAX_FRAME).contains(&bytes.len()) => {
            Some(Request::Transmit(bytes))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    #[test]
    fn frame_sizes_and_commands() {
        let mut b = [0; MAX_FRAME + 2];
        assert_eq!(parse(&b[..1]), Some(Request::Info));
        assert_eq!(parse(&b[..2]), None);
        b[0] = RECEIVE;
        assert_eq!(parse(&b[..1]), Some(Request::Receive));
        b[0] = TRANSMIT;
        assert_eq!(parse(&b[..HEADER]), None);
        assert_eq!(
            parse(&b[..HEADER + 1]),
            Some(Request::Transmit(&b[1..=HEADER]))
        );
        assert_eq!(
            parse(&b[..=MAX_FRAME]),
            Some(Request::Transmit(&b[1..=MAX_FRAME]))
        );
        assert_eq!(parse(&b), None);
    }

    #[test]
    fn fuzz_requests() {
        let seeds = [
            vec![INFO],
            vec![RECEIVE],
            vec![TRANSMIT; 61],
            vec![TRANSMIT; MAX_FRAME + 1],
        ];
        aid_mutfuzz::run(
            "ethernet",
            &seeds,
            2000,
            aid_mutfuzz::as_is,
            |b| match parse(b) {
                Some(Request::Transmit(frame)) => {
                    assert_eq!(b[0], TRANSMIT);
                    assert_eq!(frame, &b[1..]);
                    assert!((HEADER..=MAX_FRAME).contains(&frame.len()));
                }
                Some(Request::Info) => assert_eq!(b, &[INFO]),
                Some(Request::Receive) => assert_eq!(b, &[RECEIVE]),
                None => {}
            },
        );
    }
}
