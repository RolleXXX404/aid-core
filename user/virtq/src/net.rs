// SPDX-License-Identifier: Apache-2.0
//! virtio-net 1.x с одним буфером на кадр, без разгрузки контрольных сумм и сегментации.
//! Современный заголовок всегда содержит num_buffers (VIRTIO 1.3, §5.1.6).

pub const HEADER: usize = 12;
const _: () = assert!(HEADER + 1514 <= super::transfer::PAGE);

pub fn receive(bytes: &[u8]) -> Option<&[u8]> {
    let (h, payload) = bytes.split_at_checked(HEADER)?;
    // Не согласованы ни контрольные суммы, ни сегментация. Один пакет целиком
    // в одном буфере, без склеивания данных из соседних элементов очереди.
    if h[0] != 0 || h[1] != 0 || h[10..12] != [1, 0] {
        return None;
    }
    (14..=1514).contains(&payload.len()).then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_a_single_complete_packet() {
        let mut bytes = [0; HEADER + 1515];
        bytes[10] = 1;
        assert_eq!(receive(&bytes), None);
        assert_eq!(receive(&bytes[..HEADER + 13]), None);
        assert_eq!(
            receive(&bytes[..HEADER + 14]),
            Some(&bytes[HEADER..HEADER + 14])
        );
        assert_eq!(receive(&bytes[..HEADER + 1514]).unwrap().len(), 1514);
        for pos in [0, 1, 10, 11] {
            let mut bad = bytes;
            bad[pos] ^= 1;
            assert!(receive(&bad[..HEADER + 60]).is_none());
        }
    }

    #[test]
    fn fuzz_rx_header() {
        let mut seed = vec![0; HEADER + 60];
        seed[10] = 1;
        aid_mutfuzz::run("virtio-net", &[seed], 2000, aid_mutfuzz::as_is, |b| {
            if let Some(p) = receive(b) {
                assert_eq!(&b[HEADER..], p);
                assert!((14..=1514).contains(&p.len()));
                assert_eq!(&b[10..12], &[1, 0]);
            }
        });
    }
}
