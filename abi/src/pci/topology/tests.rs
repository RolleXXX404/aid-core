// SPDX-License-Identifier: Apache-2.0
use super::*;

fn span(secondary: u8, subordinate: u8) -> Buses {
    Buses {
        secondary,
        subordinate,
    }
}

#[test]
fn nested_ranges_and_rollback_are_atomic() {
    let mut t = Tree::new(0, 255);
    t.reserve(0x30, Kind::Root, span(1, 63), false).unwrap();
    t.reserve(0x38, Kind::Reserved, span(64, 127), true)
        .unwrap();
    assert_eq!(t.space(0), Some(span(128, 255)));
    assert_eq!(t.space(1), Some(span(2, 63)));
    t.reserve(0x100, Kind::Upstream, span(2, 63), false)
        .unwrap();
    t.reserve(0x208, Kind::Downstream, span(3, 10), true)
        .unwrap();
    t.reserve(0x210, Kind::Downstream, span(12, 21), false)
        .unwrap();
    assert_eq!(t.space(2), Some(span(22, 63)));
    assert_eq!(t.required_end(2), 21);
    assert_eq!(
        t.ancestors(12)
            .map(|p| p.1.rid)
            .collect::<std::vec::Vec<_>>(),
        [0x210, 0x100, 0x30]
    );
    assert_eq!(t.root_port(3), Some(0x30));
    assert_eq!(t.root_port(64), None);
    for (rid, kind, range, err) in [
        (0x218, Kind::Downstream, span(11, 12), Error::Busy),
        (0x208, Kind::Downstream, span(3, 3), Error::AccessDenied),
        (0x1200, Kind::Upstream, span(19, 22), Error::NotSupported),
        (0x211, Kind::Downstream, span(23, 24), Error::NotSupported),
        (0x101, Kind::Upstream, span(2, 2), Error::NotSupported),
        (0x218, Kind::Downstream, span(22, 64), Error::OutOfRange),
        (0x100, Kind::Upstream, span(2, 20), Error::Busy),
        (0x100, Kind::Upstream, span(0, 0), Error::Busy),
        (0x30, Kind::Root, span(1, 64), Error::Busy),
    ] {
        assert_eq!(
            t.program(rid, kind, range, false, || panic!("invalid write")),
            Err(err)
        );
    }
    assert_eq!(
        t.program(0x210, Kind::Downstream, span(12, 12), false, || Err(
            Error::Internal
        )),
        Err(Error::Internal)
    );
    assert_eq!(t.parent(12).unwrap().end, 21);
    t.reserve(0x210, Kind::Downstream, Buses::default(), false)
        .unwrap();
    assert_eq!(t.required_end(2), 10);
    t.reserve(0x100, Kind::Upstream, span(2, 10), false)
        .unwrap();
    t.reserve(0x30, Kind::Root, span(1, 10), false).unwrap();
    assert_eq!(t.parent(1).unwrap().end, 10);
}

#[test]
fn depth_bounded_by_bus_numbers_without_recursion() {
    let mut t = Tree::new(0, 255);
    t.reserve(8, Kind::Root, span(1, 255), false).unwrap();
    for bus in 1..255 {
        let kind = if bus % 2 == 1 {
            Kind::Upstream
        } else {
            Kind::Downstream
        };
        t.reserve(u16::from(bus) << 8, kind, span(bus + 1, 255), false)
            .unwrap();
    }
    assert_eq!(t.ancestors(255).count(), 255);
    assert_eq!(t.root_port(255), Some(8));
    assert_eq!(t.space(255), None);
    assert_eq!(t.space(254), None);
    assert_eq!(Tree::new(192, 255).space(192), Some(span(193, 255)));
}

extern crate std;
#[test]
fn fuzz_numbering() {
    let data = [
        0x30, 0, 1, 1, 255, 0, 1, 2, 2, 255, 8, 2, 3, 3, 8, 16, 2, 3, 9, 255, 0, 9, 2, 10, 255,
    ];
    aid_mutfuzz::run(
        "pci-topology",
        &[data.to_vec(), std::vec![0xff;40]],
        2000,
        aid_mutfuzz::as_is,
        |input| {
            let mut t = Tree::new(0, 255);
            for b in input.as_chunks::<5>().0.iter().take(64) {
                let kind = match b[2] & 3 {
                    0 => Kind::Reserved,
                    1 => Kind::Root,
                    2 => Kind::Upstream,
                    _ => Kind::Downstream,
                };
                let before = t.via;
                let r = t.reserve(
                    u16::from_le_bytes([b[0], b[1]]),
                    kind,
                    span(b[3], b[4]),
                    b[2] & 4 != 0,
                );
                if r.is_err() {
                    assert_eq!(t.via, before);
                }
            }
            for (bus, edge) in t.links() {
                assert!(edge.primary() < bus && bus <= edge.end);
                assert!(t.ancestors(bus).count() <= usize::from(bus));
                if let Some(parent) = t.parent(edge.primary()) {
                    assert!(edge.end <= parent.end);
                }
                for (s, sibling) in t
                    .links()
                    .filter(|(s, l)| l.primary() == edge.primary() && *s != bus)
                {
                    assert!(s > edge.end || sibling.end < bus);
                }
            }
        },
    );
}

#[test]
fn shared_requesters_form_one_transitive_group() {
    let mut g = Groups::EMPTY;
    for i in [3, 17, 63] {
        g.insert(i, 0, || Ok(())).unwrap();
    }
    g.take(3).unwrap();
    g.take(17).unwrap();
    assert_eq!(
        g.insert(9, (1 << 3) | (1 << 17), || panic!("live merge")),
        Err(Error::Busy)
    );
    g.release(3);
    g.release(17);
    assert_eq!(
        g.insert(9, (1 << 3) | (1 << 17), || Err(Error::NoResources)),
        Err(Error::NoResources)
    );
    assert_eq!(g.members(9), None);
    assert_eq!(g.members(3), Some(8));
    g.insert(9, (1 << 3) | (1 << 17), || Ok(())).unwrap();
    g.insert(40, 1 << 17, || Ok(())).unwrap();
    for i in [3, 9, 17, 40] {
        assert_eq!(g.members(i), Some(8 | (1 << 9) | (1 << 17) | (1 << 40)));
    }
    g.take(40).unwrap();
    g.take(63).unwrap();
    assert_eq!(g.take(3), Err(Error::Busy));
    g.release(3);
    assert_eq!(g.take(17), Err(Error::Busy));
    g.release(40);
    g.take(3).unwrap();
    assert_eq!(g.take(64), Err(Error::NotFound));
}
