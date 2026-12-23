// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{Granule, map::tests::VecStore};

impl StackStore for VecStore {
    fn return_table(&mut self, t: u64) {
        self.free(t)
    }
}

#[test]
fn failure_at_each_table_allocation_is_atomic_for_both_granules() {
    for g in [Granule::K4, Granule::K16] {
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, g.default_va_bits()).unwrap();
        let initial = s.tables.clone();
        let need = 3 - g.start_level(m.va_bits) as usize;
        assert!(need > 0);
        for allowed in 0..need {
            s.limit = initial.len() + allowed;
            let (taken, freed) = (s.allocated, s.freed);
            assert!(matches!(
                prepare(&m, &mut s, 1, 0x5000_0000),
                Err(MapError::NoTables)
            ));
            assert_eq!(s.tables, initial);
            assert_eq!(s.allocated - taken, allowed);
            assert_eq!(s.freed - freed, allowed);
            assert!(matches_slot(&m, &s, 1, None));
        }
        s.limit = usize::MAX;
        drop(prepare(&m, &mut s, 1, 0x5000_0000).unwrap());
        assert_eq!(s.tables, initial);
        assert_eq!(s.allocated - s.freed, 1);
        assert_eq!(
            prepare(&m, &mut s, 1, 0x5000_0000).unwrap().commit(),
            layout::stack_slot(1)
        );
        assert!(matches_slot(&m, &s, 1, Some(0x5000_0000)));
    }
}

#[test]
fn successful_neighbours_and_guards_survive_aborted_slots() {
    for g in [Granule::K4, Granule::K16] {
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, g.default_va_bits()).unwrap();
        for index in [1, 2, 7, 8, 63, 64, 127] {
            let pa = 0x5000_0000 + index as u64 * layout::STACK_SIZE;
            let before = s.tables.clone();
            drop(prepare(&m, &mut s, index, pa).unwrap());
            assert_eq!(s.tables, before);
            assert!(matches_slot(&m, &s, index, None));
            prepare(&m, &mut s, index, pa).unwrap().commit();
            let after = s.tables.clone();
            assert!(matches!(
                prepare(&m, &mut s, index, pa),
                Err(MapError::Overlap)
            ));
            assert_eq!(s.tables, after);
        }
        for index in [1, 2, 7, 8, 63, 64, 127] {
            let pa = 0x5000_0000 + index as u64 * layout::STACK_SIZE;
            assert!(matches_slot(&m, &s, index, Some(pa)));
        }
        let (lo, _) = layout::stack_slot(10);
        m.map(&mut s, lo - g.size(), 0x6000_0000, g.size(), Attrs::DATA)
            .unwrap();
        assert!(matches!(
            prepare(&m, &mut s, 10, 0x6100_0000),
            Err(MapError::Overlap)
        ));
        assert!(matches!(
            prepare(&m, &mut s, usize::MAX, 0),
            Err(MapError::OutOfRange)
        ));
        assert!(matches!(
            prepare(&m, &mut s, 11, 1),
            Err(MapError::Misaligned)
        ));
        assert!(matches_slot(&m, &s, 11, None));
    }
}
