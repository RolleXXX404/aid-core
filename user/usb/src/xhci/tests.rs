// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::vec::Vec;

const WORDS: [u32; 7] = [0x01000040, 0x08001040, 15, 0, 1, 0x2000, 0x1000];
const BAR: u64 = 0x4000;

#[test]
fn no_overlap_or_out_of_bar_registers() {
    let r = Registers::parse(WORDS, BAR).unwrap();
    assert_eq!(r.port(0), None);
    assert_eq!(r.port(8), Some(0x4b0));
    assert_eq!(r.port(9), None);
    assert_eq!((r.db, r.ir, r.ctx), (0x2000, 0x1020, 32));
    assert!(Registers::parse(WORDS, 0x2007).is_none());
    for (i, w) in [
        (0, 0),
        (0, 0x01000061),
        (1, 0),
        (2, 1 << 27),
        (5, 0x1000),
        (6, 0x2000),
        (5, u32::MAX),
        (6, u32::MAX),
    ] {
        let mut words = WORDS;
        words[i] = w;
        assert!(Registers::parse(words, BAR).is_none());
    }
}

fn success(ptr: u64, dci: u8) -> Trb {
    let kind = if dci == 0 { 33 } else { 32 };
    Trb {
        ptr,
        status: 1 << 24,
        flags: (1 << 24) | (u32::from(dci) << 16) | (kind << 10) | 1,
    }
}

#[test]
fn events_belong_to_in_flight_trb_only() {
    let ptr = address(INTERRUPT);
    let e = success(ptr, 3);
    assert_eq!(parse_event(e, ptr, 3, 8), Ok(Event::Completion));
    assert_eq!(parse_event(e, ptr, 0, 8), Err(Fault::Event));
    assert_eq!(parse_event(e, ptr + 16, 3, 8), Err(Fault::Event));
    assert_eq!(
        parse_event(
            Trb {
                status: e.status | 1,
                ..e
            },
            ptr,
            3,
            8
        ),
        Err(Fault::Event)
    );
    assert_eq!(
        parse_event(
            Trb {
                status: 13 << 24,
                ..e
            },
            ptr,
            3,
            8
        ),
        Err(Fault::Completion(13))
    );
    let port = Trb {
        ptr: 2 << 24,
        status: 1 << 24,
        flags: 34 << 10,
    };
    assert_eq!(parse_event(port, ptr, 3, 8), Ok(Event::Port(2)));
    assert_eq!(parse_event(port, ptr, 3, 1), Err(Fault::Event));
}

#[derive(Default)]
struct Memory {
    words: Vec<u32>,
    now: u64,
    wake: bool,
    ack: u64,
    forbid_mmio: bool,
    dma_fault: bool,
}

impl Bus for Memory {
    fn read(&self, reg: u32) -> Result<u32> {
        assert!(!self.forbid_mmio, "обращение вне BAR");
        if reg == 0x44 {
            return Ok(0);
        }
        WORDS
            .get((reg / 4) as usize)
            .copied()
            .ok_or(Fault::Registers)
    }
    fn write(&mut self, reg: u32, v: u32) -> Result<()> {
        if reg == 0x1038 {
            self.ack = u64::from(v);
        }
        Ok(())
    }
    fn load(&self, off: usize) -> u32 {
        self.words[off / 4]
    }
    fn store(&mut self, off: usize, v: u32) {
        self.words[off / 4] = v;
    }
    fn fence(&self) {}
    fn now(&self) -> Result<u64> {
        Ok(self.now)
    }
    fn wait(&mut self, ns: u64) -> Result<()> {
        if self.dma_fault {
            return Err(Fault::Dma);
        }
        if ns == 0 {
            return Err(Fault::PeerClosed);
        }
        self.now += ns;
        if self.wake {
            self.wake = false;
            success(address(COMMAND), 0).write(self, EVENTS, 1);
        }
        Ok(())
    }
}

#[test]
fn an_iommu_fault_interrupts_the_current_wait() {
    let mut m = Memory {
        words: std::vec![0;SIZE/4],
        dma_fault: true,
        ..Memory::default()
    };
    let mut c = Controller::new(&m, BAR).unwrap();
    assert_eq!(c.event(&mut m, address(COMMAND), 0), Err(Fault::Dma));
    assert_eq!(m.now, 0);
    assert_eq!(m.ack, 0);
    #[cfg(debug_assertions)]
    {
        assert_eq!(c.check_dma(&mut m), Err(Fault::Dma));
        assert_eq!(
            &m.words[COMMAND / 4..COMMAND / 4 + 4],
            &[0, 0, 0, 23 << 10 | 1]
        );
        m.dma_fault = false;
        assert_eq!(c.check_dma(&mut m), Err(Fault::Timeout));
        assert_eq!(m.now, TIMEOUT);
    }
}

#[test]
fn short_bar_fails_before_first_read() {
    let m = Memory {
        forbid_mmio: true,
        ..Memory::default()
    };
    assert!(matches!(Controller::new(&m, 27), Err(Fault::Registers)));
}

#[test]
fn descriptor_short_packet_cannot_be_hidden_by_status() {
    let mut m = Memory {
        words: std::vec![0;SIZE/4],
        ..Memory::default()
    };
    let mut c = Controller::new(&m, BAR).unwrap();
    // Реальное устройство сообщает Short Packet на DATA только при ISP.
    // За ним всё ещё может идти успешный ответ на STATUS.
    let mut short = success(address(CONTROL + 16), 1);
    short.status = (13 << 24) | 1;
    short.write(&mut m, EVENTS, 1);
    success(address(CONTROL + 32), 1).write(&mut m, EVENTS + 16, 1);
    let mut bytes = [0xaa; 9];
    assert_eq!(
        c.descriptor(&mut m, 2, &mut bytes),
        Err(Fault::Completion(13))
    );
    assert_eq!(bytes, [0xaa; 9]);
    assert_ne!(m.load(CONTROL + 16 + 12) & (1 << 2), 0);
}

#[test]
fn ring_wraps_and_rejects_stale_events() {
    let mut m = Memory {
        words: std::vec![0;SIZE/4],
        ..Memory::default()
    };
    let mut c = Controller::new(&m, BAR).unwrap();
    for i in 0..800 {
        let off = INTERRUPT + (i % 255) * 16;
        let req = Trb {
            ptr: address(REPORT),
            status: 8,
            flags: IOC | (1 << 10),
        };
        let ptr = c.input.push(&mut m, req);
        assert_eq!(ptr, address(off));
        let cycle = 1 - ((i / 255) & 1) as u32;
        assert_eq!(m.load(off + 12), req.flags | cycle);
        if i % 255 == 254 {
            assert_eq!(m.load(INTERRUPT + 4080), address(INTERRUPT) as u32);
            assert_eq!(m.load(INTERRUPT + 4092), (6 << 10) | 2 | cycle);
        }
        let at = EVENTS + (i % 256) * 16;
        success(ptr, 3).with_cycle(&mut m, at, 1 - ((i / 256) & 1) as u32);
        assert_eq!(c.event(&mut m, ptr, 3), Ok(()));
        assert_eq!(m.ack, address(EVENTS + ((i + 1) % 256) * 16) | 8);
    }
    assert_eq!(
        c.event(&mut m, address(INTERRUPT), 3),
        Err(Fault::PeerClosed)
    );
    assert_eq!(c.event(&mut m, address(COMMAND), 0), Err(Fault::Timeout));
    assert_eq!(m.now, TIMEOUT);
    let mut c = Controller::new(&m, BAR).unwrap();
    m.words.fill(0);
    m.wake = true;
    assert_eq!(c.command(&mut m, 9), Ok(()));
}

impl Trb {
    fn with_cycle(mut self, m: &mut Memory, at: usize, cycle: u32) {
        self.flags &= !1;
        self.write(m, at, cycle);
    }
}

#[test]
fn mutated_registers_and_events_do_not_extend_queues() {
    let words: Vec<u8> = WORDS.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut seeds = std::vec![words];
    for dci in [0, 1, 3] {
        let trb = success(address(COMMAND), dci);
        let mut b = trb.ptr.to_le_bytes().to_vec();
        b.extend_from_slice(&trb.status.to_le_bytes());
        b.extend_from_slice(&trb.flags.to_le_bytes());
        seeds.push(b);
    }
    let mut port = (1u64 << 24).to_le_bytes().to_vec();
    port.extend_from_slice(&(1u32 << 24).to_le_bytes());
    port.extend_from_slice(&(34u32 << 10).to_le_bytes());
    seeds.push(port);
    aid_mutfuzz::run("xhci-event", &seeds, 4000, aid_mutfuzz::as_is, |b| {
        let (words, _) = b.as_chunks::<4>();
        let word = |n: usize| u32::from_le_bytes(words[n]);
        if words.len() >= 7
            && let Some(r) = Registers::parse(core::array::from_fn(word), BAR)
        {
            assert!(u64::from(r.db) + 8 <= BAR && u64::from(r.ir) + 32 <= BAR);
            assert!(r.port(0).is_none() && r.port(r.ports).is_some());
        }
        if words.len() >= 4 {
            let trb = Trb {
                ptr: u64::from(word(0)) | u64::from(word(1)) << 32,
                status: word(2),
                flags: word(3),
            };
            for dci in [0, 1, 3] {
                match parse_event(trb, address(COMMAND), dci, 8) {
                    Ok(Event::Port(p)) => {
                        assert!((1..=8).contains(&p) && trb.ptr == u64::from(p) << 24)
                    }
                    Ok(Event::Completion) => {
                        assert_eq!(trb.ptr, address(COMMAND));
                        assert_eq!(trb.flags >> 24, 1);
                        assert_eq!(trb.status >> 24, 1);
                        if dci != 0 {
                            assert_eq!((trb.flags >> 16) & 31, u32::from(dci));
                            assert_eq!(trb.status & 0xff_ffff, 0);
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    });
}
