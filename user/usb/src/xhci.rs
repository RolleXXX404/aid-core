// SPDX-License-Identifier: Apache-2.0
//! xHCI 1.2, §§4.2–4.6, 5 и 6. Один слот, один корневой порт
//! USB 2.0, один прерыватель. Одновременно ждём один ответ.
use super::{CONFIG_MAX, Keyboard, Speed, boot_keyboard, config_size};

/// Адреса в собственном домене контроллера. По 4 КиБ на область,
/// независимо от гранулы ЦП. Ни один TRB или буфер не пересекает границу.
pub const IOVA: u64 = 0x10_0000;
pub const SIZE: usize = 0x1_0000;
const DCBAA: usize = 0;
const OUTPUT: usize = 0x1000;
const INPUT: usize = 0x2000;
const ERST: usize = 0x3000;
const EVENTS: usize = 0x4000;
const COMMAND: usize = 0x5000;
const CONTROL: usize = 0x6000;
const INTERRUPT: usize = 0x7000;
const DATA: usize = 0x8000;
const REPORT: usize = 0x9000;
const _: () = assert!(DATA + CONFIG_MAX <= REPORT && REPORT + 8 <= SIZE);

const USBCMD: u32 = 0;
const USBSTS: u32 = 4;
const RUN: u32 = 1;
const RESET: u32 = 2;
const INTE: u32 = 4;
const HALTED: u32 = 1;
const NOT_READY: u32 = 1 << 11;
const PORT_CHANGES: u32 = 0x7f << 17;
const POWER: u32 = 1 << 9;
const CONNECTED: u32 = 1;
const ENABLED: u32 = 2;
const PORT_RESET: u32 = 1 << 4;
const ISP: u32 = 1 << 2;
const IOC: u32 = 1 << 5;
const IN: u32 = 1 << 16;
const IMMEDIATE: u32 = 1 << 6;
const TIMEOUT: u64 = 2_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Registers,
    Timeout,
    Controller,
    Port,
    Event,
    Completion(u8),
    Descriptor,
    PeerClosed,
    Dma,
    #[cfg(debug_assertions)]
    CheckDma,
    System,
}

pub type Result<T> = core::result::Result<T, Fault>;

/// Операции транспорта. load и store обращаются к окну DMA по смещению,
/// read и write — к BAR0. wait возвращается и по таймеру, и по прерыванию.
pub trait Bus {
    fn read(&self, reg: u32) -> Result<u32>;
    fn write(&mut self, reg: u32, value: u32) -> Result<()>;
    fn load(&self, off: usize) -> u32;
    fn store(&mut self, off: usize, value: u32);
    fn fence(&self);
    fn now(&self) -> Result<u64>;
    fn wait(&mut self, ns: u64) -> Result<()>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Registers {
    op: u32,
    db: u32,
    ir: u32,
    ports: u8,
    ctx: usize,
}

impl Registers {
    fn parse(words: [u32; 7], size: u64) -> Option<Self> {
        let [ver, params, extra, _, features, db, runtime] = words;
        let op = ver & 0xff;
        let slots = params & 0xff;
        let ports = (params >> 24) as u8;
        let intrs = (params >> 8) & 0x7ff;
        let db = db & !3;
        let ir = (runtime & !31).checked_add(32)?;
        let end = op + 0x400 + 16 * u32::from(ports);
        let db_end = db.checked_add(8)?;
        let ir_end = ir.checked_add(32)?;
        // Нет поддержки Scratchpad Buffers. Поля смещений проверяем
        // до сложения и обращения даже при неверном размере BAR.
        if !(0x100..=0x12f).contains(&(ver >> 16))
            || op < 0x20
            || !op.is_multiple_of(4)
            || ports == 0
            || slots == 0
            || intrs == 0
            || extra & 0xffe0_0000 != 0
            || db < end
            || ir - 32 < end
            || (db < ir_end && ir - 32 < db_end)
            || u64::from(db_end.max(ir_end)) > size
        {
            return None;
        }
        let ctx = if features & 4 == 0 { 32 } else { 64 };
        Some(Self {
            op,
            db,
            ir,
            ports,
            ctx,
        })
    }

    fn port(self, p: u8) -> Option<u32> {
        (1..=self.ports)
            .contains(&p)
            .then(|| self.op + 0x400 + 16 * (u32::from(p) - 1))
    }
}

fn address(off: usize) -> u64 {
    IOVA + off as u64
}

fn pointer(bus: &mut impl Bus, off: usize, addr: u64) {
    bus.store(off, addr as u32);
    bus.store(off + 4, (addr >> 32) as u32);
}

fn write64(bus: &mut impl Bus, reg: u32, value: u64) -> Result<()> {
    bus.write(reg, value as u32)?;
    bus.write(reg + 4, (value >> 32) as u32)
}

fn wait_reg(bus: &mut impl Bus, reg: u32, mask: u32, want: u32) -> Result<u32> {
    let end = bus.now()?.saturating_add(TIMEOUT);
    loop {
        let v = bus.read(reg)?;
        if v & mask == want {
            return Ok(v);
        }
        if bus.now()? >= end {
            return Err(Fault::Timeout);
        }
        bus.wait(250_000)?;
    }
}

#[derive(Clone, Copy)]
struct Trb {
    ptr: u64,
    status: u32,
    flags: u32,
}

impl Trb {
    fn write(self, bus: &mut impl Bus, off: usize, cycle: u32) {
        pointer(bus, off, self.ptr);
        bus.store(off + 8, self.status);
        bus.fence();
        bus.store(off + 12, self.flags | cycle);
    }
}

struct Ring {
    start: usize,
    pos: usize,
    cycle: u32,
}

impl Ring {
    fn new(start: usize) -> Self {
        Self {
            start,
            pos: 0,
            cycle: 1,
        }
    }

    fn push(&mut self, bus: &mut impl Bus, trb: Trb) -> u64 {
        let at = self.start + self.pos;
        trb.write(bus, at, self.cycle);
        self.pos += 16;
        if self.pos == 4096 - 16 {
            // Link TRB, TC=1. Старт следующего круга ждёт обратную фазу.
            Trb {
                ptr: address(self.start),
                status: 0,
                flags: (6 << 10) | 2,
            }
            .write(bus, self.start + self.pos, self.cycle);
            self.pos = 0;
            self.cycle ^= 1;
        }
        address(at)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Event {
    Port(u8),
    Completion,
}

/// Проверяется весь ответ. Указатель подтверждает конкретный TRB
/// и никогда не участвует в расчёте адреса чтения.
fn parse_event(trb: Trb, wanted: u64, dci: u8, ports: u8) -> Result<Event> {
    let kind = (trb.flags >> 10) & 63;
    let code = (trb.status >> 24) as u8;
    if code != 1 {
        return Err(Fault::Completion(code));
    }
    if kind == 34 {
        let p = (trb.ptr >> 24) as u8;
        if p == 0 || p > ports || trb.ptr != u64::from(p) << 24 {
            return Err(Fault::Event);
        }
        return Ok(Event::Port(p));
    }
    if trb.ptr != wanted || trb.flags >> 24 != 1 {
        return Err(Fault::Event);
    }
    match (kind, dci) {
        (33, 0) => Ok(Event::Completion),
        (32, 1..=31)
            if (trb.flags >> 16) & 31 == u32::from(dci)
                && trb.status & 0x00ff_ffff == 0
                && trb.flags & 4 == 0 =>
        {
            Ok(Event::Completion)
        }
        _ => Err(Fault::Event),
    }
}

pub struct Controller {
    regs: Registers,
    command: Ring,
    control: Ring,
    input: Ring,
    event: usize,
    cycle: u32,
    port: u8,
    dci: u8,
}

impl Controller {
    pub fn new(bus: &impl Bus, size: u64) -> Result<Self> {
        let mut words = [0; 7];
        // Длина BAR проверяется и ядром на каждом MMIO_READ. Не делать
        // даже первого чтения, если заголовок целиком не помещается.
        if size < core::mem::size_of_val(&words) as u64 {
            return Err(Fault::Registers);
        }
        for (i, dst) in words.iter_mut().enumerate() {
            *dst = bus.read(i as u32 * 4)?;
        }
        let regs = Registers::parse(words, size).ok_or(Fault::Registers)?;
        Ok(Self {
            regs,
            command: Ring::new(COMMAND),
            control: Ring::new(CONTROL),
            input: Ring::new(INTERRUPT),
            event: 0,
            cycle: 1,
            port: 0,
            dci: 0,
        })
    }

    /// Остановить выполнение и дождаться сброса. Только после этого
    /// можно повторно использовать память всех трёх колец.
    pub fn reset(&mut self, bus: &mut impl Bus) -> Result<()> {
        self.dci = 0;
        let op = self.regs.op;
        wait_reg(bus, op + USBSTS, NOT_READY, 0)?;
        bus.write(op + USBCMD, 0)?;
        wait_reg(bus, op + USBSTS, HALTED, HALTED)?;
        bus.write(op + USBCMD, RESET)?;
        wait_reg(bus, op + USBCMD, RESET, 0)?;
        wait_reg(bus, op + USBSTS, NOT_READY | HALTED, HALTED)?;
        bus.fence();
        Ok(())
    }

    fn start(&mut self, bus: &mut impl Bus) -> Result<()> {
        self.reset(bus)?;
        self.command = Ring::new(COMMAND);
        self.control = Ring::new(CONTROL);
        self.input = Ring::new(INTERRUPT);
        self.event = 0;
        self.cycle = 1;
        self.port = 0;
        let Registers { op, ir, .. } = self.regs;
        if bus.read(op + 8)? & 1 == 0 {
            return Err(Fault::Registers);
        }
        for off in (0..SIZE).step_by(4) {
            bus.store(off, 0);
        }
        pointer(bus, DCBAA + 8, address(OUTPUT));
        pointer(bus, ERST, address(EVENTS));
        bus.store(ERST + 8, 256);
        bus.fence();
        bus.write(op + 0x38, 1)?;
        write64(bus, op + 0x30, address(DCBAA))?;
        write64(bus, op + 0x18, address(COMMAND) | 1)?;
        bus.write(ir + 8, 1)?;
        write64(bus, ir + 0x18, address(EVENTS))?;
        write64(bus, ir + 0x10, address(ERST))?;
        bus.write(ir + 4, 0)?;
        bus.write(ir, 3)?;
        bus.write(op + USBCMD, INTE | RUN)?;
        wait_reg(bus, op + USBSTS, HALTED, 0)?;
        Ok(())
    }

    fn open_port(&mut self, bus: &mut impl Bus) -> Result<Speed> {
        for p in 1..=self.regs.ports {
            let reg = self.regs.port(p).ok_or(Fault::Port)?;
            let sc = bus.read(reg)?;
            if sc & CONNECTED == 0 || Speed::from_port(sc).is_none() {
                continue;
            }
            // PED — записью единицы отключается. Не копировать PORTSC целиком.
            bus.write(reg, POWER | PORT_RESET | (sc & PORT_CHANGES))?;
            let sc = wait_reg(
                bus,
                reg,
                PORT_RESET | ENABLED | CONNECTED,
                ENABLED | CONNECTED,
            )?;
            bus.write(reg, POWER | (sc & PORT_CHANGES))?;
            self.port = p;
            return Speed::from_port(sc).ok_or(Fault::Port);
        }
        Err(Fault::Port)
    }

    fn event(&mut self, bus: &mut impl Bus, wanted: u64, dci: u8) -> Result<()> {
        let ir = self.regs.ir;
        // Простой клавиатуры не имеет срока. При отключении будят порт
        // контроллера и закрытие канала, при настройке действует срок.
        let deadline = if dci > 1 {
            None
        } else {
            Some(bus.now()?.saturating_add(TIMEOUT))
        };
        let mut changes = 0;
        loop {
            let at = EVENTS + self.event;
            let flags = bus.load(at + 12);
            if flags & 1 != self.cycle {
                let status = bus.read(self.regs.op + USBSTS)?;
                if status & (HALTED | (1 << 2) | (1 << 12)) != 0 {
                    return Err(Fault::Controller);
                }
                let left = match deadline {
                    Some(until) => until
                        .checked_sub(bus.now()?)
                        .filter(|&t| t > 0)
                        .ok_or(Fault::Timeout)?,
                    None => 0,
                };
                bus.wait(left)?;
                continue;
            }
            bus.fence();
            let ptr = u64::from(bus.load(at)) | u64::from(bus.load(at + 4)) << 32;
            let trb = Trb {
                ptr,
                status: bus.load(at + 8),
                flags,
            };
            let event = parse_event(trb, wanted, dci, self.regs.ports)?;
            self.event += 16;
            if self.event == 4096 {
                self.event = 0;
                self.cycle ^= 1;
            }
            // USBSTS.EINT сбрасывается до IMAN.IP. ERDP.EHB освобождает
            // прерыватель после продвижения позиции потребителя.
            bus.fence();
            bus.write(self.regs.op + USBSTS, (1 << 3) | (1 << 4))?;
            bus.write(ir, 3)?;
            write64(bus, ir + 0x18, address(EVENTS + self.event) | 8)?;
            match event {
                Event::Completion => return Ok(()),
                Event::Port(p) => {
                    let reg = self.regs.port(p).ok_or(Fault::Port)?;
                    let sc = bus.read(reg)?;
                    bus.write(reg, POWER | (sc & PORT_CHANGES))?;
                    changes += 1;
                    if changes > 256
                        || (p == self.port && sc & (CONNECTED | ENABLED) != CONNECTED | ENABLED)
                    {
                        return Err(Fault::Port);
                    }
                }
            }
        }
    }

    fn submit(&mut self, bus: &mut impl Bus, ptr: u64, dci: u8) -> Result<()> {
        bus.fence();
        let db = self.regs.db + if dci == 0 { 0 } else { 4 };
        bus.write(db, u32::from(dci))?;
        self.event(bus, ptr, dci)
    }

    fn command(&mut self, bus: &mut impl Bus, kind: u32) -> Result<()> {
        let (ptr, slot) = if kind == 9 {
            (0, 0)
        } else {
            (address(INPUT), 1)
        };
        let trb = Trb {
            ptr,
            status: 0,
            flags: (kind << 10) | (slot << 24),
        };
        let last = self.command.push(bus, trb);
        self.submit(bus, last, 0)
    }

    fn clear_input(&self, bus: &mut impl Bus) {
        for off in (INPUT..INPUT + 33 * self.regs.ctx).step_by(4) {
            bus.store(off, 0);
        }
    }

    fn slot(&self, bus: &mut impl Bus, speed: Speed, last: u8) {
        let base = INPUT + self.regs.ctx;
        bus.store(base, (u32::from(last) << 27) | ((speed as u32) << 20));
        bus.store(base + 4, u32::from(self.port) << 16);
    }

    fn address_device(&mut self, bus: &mut impl Bus, speed: Speed) -> Result<()> {
        self.clear_input(bus);
        bus.store(INPUT + 4, 3);
        self.slot(bus, speed, 1);
        let ep = INPUT + 2 * self.regs.ctx;
        bus.store(ep + 4, (u32::from(speed.ep0()) << 16) | (4 << 3) | (3 << 1));
        pointer(bus, ep + 8, address(CONTROL) | 1);
        bus.store(ep + 16, 8);
        self.command(bus, 11)
    }

    fn configure(&mut self, bus: &mut impl Bus, speed: Speed, k: Keyboard) -> Result<()> {
        self.clear_input(bus);
        bus.store(INPUT + 4, 1 | (1 << k.dci));
        self.slot(bus, speed, k.dci);
        let ep = INPUT + (usize::from(k.dci) + 1) * self.regs.ctx;
        bus.store(ep, u32::from(k.interval) << 16);
        bus.store(
            ep + 4,
            (u32::from(k.max_packet) << 16) | (7 << 3) | (3 << 1),
        );
        pointer(bus, ep + 8, address(INTERRUPT) | 1);
        bus.store(ep + 16, (u32::from(k.max_packet) << 16) | 8);
        self.command(bus, 12)
    }

    /// Только GET_DESCRIPTOR (данные IN) и запросы без данных. Стадии
    /// Setup и Data завершаются до подтверждения TRB стадии Status.
    fn request(&mut self, bus: &mut impl Bus, setup: [u8; 8], out: &mut [u8]) -> Result<()> {
        if out.len() > CONFIG_MAX
            || usize::from(u16::from_le_bytes([setup[6], setup[7]])) != out.len()
        {
            return Err(Fault::Descriptor);
        }
        let read = !out.is_empty();
        let ty = if read { 3 << 16 } else { 0 };
        self.control.push(
            bus,
            Trb {
                ptr: u64::from_le_bytes(setup),
                status: 8,
                flags: (2 << 10) | IMMEDIATE | ty,
            },
        );
        if read {
            for word in 0..out.len().div_ceil(4) {
                bus.store(DATA + 4 * word, 0);
            }
            self.control.push(
                bus,
                Trb {
                    ptr: address(DATA),
                    status: out.len() as u32,
                    // ISP: короткий ответ должен прервать запрос даже
                    // при успешной завершающей стадии Status.
                    flags: (3 << 10) | IN | ISP,
                },
            );
        }
        let last = self.control.push(
            bus,
            Trb {
                ptr: 0,
                status: 0,
                flags: (4 << 10) | IOC | if read { 0 } else { IN },
            },
        );
        self.submit(bus, last, 1)?;
        for (i, chunk) in out.chunks_mut(4).enumerate() {
            let bytes = bus.load(DATA + 4 * i).to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }

    fn descriptor(&mut self, bus: &mut impl Bus, ty: u8, dst: &mut [u8]) -> Result<()> {
        let [lo, hi] = (dst.len() as u16).to_le_bytes();
        self.request(bus, [0x80, 6, 0, ty, 0, 0, lo, hi], dst)
    }

    pub fn initialize(&mut self, bus: &mut impl Bus) -> Result<Keyboard> {
        self.start(bus)?;
        let speed = self.open_port(bus)?;
        self.command(bus, 9)?;
        self.address_device(bus, speed)?;

        let mut first = [0; 8];
        self.descriptor(bus, 1, &mut first)?;
        let packet = speed.packet_size(&first).ok_or(Fault::Descriptor)?;
        if packet != speed.ep0() {
            self.clear_input(bus);
            bus.store(INPUT + 4, 2);
            bus.store(INPUT + 2 * self.regs.ctx + 4, u32::from(packet) << 16);
            self.command(bus, 13)?;
        }

        let mut buf = [0; CONFIG_MAX];
        self.descriptor(bus, 2, &mut buf[..9])?;
        let n = config_size(&buf[..9]).ok_or(Fault::Descriptor)?;
        self.descriptor(bus, 2, &mut buf[..n])?;
        let k = boot_keyboard(&buf[..n], speed).ok_or(Fault::Descriptor)?;
        self.configure(bus, speed, k)?;
        self.request(bus, [0, 9, k.configuration, 0, 0, 0, 0, 0], &mut [])?;
        // HID SET_PROTOCOL(Boot) и SET_IDLE(0). Массив приходит по изменению.
        self.request(bus, [0x21, 11, 0, 0, k.interface, 0, 0, 0], &mut [])?;
        self.request(bus, [0x21, 10, 0, 0, k.interface, 0, 0, 0], &mut [])?;
        self.dci = k.dci;
        Ok(k)
    }

    /// На проверочном стенде после снятия окна отправить No Op
    /// Command. Адрес командного кольца и его границы остаются прежними.
    /// На завершение через снятое кольцо событий полагаться нельзя.
    #[cfg(debug_assertions)]
    pub fn check_dma(&mut self, bus: &mut impl Bus) -> Result<()> {
        self.command.push(
            bus,
            Trb {
                ptr: 0,
                status: 0,
                flags: 23 << 10,
            },
        );
        bus.fence();
        bus.write(self.regs.db, 0)?;
        let deadline = bus.now()?.saturating_add(TIMEOUT);
        loop {
            let left = deadline.saturating_sub(bus.now()?);
            if left == 0 {
                return Err(Fault::Timeout);
            }
            bus.wait(left)?;
        }
    }

    pub fn report(&mut self, bus: &mut impl Bus) -> Result<[u8; 8]> {
        if self.dci == 0 {
            return Err(Fault::Controller);
        }
        bus.store(REPORT, 0);
        bus.store(REPORT + 4, 0);
        let last = self.input.push(
            bus,
            Trb {
                ptr: address(REPORT),
                status: 8,
                flags: (1 << 10) | IOC,
            },
        );
        self.submit(bus, last, self.dci)?;
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&bus.load(REPORT).to_le_bytes());
        bytes[4..].copy_from_slice(&bus.load(REPORT + 4).to_le_bytes());
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests;
