// SPDX-License-Identifier: Apache-2.0
//! Э5, ADR 070. Клавиатура HID Boot через xHCI. Адреса для DMA
//! находятся внутри одного окна в изолированном домене контроллера.
#![no_std]
#![no_main]

use aid_abi::{Error, channel, obj, port, sys, term::device::FromDriver, vm};
use aid_sys::{call1, exit, failed_with, new_handle, ok, start_info, syscall, syscall8, write};
use aid_term::keyboard::{Keyboard, Press};
use aid_usb::{
    hid::Keys,
    xhci::{self, Bus, Controller, Fault, Result},
};
use core::arch::asm;

const IRQ: u64 = 1;
const CLIENT: u64 = 2;
const CONTROL: u64 = 3;
const DMA: u64 = 4;
const _: () = assert!(vm::ALIGN as usize == xhci::SIZE);

struct Host {
    #[cfg(debug_assertions)]
    control: u64,
    #[cfg(debug_assertions)]
    domain: u64,
    mmio: u64,
    irq: u64,
    clock: u64,
    port: u64,
    client: u64,
    closed: bool,
    irq_log: Option<u64>,
}

impl Host {
    /// Окно отображено супервизором до передачи устройства и до конца
    /// работы этого процесса. Смещение — только от локального счётчика.
    fn word(off: usize) -> *mut u32 {
        assert!(off.is_multiple_of(4) && off <= xhci::SIZE - 4);
        (vm::MAP_BASE as usize + off) as *mut u32
    }

    fn send(&mut self, to: u64, data: &[u8]) -> Result<()> {
        loop {
            let r = syscall8(
                sys::CHANNEL_WRITE,
                [to, data.as_ptr() as u64, data.len() as u64, 0, 0, 0, 0, 0],
            );
            if ok(r) {
                return Ok(());
            }
            if failed_with(r, Error::PeerClosed) {
                return Err(Fault::PeerClosed);
            }
            if !failed_with(r, Error::WouldBlock) {
                return Err(Fault::System);
            }
            self.wait(0)?;
        }
    }

    fn key(&mut self, press: Press) -> Result<()> {
        let msg = match press {
            Press::Key(k) => FromDriver::Keys(k),
            Press::Break => FromDriver::Break,
        };
        let mut b = [0; 32];
        let n = msg.encode(&mut b).ok_or(Fault::System)?;
        self.send(self.client, &b[..n])
    }
}

impl Bus for Host {
    fn read(&self, reg: u32) -> Result<u32> {
        let [status, v, _, _] = syscall(sys::MMIO_READ, [self.mmio, u64::from(reg), 4, 0]);
        if status != 0 {
            return Err(Fault::Registers);
        }
        Ok(v as u32)
    }

    fn write(&mut self, reg: u32, value: u32) -> Result<()> {
        if ok(syscall(
            sys::MMIO_WRITE,
            [self.mmio, u64::from(reg), 4, u64::from(value)],
        )) {
            Ok(())
        } else {
            Err(Fault::Registers)
        }
    }

    fn load(&self, off: usize) -> u32 {
        // SAFETY: word проверяет размер и выравнивание внутри окна DMA.
        // Доступ только volatile, ссылок на память устройства нет.
        unsafe { core::ptr::read_volatile(Self::word(off)) }
    }

    fn store(&mut self, off: usize, value: u32) {
        // SAFETY: то же окно, что в load. Запись выровнена и не выходит за его край.
        unsafe { core::ptr::write_volatile(Self::word(off), value) }
    }

    fn fence(&self) {
        // SAFETY: только упорядочивание доступа ЦП и контроллера к памяти очередей.
        unsafe { asm!("dsb sy", options(nostack, preserves_flags)) }
    }

    fn now(&self) -> Result<u64> {
        let [st, t, _, _] = call1(sys::CLOCK_READ, self.clock);
        if st != 0 {
            return Err(Fault::System);
        }
        Ok(t)
    }

    fn wait(&mut self, ns: u64) -> Result<()> {
        if self.closed && ns == 0 {
            return Err(Fault::PeerClosed);
        }
        let r = syscall(sys::PORT_WAIT, [self.port, ns, 0, 0]);
        if failed_with(r, Error::TimedOut) {
            return Ok(());
        }
        if !ok(r) {
            return Err(Fault::System);
        }
        if r[1] == DMA && port::signals(r[2]) & port::DMA_FAULT != 0 {
            return Err(Fault::Dma);
        }
        #[cfg(debug_assertions)]
        if r[1] == CONTROL && port::signals(r[2]) & port::READABLE != 0 {
            let mut command = [0; 16];
            let read = syscall8(
                sys::CHANNEL_READ,
                [
                    self.control,
                    command.as_mut_ptr() as u64,
                    command.len() as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            );
            if matches!(read, [0, 9, 0, _])
                && &command[..9] == b"check-dma"
                && matches!(call1(sys::DMA_INFO, self.domain), [0, _, _, 0])
            {
                return Err(Fault::CheckDma);
            }
            return Err(Fault::System);
        }
        if r[1] == IRQ {
            // До первого пакета прерывания контроллер мог закончить
            // инициализацию опросом. Сверяем уже доставленное событие.
            if let Some(log) = self.irq_log.take() {
                let route = aid_sys::ipc_raw(sys::IRQ_VECTOR_INFO, self.irq, [0; 7]);
                if route.status == 0
                    && route.w[3] == aid_abi::irq::MSIX
                    && route.w[1] != 0
                    && route.w[1] == route.w[2]
                {
                    write(log, "@usb-irq mode=msix delivered=1");
                }
            }
            if !ok(call1(sys::IRQ_ACK, self.irq)) {
                return Err(Fault::System);
            }
        } else if port::signals(r[2]) & port::PEER_CLOSED != 0 {
            self.closed = true;
        }
        // После закрытия каналов ещё допустимо ждать сброса контроллера.
        if self.closed && ns == 0 {
            return Err(Fault::PeerClosed);
        }
        Ok(())
    }
}

fn serve(bus: &mut Host, hc: &mut Controller, log: u64, ctl: u64) -> Result<()> {
    hc.initialize(bus)?;
    let mut keys = Keys::default();
    let mut keyboard = Keyboard::default();
    write(log, "usbkbd: клавиатура HID Boot через xHCI и SMMU готова");
    bus.send(ctl, b"ready")?;
    loop {
        let data = hc.report(bus)?;
        let mut result = Ok(());
        keys.report(&data, |code, down| {
            if result.is_ok()
                && let Some(p) = keyboard.press(code, u32::from(down))
            {
                result = bus.key(p);
            }
        });
        result?;
    }
}

fn describe(e: Fault) -> &'static str {
    match e {
        Fault::Registers => "usbkbd: неподдерживаемые регистры xHCI",
        Fault::Timeout => "usbkbd: истёк срок операции xHCI",
        Fault::Controller => "usbkbd: контроллер остановлен",
        Fault::Port => "usbkbd: на корневом порту нет устройства USB 2.0",
        Fault::Event => "usbkbd: неверное событие xHCI",
        Fault::Completion(_) => "usbkbd: контроллер отклонил запрос",
        Fault::Descriptor => "usbkbd: нет интерфейса клавиатуры HID Boot",
        Fault::System => "usbkbd: ошибка канала, прерывания или часов",
        Fault::Dma => "usbkbd: отказ трансляции DMA",
        #[cfg(debug_assertions)]
        Fault::CheckDma => "usbkbd: проверка трансляции DMA",
        Fault::PeerClosed => "usbkbd: клиент отключился",
    }
}

/// # Safety
/// x0 — адрес стартового сообщения из ядра в стеке единственного потока.
/// До передачи конфигурации init отображает объект очередей по vm::MAP_BASE
/// и в домен контроллера по xhci::IOVA на всё время жизни процесса.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: контракт стартового сообщения ядра.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(ctl)) = (info.find(obj::LOG), info.find(obj::CHANNEL)) else {
        exit(91)
    };
    let (log, ctl) = (u64::from(log), u64::from(ctl));
    let mut cfg = [0; 8];
    let mut caps = [0u32; 5];
    let [st, n, k, _] = syscall8(
        sys::CHANNEL_READ,
        [
            ctl,
            cfg.as_mut_ptr() as u64,
            8,
            caps.as_mut_ptr() as u64,
            5,
            channel::WAIT,
            0,
            0,
        ],
    );
    if st != 0 || n != 8 || k != 5 || u64::from_le_bytes(cfg) != vm::MAP_BASE {
        exit(92);
    }
    let [mmio, irq, domain, clock, client] = caps.map(u64::from);
    let [0, _, size, _] = syscall(sys::MMIO_REGION, [mmio, 0, 0, 0]) else {
        exit(92)
    };
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    // Привязка предшествует снимку. Ранний отказ виден в DMA_INFO.
    // Драйвер не может менять карту и привязку супервизора.
    let watch = syscall(sys::SYSTEM_INFO, [0; 4])[2] & aid_abi::features::DMA_WATCH != 0;
    let [0, _, mask, _] = call1(sys::HANDLE_INSPECT, domain) else {
        exit(92)
    };
    if mask & u64::from(aid_abi::rights::MAP | aid_abi::rights::MANAGE) != 0
        || watch
            && !ok(syscall(
                sys::DMA_WATCH,
                [domain, port, DMA, aid_abi::dma::PORT],
            ))
        || !matches!(call1(sys::DMA_INFO, domain), [0, 0, _, 1])
    {
        exit(92);
    }
    for (h, key) in [(irq, IRQ), (client, CLIENT), (ctl, CONTROL)] {
        if !ok(syscall(sys::PORT_BIND, [port, h, key, 0])) {
            write(log, "usbkbd: не удалось привязать MSI и каналы к порту");
            exit(93);
        }
    }
    let mut bus = Host {
        #[cfg(debug_assertions)]
        control: ctl,
        #[cfg(debug_assertions)]
        domain,
        mmio,
        irq,
        clock,
        port,
        client,
        closed: false,
        irq_log: Some(log),
    };
    let mut hc = Controller::new(&bus, size).unwrap_or_else(|e| {
        write(log, describe(e));
        exit(94)
    });
    let outcome = serve(&mut bus, &mut hc, log, ctl);
    #[cfg(debug_assertions)]
    let outcome = if outcome == Err(Fault::CheckDma) {
        let result = hc.check_dma(&mut bus);
        if result == Err(Fault::Dma) && matches!(call1(sys::DMA_INFO,domain),[0,n,_,0] if n>0) {
            write(log, "@usb-watch fault=1");
            if aid_sys::message::send(ctl, b"dma-fault", &[]).is_err() {
                exit(95);
            }
            // В проверочном режиме родитель сверяет сигнал у обеих
            // сторон и завершает процесс. При его потере ждём ограниченно.
            aid_sys::sleep(clock, 5_000_000_000);
        }
        result
    } else {
        outcome
    };
    let reset = hc.reset(&mut bus).is_ok();
    if let Err(e) = outcome {
        write(log, describe(e));
    }
    if !reset {
        exit(101);
    }
    exit(if outcome == Err(Fault::PeerClosed) {
        0
    } else {
        95
    })
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // В отличие от доверенного DMA, отображения за SMMU принадлежат
    // домену. Супервизор отпустит свою ссылку после выхода драйвера.
    exit(101)
}
