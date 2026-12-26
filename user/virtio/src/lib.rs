// SPDX-License-Identifier: Apache-2.0
//! Транспорт virtio 1.x MMIO для одиночных команд и потока событий ввода.
//! Раздельные кольца и буферы в отображении драйвера (64 КиБ). Каждая область
//! лежит в пределах одной страницы при любой грануле. Физические адреса получаем
//! по отдельности. См. VIRTIO 1.3, §§ 2.7, 3.1, 4.2 и ADR 041.

#![no_std]

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use aid_abi::{Error, channel, obj, port, sys, vm};
use aid_driver::dma::{Cpu, Exchange, Submitted};
use aid_driver::events::{Event, Reactor};
use aid_driver::registers::{Mmio, Read, Readable, Register, Writable, Write};
use aid_sys::{call1, exit, failed_with, new_handle, ok, start_info, syscall, syscall8, write};
use aid_virtq::input;
use aid_virtq::transfer::{N, PAGE, Transfer};

mod registers;
use registers as reg;

const QUEUES: usize = 2;
const _: () = assert!(input::N * 16 <= PAGE && input::N * input::BYTES <= PAGE);
const QUEUE_BYTES: usize = 5 * PAGE;
const _: () = assert!(QUEUES * QUEUE_BYTES <= vm::ALIGN as usize);
const DESC: usize = 0;
const AVAIL: usize = PAGE;
const USED: usize = 2 * PAGE;
const INPUT: usize = 3 * PAGE;
const OUTPUT: usize = 4 * PAGE;

const KEY_IRQ: u64 = 1;
const KEY_CLIENT: u64 = 2;
const KEY_CONTROL: u64 = 3;
const ACK: u64 = 1;
const DRIVER: u64 = 2;
const DRIVER_OK: u64 = 4;
const FEATURES_OK: u64 = 8;
const FAILED: u64 = 128;
const NEEDS_RESET: u64 = 64;
/// Состояния, при которых нельзя объявлять готовность.
pub const STATUS_ERROR: u64 = NEEDS_RESET | FAILED;
const EXIT_CORRUPT: u64 = 95;

static MMIO: AtomicU64 = AtomicU64::new(0);
static CONTROL: AtomicU64 = AtomicU64::new(0);

fn send(end: u64, buf: &[u8]) -> bool {
    ok(syscall8(
        sys::CHANNEL_WRITE,
        [end, buf.as_ptr() as u64, buf.len() as u64, 0, 0, 0, 0, 0],
    ))
}

fn barrier() {
    // SAFETY: только упорядочивание доступа ЦП и устройства к памяти очереди.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) }
}

/// Сначала установить обработчик аварийного сброса для полученных прав.
/// Драйверы однопоточные, устройство остаётся за процессом до выхода.
pub fn register_reset(mmio: u64, ctl: u64) {
    CONTROL.store(ctl, Ordering::Relaxed);
    MMIO.store(mmio, Ordering::Relaxed);
}

/// Нулевой результат чтения подтверждает сброс только при успешном вызове
/// MMIO_READ. После него барьер упорядочивает повторное использование памяти.
pub fn reset(mmio: u64) -> bool {
    let bus = Mmio(mmio);
    if reg::STATUS.write(&bus, 0).is_err() {
        return false;
    }
    for i in 0..100_000 {
        let Ok(value) = reg::STATUS.read(&bus) else {
            return false;
        };
        if value == 0 {
            barrier();
            return true;
        }
        if i % 64 == 63 {
            call1(sys::THREAD_YIELD, 0);
        }
    }
    false
}

fn stop(code: u64) -> ! {
    let mmio = MMIO.load(Ordering::Relaxed);
    if mmio == 0 {
        exit(101);
    }
    if reset(mmio) {
        exit(code);
    }
    park()
}

fn park() -> ! {
    // Сброс не подтверждён. Пока устройство может писать в память, удерживаем
    // процесс и сообщаем об этом супервизору. Так же поступаем при панике.
    send(CONTROL.load(Ordering::Relaxed), b"reset-failed");
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    loop {
        if n == 0 {
            call1(sys::THREAD_YIELD, 0);
        } else {
            call1(sys::NOTIFY_WAIT, n);
        }
    }
}

pub fn abort() -> ! {
    stop(EXIT_CORRUPT)
}

/// Виртуальные адреса не зависят от данных устройства. Типы полей колец
/// задают выравнивание. К памяти очередей могут добавляться закреплённые
/// страницы данных (например, поверхность virtio-gpu).
struct Memory {
    base: usize,
    len: usize,
}

impl Memory {
    fn address(&self, off: usize, len: usize, align: usize) -> usize {
        assert!(off.is_multiple_of(align) && off <= self.len && len <= self.len - off);
        self.base + off
    }

    fn put16(&self, off: usize, value: u16) {
        let p = self.address(off, 2, 2);
        // SAFETY: отображение из run, размер и выравнивание проверены.
        unsafe { (p as *mut u16).write_volatile(value) }
    }

    fn read16(&self, off: usize) -> u16 {
        let p = self.address(off, 2, 2);
        // SAFETY: то же отображение, новое значение от устройства читается один раз.
        unsafe { (p as *const u16).read_volatile() }
    }

    fn read32(&self, off: usize) -> u32 {
        let p = self.address(off, 4, 4);
        // SAFETY: то же отображение и проверка выравнивания.
        unsafe { (p as *const u32).read_volatile() }
    }

    fn put(&self, off: usize, data: &[u8]) {
        let p = self.address(off, data.len(), 1);
        // SAFETY: входной буфер вне отображения очереди. Принадлежит ЦП до публикации.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), p as *mut u8, data.len()) }
    }

    fn copy_out(&self, off: usize, data: &mut [u8]) {
        let p = self.address(off, data.len(), 1);
        for (i, dst) in data.iter_mut().enumerate() {
            // SAFETY: байт в проверенном отображении. Память меняет устройство.
            *dst = unsafe { ((p + i) as *const u8).read_volatile() };
        }
    }
}

/// Локальные смещения доступны только на стороне процессора.
struct Pages {
    input: usize,
    output: usize,
}
#[derive(Default)]
enum Buffers {
    #[default]
    Detached,
    Cpu(Exchange<Pages, Cpu>),
    Device(Exchange<Pages, Submitted>),
    // У eventq несколько независимых дескрипторов. Их ведёт input::Events.
    Events(u64),
}

#[derive(Default)]
struct Queue {
    transfer: Transfer,
    buffers: Buffers,
}

pub struct Device {
    mmio: u64,
    dma: u64,
    mo: u64,
    irq: u64,
    events: Reactor<aid_sys::Ring>,
    first_irq: core::cell::Cell<bool>,
    first_recheck: core::cell::Cell<bool>,
    client: u64,
    log: u64,
    mem: Memory,
    queues: [Queue; QUEUES],
    count: usize,
    features: u64,
    input: bool,
}

impl Device {
    pub fn log(&self, message: &str) {
        write(self.log, message);
    }

    pub fn fail(&self, message: &str) -> ! {
        self.log(message);
        abort()
    }

    fn r32(&self, reg: Register<u32, impl Readable>) -> u64 {
        reg.read(&Mmio(self.mmio))
            .unwrap_or_else(|_| self.fail("virtio — ошибка чтения регистра"))
            .into()
    }

    fn w32(&self, reg: Register<u32, impl Writable>, v: u64) {
        let value =
            u32::try_from(v).unwrap_or_else(|_| self.fail("virtio — значение шире регистра"));
        if reg.write(&Mmio(self.mmio), value).is_err() {
            self.fail("virtio — ошибка записи регистра");
        }
    }

    fn dma_address(&self, offset: usize) -> u64 {
        let [st, a, _, _] = syscall(sys::DMA_ADDR, [self.dma, self.mo, offset as u64, self.mmio]);
        if st != 0 || a == 0 {
            self.fail("virtio — DMA недоступен");
        }
        a
    }

    /// Закрепить следующие 4 КиБ за областью очередей. DMA_ADDR проверяет
    /// границы объекта. Его размер кратен 64 КиБ, а шаг — наименьшая гранула.
    pub fn add_backing_page(&mut self) -> u64 {
        let pa = self.dma_address(self.mem.len);
        self.mem.len = self.mem.len.checked_add(PAGE).expect("размер объекта");
        pa
    }

    pub fn backing_write(&self, offset: usize, bytes: &[u8]) {
        let off = (vm::ALIGN as usize)
            .checked_add(offset)
            .expect("смещение буфера");
        self.mem.put(off, bytes);
    }

    fn init(&mut self, id: u64, allowed: u64) {
        if self.r32(reg::MAGIC) != 0x7472_6976
            || self.r32(reg::VERSION) != 2
            || self.r32(reg::DEVICE_ID) != id
        {
            self.fail("virtio — другой тип устройства или версия");
        }
        if !reset(self.mmio) {
            self.fail("virtio — не подтверждён начальный сброс");
        }
        self.w32(reg::STATUS, ACK);
        self.w32(reg::STATUS, ACK | DRIVER);
        self.w32(reg::DEVICE_SELECT, 1);
        if self.r32(reg::DEVICE_FEATURES) & 1 == 0 {
            self.fail("virtio — нет VERSION_1");
        }
        self.w32(reg::DEVICE_SELECT, 0);
        self.features = self.r32(reg::DEVICE_FEATURES) & allowed;
        self.w32(reg::DRIVER_SELECT, 0);
        self.w32(reg::DRIVER_FEATURES, self.features);
        self.w32(reg::DRIVER_SELECT, 1);
        self.w32(reg::DRIVER_FEATURES, 1);
        self.w32(reg::STATUS, ACK | DRIVER | FEATURES_OK);
        if self.r32(reg::STATUS) & (FEATURES_OK | NEEDS_RESET | FAILED) != FEATURES_OK {
            self.fail("virtio — устройство не приняло функции");
        }
        for q in 0..self.count {
            self.w32(reg::SELECT, q as u64);
            let size = if self.input && q == 0 { input::N } else { N };
            if self.r32(reg::READY) != 0 || self.r32(reg::MAX) < size as u64 {
                self.fail("virtio — очередь недоступна");
            }
            self.w32(reg::SIZE, size as u64);
            let addr = |off| self.dma_address(q * QUEUE_BYTES + off);
            for ((low, high), off) in [(reg::DESC, DESC), (reg::AVAIL, AVAIL), (reg::USED, USED)] {
                let a = addr(off);
                self.w32(low, a & 0xffff_ffff);
                self.w32(high, a >> 32);
            }
            let (input, output) = (addr(INPUT), addr(OUTPUT));
            self.queues[q].buffers = if self.input && q == 0 {
                Buffers::Events(output)
            } else {
                let pages = Pages {
                    input: q * QUEUE_BYTES + INPUT,
                    output: q * QUEUE_BYTES + OUTPUT,
                };
                Buffers::Cpu(
                    Exchange::new(pages, input, output, PAGE)
                        .unwrap_or_else(|_| self.fail("virtio — окна DMA пересекаются")),
                )
            };
            self.w32(reg::READY, 1);
        }
        barrier();
        self.w32(reg::STATUS, ACK | DRIVER | FEATURES_OK | DRIVER_OK);
        if self.r32(reg::STATUS) & (DRIVER_OK | NEEDS_RESET | FAILED) != DRIVER_OK {
            self.fail("virtio — устройство не готово");
        }
    }

    pub fn features(&self) -> u64 {
        self.features
    }

    /// Поля конфигурации шириной в байт, например MAC. Согласованность
    /// чтения нескольких полей — по ConfigGeneration (VIRTIO §4.2.2).
    pub fn config(&self, bytes: &mut [u8]) {
        assert!(bytes.len() <= 256);
        for _ in 0..64 {
            let generation = self.r32(reg::CONFIG_GENERATION);
            for (i, dst) in bytes.iter_mut().enumerate() {
                let r = Register::<u8, Read>::at(0x100 + i as u32);
                *dst = r
                    .read(&Mmio(self.mmio))
                    .unwrap_or_else(|_| self.fail("virtio — не удалось прочитать конфигурацию"));
            }
            if self.r32(reg::CONFIG_GENERATION) == generation {
                return;
            }
        }
        self.fail("virtio — конфигурация непрерывно меняется")
    }

    /// Выбор записи virtio-input. Оба селектора пишутся даже для нулевого
    /// значения. Чтение всей записи защищено ConfigGeneration.
    pub fn input_config(&self, select: u8, subsel: u8, dst: &mut [u8]) {
        for (off, v) in [(0x100, select), (0x101, subsel)] {
            if Register::<u8, Write>::at(off)
                .write(&Mmio(self.mmio), v)
                .is_err()
            {
                self.fail("virtio-input — ошибка выбора конфигурации");
            }
        }
        self.config(dst);
    }

    fn replenish(&self, events: &mut input::Events) {
        let mut tail = None;
        while let Some((id, slot, index)) = events.offer() {
            let at = u64::from(id) * input::BYTES as u64;
            let Buffers::Events(base) = &self.queues[0].buffers else {
                self.fail("virtio-input — отсутствует eventq");
            };
            self.descriptor(0, id, base + at, input::BYTES, 2, 0);
            self.mem.put16(AVAIL + 4 + 2 * slot, id);
            tail = Some(index);
        }
        if let Some(index) = tail {
            barrier();
            self.mem.put16(AVAIL + 2, index);
            barrier();
            self.w32(reg::NOTIFY, 0);
        }
    }

    /// Очередь 1 только читает восемь байт EV_LED. QEMU указывает
    /// длину прочитанного события. Проверка обычных команд по размеру
    /// буфера для записи устройства сохраняется без исключений.
    fn update_leds(&mut self, leds: &mut input::Indicators, desired: u8) -> bool {
        let mut completed = false;
        if let Some((id, len)) = self.used(1) {
            if !matches!(len, 0 | 8) || !leds.pending() {
                self.fail("virtio-input — неверное завершение statusq");
            }
            self.receive_buffers(1, id, 0, &mut []);
            if !leds.complete(len) {
                self.fail("virtio-input — повтор statusq");
            }
            completed = true;
        }
        if let Some(raw) = leds.offer(desired) {
            self.submit(1, &raw, 0);
        }
        completed
    }

    /// Прерывания, закрытие каналов и снятие обратного давления ждём
    /// на одном порту. События остаются в порядке used. Все номера группы
    /// проверены до её передачи клиенту и повторной выдачи дескрипторов.
    pub fn input_loop(
        &mut self,
        supported: u8,
        mut encode: impl FnMut(&[u8; input::BYTES], &mut [u8]) -> (Option<usize>, u8),
    ) -> ! {
        assert!(self.input && self.count == 2);
        let mut events = input::Events::default();
        let mut leds = input::Indicators::new(supported);
        let mut desired = 0;
        self.replenish(&mut events);
        self.ready();
        let mut batch = [[0; input::BYTES]; input::N];
        let mut watch = aid_virtq::watch::Watch::default();
        loop {
            self.drain_ready();
            let pending = leds.pending();
            let advanced = self.update_leds(&mut leds, desired);
            if !watch.progress(pending, advanced) {
                self.fail("virtio-input — очередь statusq не продвигается");
            }
            let Ok(n) = events.count(self.mem.read16(USED + 2)) else {
                self.fail("virtio-input — неверный индекс used")
            };
            if n == 0 {
                // Только выданная команда светодиода имеет срок.
                // Ожидание ввода с пустой statusq не заводит таймер.
                let timeout = aid_virtq::watch::Watch::timeout(leds.pending());
                match self.events.wait(timeout) {
                    Err(Error::TimedOut) if timeout != 0 => {
                        self.clear_cause();
                    }
                    event => self.event(event),
                }
                continue;
            }
            barrier();
            for buf in &mut batch[..n] {
                let pos = USED + 4 + 8 * events.slot();
                let Some(slot) = events.take(self.mem.read32(pos), self.mem.read32(pos + 4)) else {
                    self.fail("virtio-input — неверный дескриптор события")
                };
                self.mem.copy_out(OUTPUT + slot * input::BYTES, buf);
            }
            self.replenish(&mut events);
            for packet in &batch[..n] {
                let mut out = [0; 32];
                let (encoded, next) = encode(packet, &mut out);
                if next != desired {
                    desired = next;
                    if self.update_leds(&mut leds, desired) {
                        watch = aid_virtq::watch::Watch::default();
                    }
                }
                if let Some(len) = encoded {
                    assert!(len <= out.len());
                    loop {
                        let r = syscall8(
                            sys::CHANNEL_WRITE,
                            [self.client, out.as_ptr() as u64, len as u64, 0, 0, 0, 0, 0],
                        );
                        if ok(r) {
                            break;
                        }
                        if !failed_with(r, Error::WouldBlock) {
                            stop(0);
                        }
                        self.wait(0);
                    }
                }
            }
        }
    }

    /// Объявить готовность после настройки специфических для устройства функций.
    pub fn ready(&self) {
        if !send(CONTROL.load(Ordering::Relaxed), b"ready") {
            stop(0);
        }
    }

    fn wait(&self, timeout_ns: u64) {
        self.event(self.events.wait(timeout_ns));
    }

    /// used может быть готов ещё до первого ожидания. Тогда пакет
    /// порта всё равно нужно забрать и подтвердить до следующего обмена.
    /// Ограничиваем один проход ёмкостью CQ даже при потоке событий.
    fn drain_ready(&self) {
        for _ in 0..2 * aid_driver::ENTRIES {
            match self.events.try_next() {
                Ok(None) => break,
                Ok(Some(e)) => self.event(Ok(e)),
                Err(e) => self.event(Err(e)),
            }
        }
    }

    /// Причина на устройстве может остаться даже при отсутствии нового
    /// фронта. Снимаем её до проверки used, чтобы следующий возврат мог
    /// снова поднять линию. Подтверждение в GIC — только по пакету порта.
    fn clear_cause(&self) -> u64 {
        let isr = self.r32(reg::IRQ_STATUS);
        if isr != 0 {
            self.w32(reg::IRQ_ACK, isr);
            barrier();
        }
        if self.r32(reg::STATUS) & (NEEDS_RESET | FAILED) != 0 {
            self.fail("virtio — устройство запросило сброс");
        }
        isr
    }

    fn event(&self, event: Result<Event, Error>) {
        let (key, info) = match event {
            Ok(Event::Port { key, info }) => (key, info),
            Ok(Event::Signal(_)) => self.fail("virtio — неожиданный сигнал в кольце"),
            Err(Error::TimedOut) => self.fail("virtio — истёк срок ожидания завершения"),
            Err(Error::BadState) => self.fail("virtio — нарушена подписка MULTISHOT порта"),
            Err(Error::NoResources) => self.fail("virtio — переполнена очередь завершений"),
            Err(_) => self.fail("virtio — ожидание события в кольце прервано"),
        };
        if key == KEY_IRQ {
            let isr = self.clear_cause();
            if !ok(call1(sys::IRQ_ACK, self.irq)) {
                self.fail("virtio — ошибка после прерывания");
            }
            if isr != 0 && self.first_irq.replace(false) {
                self.log("@driver-irq ring=1 ack=1");
            }
        } else if key == KEY_CONTROL && port::signals(info) & port::READABLE != 0 {
            #[cfg(debug_assertions)]
            {
                let mut m = aid_sys::message::Message::new();
                if m.read(CONTROL.load(Ordering::Relaxed), false).is_ok()
                    && m.data() == b"reset-stall"
                    && m.caps().is_empty()
                {
                    park();
                }
            }
            self.fail("virtio — неизвестная команда супервизора");
        } else if port::signals(info) & port::PEER_CLOSED != 0 {
            stop(0);
        }
    }

    /// Заявки без capabilities. Пока очередной заявки нет, поток ждёт на порту.
    pub fn receive(&self, data: &mut [u8]) -> usize {
        self.drain_ready();
        loop {
            let r = syscall8(
                sys::CHANNEL_READ,
                [
                    self.client,
                    data.as_mut_ptr() as u64,
                    data.len() as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            );
            if ok(r) {
                return r[1] as usize;
            }
            if !failed_with(r, Error::WouldBlock) {
                stop(0);
            }
            self.wait(0);
        }
    }

    pub fn reply(&self, data: &[u8]) {
        if !send(self.client, data) {
            stop(0);
        }
    }

    fn descriptor(&self, q: usize, id: u16, pa: u64, len: usize, flags: u16, next: u16) {
        let off = q * QUEUE_BYTES + DESC + 16 * usize::from(id);
        self.mem.put(off, &pa.to_le_bytes());
        self.mem.put(off + 8, &(len as u32).to_le_bytes());
        self.mem.put16(off + 12, flags);
        self.mem.put16(off + 14, next);
    }

    /// Опубликовать цепочку. Сначала буфер для чтения устройством (если есть),
    /// затем буфер для записи. Оба адреса — из DMA_ADDR, без предположения о смежности.
    pub fn submit(&mut self, q: usize, input: &[u8], capacity: usize) {
        assert!(q < self.count);
        self.drain_ready();
        let Some(offer) = self.queues[q].transfer.issue(input.len(), capacity) else {
            self.fail("virtio — неверный размер или очередь занята");
        };
        let base = q * QUEUE_BYTES;
        let Buffers::Cpu(mut ready) = core::mem::take(&mut self.queues[q].buffers) else {
            self.fail("virtio — буфер ещё принадлежит устройству");
        };
        if !input.is_empty() {
            self.mem.put(ready.buffer().input, input);
        }
        let active = ready
            .submit(offer.head, input.len(), capacity)
            .unwrap_or_else(|_| self.fail("virtio — размер вне окна DMA"));
        if let Some((pa, len)) = active.input() {
            self.descriptor(
                q,
                offer.head,
                pa,
                len,
                u16::from(offer.next.is_some()),
                offer.next.unwrap_or(0),
            );
        }
        if let Some((pa, len)) = active.output() {
            self.descriptor(q, offer.next.unwrap_or(offer.head), pa, len, 2, 0);
        }
        self.queues[q].buffers = Buffers::Device(active);
        self.mem
            .put16(base + AVAIL + 4 + 2 * usize::from(offer.slot), offer.head);
        barrier();
        self.mem.put16(base + AVAIL + 2, offer.index);
        barrier();
        self.w32(reg::NOTIFY, q as u64);
    }

    /// Срок ограничивает молчащее устройство. Число пробуждений ограничивает
    /// непрерывный поток посторонних событий при зависшей очереди.
    pub fn complete(&mut self, q: usize, output: &mut [u8]) -> usize {
        // Состояние DMA определяет used, прерывание только будит.
        // При слиянии уведомлений нельзя спать до самого конца срока
        // с уже возвращённым устройством буфером. Суммарный предел
        // ожидания в тишине остаётся 2 с, проходов не больше 64.
        use aid_virtq::watch::{INTERVAL_NS, STEPS};
        for _ in 0..STEPS {
            if let Some(n) = self.try_complete(q, output) {
                return n;
            }
            let event = self.events.wait(INTERVAL_NS);
            if event == Err(Error::TimedOut) {
                self.drain_ready();
                self.clear_cause();
                if let Some((id, len)) = self.used(q) {
                    // Сначала обычная сверка номера, длины и владельца
                    // дескриптора. Пакеты IRQ подтверждаются только в event.
                    let n = self.receive_buffers(q, id, len, output);
                    if self.first_recheck.replace(false) {
                        self.log("@driver-recheck used=1 interval_ns=31250000");
                    }
                    return n;
                }
                continue;
            }
            self.event(event);
        }
        self.try_complete(q, output)
            .unwrap_or_else(|| self.fail("virtio — очередь не продвигается"))
    }

    /// Чтение записи used после проверки индекса и барьера DMA.
    fn used(&self, q: usize) -> Option<(u32, u32)> {
        assert!(q < self.count);
        let base = q * QUEUE_BYTES;
        let idx = self.mem.read16(base + USED + 2);
        let t = &self.queues[q].transfer;
        match t.ready(idx) {
            Ok(false) => return None,
            Err(_) => self.fail("virtio — неверный индекс used"),
            Ok(true) => {}
        }
        barrier();
        let off = base + USED + 4 + 8 * usize::from(t.slot());
        Some((self.mem.read32(off), self.mem.read32(off + 4)))
    }

    /// Проверить готовность без ожидания. На очереди приёма сети отсутствие
    /// завершения означает, что устройство пока не получило кадр.
    pub fn try_complete(&mut self, q: usize, output: &mut [u8]) -> Option<usize> {
        let (id, written) = self.used(q)?;
        Some(self.receive_buffers(q, id, written, output))
    }

    fn receive_buffers(&mut self, q: usize, id: u32, written: u32, output: &mut [u8]) -> usize {
        if self.queues[q].transfer.complete(id, written).is_none() {
            self.fail("virtio — неверные номер или длина завершения");
        }
        let Buffers::Device(active) = core::mem::take(&mut self.queues[q].buffers) else {
            self.fail("virtio — нет выданного буфера");
        };
        let returned = active
            .complete(id, written)
            .unwrap_or_else(|_| self.fail("virtio — неверное завершение DMA"));
        let (pages, n) = returned.receipt();
        let dst = output
            .get_mut(..n)
            .unwrap_or_else(|| self.fail("virtio — недостаточно места для ответа"));
        self.mem.copy_out(pages.output, dst);
        self.queues[q].buffers = Buffers::Cpu(returned.recycle());
        n
    }
}

/// Драйвер получает управляющий канал и журнал, затем пять прав
/// транспорта и шестое на отдельное кольцо событий. Привязка
/// прерывания предшествует DRIVER_OK.
///
/// # Safety
/// start — адрес StartInfo из x0 при запуске. Супервизор отображает новый
/// незанятый объект целиком по vm::MAP_BASE с правами чтения и записи.
/// Первые vm::ALIGN байтов отведены очередям, далее могут следовать данные.
/// Отдельный объект кольца по EVENT_BASE доступен только на этом
/// потоке драйвера. Оба отображения существуют до выхода программы.
pub unsafe fn run(
    start: *const u8,
    id: u64,
    allowed: u64,
    count: usize,
    serve: fn(&mut Device) -> !,
) -> ! {
    // SAFETY: контракт точки входа драйвера.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(ctl)) = (info.find(obj::LOG), info.find(obj::CHANNEL)) else {
        exit(91)
    };
    let ctl = u64::from(ctl);
    let mut cfg = [0; 8];
    let mut caps = [0u32; 6];
    let result = syscall8(
        sys::CHANNEL_READ,
        [
            ctl,
            cfg.as_mut_ptr() as u64,
            8,
            caps.as_mut_ptr() as u64,
            6,
            channel::WAIT,
            0,
            0,
        ],
    );
    if !ok(result)
        || result[1] != 8
        || result[2] != 6
        || u64::from_le_bytes(cfg) != vm::MAP_BASE
        || !(1..=QUEUES).contains(&count)
    {
        exit(92)
    }
    let [mmio, irq, dma, mo, client, event_memory] = caps.map(u64::from);
    register_reset(mmio, ctl);
    let [status, kind, rights, _] = call1(sys::HANDLE_INSPECT, event_memory);
    if status != 0
        || kind != u64::from(obj::MEMOBJ)
        || rights & u64::from(aid_abi::rights::MAP) != 0
    {
        abort();
    }
    let ring = new_handle(syscall(
        sys::RING_CREATE,
        [event_memory, u64::from(aid_driver::ENTRIES), 0, 0],
    ));
    if ring == 0 || !ok(call1(sys::HANDLE_CLOSE, event_memory)) {
        abort();
    }
    // SAFETY: отдельный объект создан и отображён супервизором, его
    // первая страница закреплена RING_CREATE. Её единственная обёртка
    // переходит владельцу очереди. Этому устройству адрес не выдаётся.
    let queue =
        unsafe { aid_sys::Ring::new(ring, aid_driver::EVENT_BASE as *mut u8, aid_driver::ENTRIES) };
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    for (h, key) in [(irq, KEY_IRQ), (client, KEY_CLIENT), (ctl, KEY_CONTROL)] {
        if !ok(syscall(sys::PORT_BIND, [port, h, key, 0])) {
            abort();
        }
    }
    let events = Reactor::new(queue, port, None).unwrap_or_else(|_| abort());
    let mut dev = Device {
        mmio,
        dma,
        mo,
        irq,
        events,
        first_irq: core::cell::Cell::new(true),
        first_recheck: core::cell::Cell::new(true),
        client,
        log: log.into(),
        count,
        features: 0,
        input: id == input::ID,
        mem: Memory {
            base: vm::MAP_BASE as usize,
            len: vm::ALIGN as usize,
        },
        queues: core::array::from_fn(|_| Queue::default()),
    };
    dev.init(id, allowed);
    serve(&mut dev)
}
