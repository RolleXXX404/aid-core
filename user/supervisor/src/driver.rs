// SPDX-License-Identifier: Apache-2.0
//! Запуск драйверов и проверка завершения работы с очередями DMA.

use crate::{runtime::*, tty::*};
use aid_abi::{Error, rights, sys, vm};
use aid_sys::{call1, decimal, new_handle, ok, syscall, syscall8, write_parts};

/// Регистры virtio-mmio (virtio 1.x, раздел 4.2.2 спецификации).
pub const VIRTIO_MAGIC: u64 = 0x7472_6976;

pub const VIRTIO_CONSOLE: u64 = 3;

pub fn mmio_read(m: u64, off: u64) -> u64 {
    syscall(sys::MMIO_READ, [m, off, 4, 0])[1]
}

/// Предел таблицы устройств ядра (dev::MAX). В отчёте одного корня
/// может быть больше записей, чем мест в очереди канала.
pub const DEVICE_SLOTS: usize = 64;

pub struct PciRoot {
    pub mmio: u64,
    pub first: u64,
    pub last: u64,
}

/// Номера шин в разных сегментах могут совпадать. Выбираем каждый
/// PCI_HOST по индексу. PCI_ATTACH дописывает только конечные функции.
pub fn pci_hosts(devs: u64) -> impl Iterator<Item = u64> {
    (0..DEVICE_SLOTS as u64)
        .map_while(move |i| {
            let r = syscall(sys::DEVICE_INFO, [devs, i, 0, 0]);
            ok(r).then_some((i, r[1]))
        })
        .filter_map(|(i, kind)| (kind == aid_abi::device::PCI_HOST).then_some(i))
}

pub fn claim_pci_host(devs: u64, index: u64) -> Option<PciRoot> {
    let [0, mmio, irq, _] = syscall(sys::DEVICE_CLAIM, [devs, index, 0, 0]) else {
        return None;
    };
    close(irq);
    let [0, first, last, _] = syscall(sys::PCI_HOST_INFO, [mmio, aid_abi::pci::BUSES, 0, 0]) else {
        close(mmio);
        return None;
    };
    Some(PciRoot { mmio, first, last })
}

/// Один процесс pcid получает ровно один корень. Канал отчёта, срок
/// и границы свободных окон принадлежат только этому обходу.
/// Запрос отказа при первой регистрации посылается только в проверке ADR 041.
pub fn scan_pci(
    log: u64,
    clock: u64,
    pkg: u64,
    root: PciRoot,
    fault: bool,
    funcs: &mut [(u32, u32, u32); DEVICE_SLOTS],
) -> Option<usize> {
    use aid_abi::pci::ScanRecord;

    let PciRoot { mmio, first, last } = root;
    let [0, a, b, _] = call1(sys::CHANNEL_CREATE, 0) else {
        close(mmio);
        return None;
    };
    if fault && !ok(ch_write(a, b"attach-fault", &[])) {
        for h in [mmio, a, b] {
            close(h);
        }
        return None;
    }
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let [0, process, thread, _] = spawn(pkg, "pcid", &[child_log as u32, mmio as u32, b as u32], 0)
    else {
        for h in [child_log, mmio, a, b] {
            close(h);
        }
        return None;
    };
    let mut n = 0;
    let deadline = now(clock).saturating_add(DRIVER_READY_NS);
    // В проверке длинного отчёта на PCI0 начинаем читать только после
    // блокировки pcid. Срабатывание WRITABLE отдельно сверяет aidctl.
    let fill = fault && first == 0 && has_arg("aid.pci_test=queue");
    let ready = !fill || wait_blocked(clock, thread);
    let ended = loop {
        let mut buf = [0u8; ScanRecord::BYTES];
        let left = deadline.saturating_sub(now(clock));
        if left == 0 {
            break false;
        }
        let Got::Msg(len) = tt_recv(clock, a, &mut buf, &mut [], left) else {
            break false;
        };
        let (index, rid, ids) = match ScanRecord::parse(&buf[..len], first, last) {
            Some(ScanRecord::End(count)) => break count as usize == n,
            Some(ScanRecord::Function { index, rid, ids }) => (index, rid, ids),
            None => break false,
        };
        if index as usize >= DEVICE_SLOTS
            || funcs[..n].iter().any(|&(i, r, _)| i == index || r == rid)
        {
            break false;
        }
        let Some(slot) = funcs.get_mut(n) else {
            break false;
        };
        *slot = (index, rid, ids);
        n += 1;
    };
    close(a);
    if !ended {
        syscall(
            sys::PROCESS_TERMINATE,
            [process, aid_abi::exit::UNRESPONSIVE as u64, 0, 0],
        );
    }
    let code = process_code(clock, process, thread);
    close(thread);
    close(process);
    if !ready || !ended || code != Some(0) {
        return None;
    }
    let mut bus = [0u8; 20];
    let mut count = [0u8; 20];
    write_parts(
        log,
        &[
            "@pci-root bus=",
            decimal(first, &mut bus),
            " functions=",
            decimal(n as u64, &mut count),
        ],
    );
    Some(n)
}

/// Признак когерентного DMA устройства `i` (`DEVICE_INFO`, признаки; ADR 041).
pub fn dma_coherent(devs: u64, i: u64) -> bool {
    let [st, f, _, _] = syscall(sys::DEVICE_INFO, [devs, i, aid_abi::device::INFO_FLAGS, 0]);
    st == 0 && f & aid_abi::device::DMA_COHERENT != 0
}

/// Ссылка супервизора на домен и его собственный получатель событий.
/// Снятие при завершении драйвера исключает утечку наблюдателя и при
/// неудачном старте. Ключ включает поколение capability.
pub(crate) struct FaultRoute(u64);

impl FaultRoute {
    pub fn bind(port: u64, domain: u64) -> Result<Self, Error> {
        if domain == 0 {
            return Err(Error::InvalidHandle);
        }
        let route = Self(domain);
        if !ok(syscall(sys::PORT_BIND, [port, domain, route.key(), 0])) {
            return Err(Error::NoResources);
        }
        Ok(route)
    }

    pub const fn key(&self) -> u64 {
        crate::SVC_DMA | self.0
    }
    pub const fn domain(&self) -> u64 {
        self.0
    }
}

impl Drop for FaultRoute {
    fn drop(&mut self) {
        syscall(sys::PORT_BIND, [0, self.0, 0, 0]);
        close(self.0);
    }
}

/// Запущенный драйвер устройства.
pub struct Driver {
    pub(crate) watch: Option<FaultRoute>,
    pub process: u64,
    pub thread: u64,
    /// Управляющий канал и клиентский конец до передачи клиенту.
    pub control: u64,
    pub client: u64,
    pub memory: u64,
}

/// Срок готовности драйвера: инициализация устройства и очередей — миллисекунды, запас — на
/// медленную эмуляцию.
pub const DRIVER_READY_NS: u64 = 20_000_000_000;

/// Взять UART консоли (`device::UART_PL011`): регистры и прерывание.
pub fn claim_uart(devs: u64) -> Option<(u64, u64)> {
    for i in 0..64 {
        let [st, kind, _, _] = syscall(sys::DEVICE_INFO, [devs, i, 0, 0]);
        if st != 0 {
            break;
        }
        if kind != aid_abi::device::UART_PL011 {
            continue;
        }
        let [st, m, irq, domain] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
        if st == 0 {
            if domain != 0 {
                close(domain);
            }
            return Some((m, irq));
        }
    }
    None
}

/// Отпустить память очередей драйвера — только после подтверждённого сброса устройства (S1):
/// драйвер вышел с кодом 0 или 95 (сбросил до выхода) или следующий драйвер сказал `ready`.
/// Иначе устройство может писать в неё по физическим адресам (доверенный DMA, 12.5) —
/// память держится.
pub fn free_queues(memory: u64, reset: bool) {
    if reset && memory != 0 {
        close(memory);
    }
}

/// Драйвер вышел, подтвердив сброс устройства: код 0 (клиент ушёл) или 95 (нарушение протокола
/// или паника).
pub fn reset_exit(code: Option<i64>) -> bool {
    matches!(code, Some(0 | 95))
}

/// Управляющий канал после ready. Вызывающий сохраняет память в
/// отдельном пуле, в том числе пока процесс прекращает исполнение.
#[inline(never)]
pub(crate) fn stop_notice(d: &Driver) -> Option<&'static str> {
    let mut packet = aid_sys::message::Message::new();
    let reason = match packet.read(d.control, false) {
        Ok(()) if packet.caps().is_empty() && packet.data() == b"reset-failed" => "reset-failed",
        Err(Error::WouldBlock | Error::PeerClosed) => return None,
        _ => "protocol",
    };
    ok(syscall(
        sys::PROCESS_TERMINATE,
        [d.process, aid_abi::exit::KILLED as u64, 0, 0],
    ))
    .then_some(reason)
}

/// Ожидание с пределом. Если устройство не подтверждает сброс,
/// драйвер паркуется и ждёт окончания своего процесса супервизором.
fn shutdown(clock: u64, d: &Driver) -> (Option<i64>, Option<&'static str>) {
    let deadline = now(clock).saturating_add(5_000_000_000);
    let mut reason = None;
    while !crate::process_dead(d.process) {
        reason = stop_notice(d);
        if reason.is_some() {
            break;
        }
        if now(clock) >= deadline {
            syscall(
                sys::PROCESS_TERMINATE,
                [d.process, aid_abi::exit::UNRESPONSIVE as u64, 0, 0],
            );
            reason = Some("timeout");
            break;
        }
        sleep_ns(clock, 1_000_000);
    }
    (process_code(clock, d.process, d.thread), reason)
}

/// Прекратить работу клиента и дождаться подтверждения сброса устройства драйвером.
pub fn finish_driver(clock: u64, d: Driver) -> bool {
    close(d.client);
    let (status, reason) = shutdown(clock, &d);
    free_queues(d.memory, reset_exit(status));
    for h in [d.process, d.thread, d.control] {
        close(h);
    }
    status == Some(0) && reason.is_none()
}

/// Отладочная проверка без закрытия клиентского канала. После
/// принудительного снятия процесса вызывающий всё ещё держит память
/// очереди и вернёт её лишь после сброса того же транспорта.
#[cfg(debug_assertions)]
pub(crate) fn stalled_queue(clock: u64, d: Driver) -> Result<u64, Error> {
    let sent = ok(ch_write(d.control, b"reset-stall", &[]));
    if !sent {
        close(d.client);
    }
    let (status, reason) = shutdown(clock, &d);
    if sent {
        close(d.client);
    }
    for h in [d.process, d.thread, d.control] {
        close(h);
    }
    if !sent
        || reason != Some("reset-failed")
        || status != Some(aid_abi::exit::KILLED as i64)
        || !matches!(call1(sys::HANDLE_INSPECT,d.memory),[0,k,_,_] if k==u64::from(aid_abi::obj::MEMOBJ))
    {
        free_queues(d.memory, reset_exit(status));
        return Err(Error::BadState);
    }
    Ok(d.memory)
}

/// Взять устройство virtio-mmio с идентификатором `id`: регистры, прерывание и признак
/// когерентного DMA.
pub fn claim_virtio(devs: u64, id: u64) -> Option<(u64, u64, bool)> {
    claim_virtio_from(devs, id, &mut (0..64))
}

pub fn claim_virtio_from(
    devs: u64,
    id: u64,
    ids: &mut core::ops::Range<u64>,
) -> Option<(u64, u64, bool)> {
    // Только транспорты virtio-mmio (S8): функции PCI не берутся — их регистры читать вслепую
    // нельзя, а взятие отдало бы ещё и домен DMA, который здесь никому не нужен.
    for i in ids {
        let [st, kind, _, _] = syscall(sys::DEVICE_INFO, [devs, i, 0, 0]);
        if st != 0 {
            break;
        }
        if kind != aid_abi::device::VIRTIO_MMIO {
            continue;
        }
        let [st, m, irq, domain] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
        if st != 0 {
            continue;
        }
        if domain != 0 {
            close(domain);
        }
        if mmio_read(m, 0x00) == VIRTIO_MAGIC && mmio_read(m, 0x08) == id {
            return Some((m, irq, dma_coherent(devs, i)));
        }
        close(m);
        close(irq);
    }
    None
}

/// Драйверу нужны память очередей и DMA (virtio или xHCI); `uart` обходится регистрами и прерыванием.
pub fn needs_queues(name: &str) -> bool {
    name != "uart"
}

/// Запустить драйвер `name` для устройства `(mmio, irq)`: дать ему объект памяти под
/// очереди (если нужен — `needs_queues`), назначить супервизора обработчиком его исключений
/// (0 — без него), отправить конфигурацию и дождаться готовности.
pub fn start_driver(
    log: u64,
    clock: u64,
    dma: u64,
    pkg: u64,
    name: &str,
    dev: (u64, u64),
    supervisor: u64,
) -> Option<Driver> {
    start_driver_with(
        log,
        clock,
        DriverDma::Trusted(dma),
        pkg,
        name,
        dev,
        supervisor,
        &CHILD_QUOTA,
    )
}

pub enum DriverDma {
    Trusted(u64),
    /// Доверенный DMA, вторую ссылку на очередь держит init.
    Pinned(u64, u64),
    /// За SMMU очередь закреплена доменом. Право MAP остаётся у родителя.
    Domain(u64),
}

#[inline(never)]
fn ready(clock: u64, control: u64) -> bool {
    let mut packet = aid_sys::message::Message::new();
    let deadline = now(clock).saturating_add(DRIVER_READY_NS);
    loop {
        match packet.read(control, false) {
            Ok(()) => return packet.data() == b"ready" && packet.caps().is_empty(),
            Err(Error::WouldBlock) if now(clock) < deadline => sleep_ns(clock, 1_000_000),
            Err(_) => return false,
        }
    }
}

/// `start_driver` с квотами пула драйвера `quota`.
#[allow(clippy::too_many_arguments)]
pub fn start_driver_with(
    log: u64,
    clock: u64,
    dma: DriverDma,
    pkg: u64,
    name: &str,
    (mmio, irq): (u64, u64),
    supervisor: u64,
    quota: &[u32],
) -> Option<Driver> {
    let queues = needs_queues(name);
    let events = matches!(name, "vrng" | "vnet" | "vgpu" | "kbd");
    let size = if name == "vgpu" {
        vm::ALIGN + (aid_abi::display::BYTES as u64).next_multiple_of(vm::ALIGN)
    } else {
        vm::ALIGN
    };
    let memory = if let DriverDma::Pinned(_, mo) = dma {
        mo
    } else if queues {
        new_handle(memobj(size))
    } else {
        0
    };
    let [_, control, ctl_b, _] = call1(sys::CHANNEL_CREATE, 0);
    let [_, client, cli_b, _] = call1(sys::CHANNEL_CREATE, 0);
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let (r, driver_pool) = spawn_pooled(
        pkg,
        name,
        &[child_log as u32, ctl_b as u32],
        0,
        0,
        DAEMON_LIMIT,
        quota,
        0,
        0,
        events,
    );
    if !ok(r) {
        for h in [mmio, irq, memory, control, ctl_b, client, cli_b, child_log] {
            close(h);
        }
        return None;
    }
    let (process, thread) = (r[1], r[2]);
    let mut gifts = [mmio as u32, irq as u32, cli_b as u32, 0, 0, 0];
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let n = if queues {
        match dma {
            DriverDma::Trusted(h) | DriverDma::Pinned(h, _) => {
                gifts[2] = new_handle(dup(h, rights::MANAGE | rights::TRANSFER)) as u32;
                gifts[3] = new_handle(dup(
                    memory,
                    rights::MAP | rights::READ | rights::WRITE | rights::TRANSFER,
                )) as u32;
            }
            DriverDma::Domain(h) => {
                if ok(syscall8(
                    sys::DMA_MAP,
                    [h, memory, aid_usb::xhci::IOVA, 0, size, rw, 0, 0],
                )) {
                    let watch =
                        if syscall(sys::SYSTEM_INFO, [0; 4])[2] & aid_abi::features::DMA_WATCH != 0
                        {
                            rights::WAIT
                        } else {
                            0
                        };
                    gifts[2] =
                        new_handle(dup(h, rights::INSPECT | rights::TRANSFER | watch)) as u32;
                    gifts[3] = new_handle(dup(clock, rights::READ | rights::TRANSFER)) as u32;
                } else {
                    gifts[2] = 0;
                }
            }
        }
        gifts[4] = cli_b as u32;
        5
    } else {
        3
    };
    // Собственная память кольца оплачивается пулом драйвера. Только
    // родитель получает MAP. У драйвера достаточно прав для RING_CREATE,
    // но недостаточно для DMA_ADDR по этому объекту.
    let n = if events {
        let queue = new_handle(syscall(sys::MEMOBJ_CREATE, [driver_pool, vm::ALIGN, 0, 0]));
        close(driver_pool);
        if queue != 0 {
            if ok(aspace_map(
                process,
                queue,
                aid_driver::EVENT_BASE,
                0,
                vm::ALIGN,
                rw,
            )) {
                gifts[5] = new_handle(dup(
                    queue,
                    rights::READ | rights::WRITE | rights::MANAGE | rights::TRANSFER,
                )) as u32;
            }
            close(queue);
        }
        6
    } else {
        n
    };
    let gifts = &gifts[..n];
    if gifts.contains(&0)
        || (supervisor != 0 && !ok(syscall(sys::EXCEPTION_SET, [process, supervisor, 0, 0])))
        || (queues && !ok(aspace_map(process, memory, vm::MAP_BASE, 0, size, rw)))
        || !ok(ch_write(control, &vm::MAP_BASE.to_le_bytes(), gifts))
    {
        // Перемещение прав атомарно. До успешной записи в канал у драйвера
        // нет доступа к устройству. Сброс не требуется, все права ещё у родителя.
        close(control);
        for &h in gifts {
            if h != 0 {
                close(u64::from(h));
            }
        }
        close(client);
        if queues {
            close(memory);
        }
        process_code(clock, process, thread);
        close(process);
        close(thread);
        return None;
    }
    // С доменом объект удерживают адресное пространство и отображение
    // DMA. Ядро освобождает его после подтверждения от SMMU.
    // В режиме службы прямой DMA защищён также ссылкой init.
    let memory = if matches!(dma, DriverDma::Domain(_) | DriverDma::Pinned(..)) {
        close(memory);
        0
    } else {
        memory
    };
    // До ready допускается ровно одно сообщение без прав. При
    // таймауте или reset-failed нельзя оставить незавершённый
    // процесс с устройством. Память без подтверждения сброса
    // по-прежнему удерживает init либо изолированный домен.
    if !ready(clock, control) {
        if !crate::process_dead(process) {
            syscall(
                sys::PROCESS_TERMINATE,
                [process, aid_abi::exit::UNRESPONSIVE as u64, 0, 0],
            );
        }
        let code = process_code(clock, process, thread);
        free_queues(memory, reset_exit(code));
        for h in [process, thread, control, client] {
            close(h);
        }
        return None;
    }
    Some(Driver {
        watch: None,
        process,
        thread,
        control,
        client,
        memory,
    })
}
