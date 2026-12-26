// SPDX-License-Identifier: Apache-2.0
//! Маршрутизация общих операций и системных вызовов с ожиданием. Для последних исходом владеет Flow.
#![forbid(unsafe_code)]

use super::channels::{channel_bind, channel_create, channel_write};
use super::devices::{device_claim, dma_bind, dma_map, dma_watch, irq_bind, irq_vector_bind};
use super::handles::{
    handle_close, handle_give, handle_inspect, handle_list, handle_mint, revoke, revoker_create,
};
use super::memory::{memobj_create, pool_create, pool_info};
use super::spawn::process_spawn;
use super::tasks::{
    exception_set, process_create, process_terminate, schedctx_bind, schedctx_configure,
    schedctx_create, thread_create, thread_info,
};
use super::{
    ABI_VERSION, DMA_RIGHTS, ENDPOINT_RIGHTS, Error, Flow, MEMOBJ_RIGHTS, MsgInfo, NOTIFY_RIGHTS,
    ObjKind, Ordering, PIN_RIGHTS, PORT_RIGHTS, Quota, ROOT_RIGHTS, Rights, bootpkg_list,
    bootpkg_read, charged, console_write, debug_write, features, grant_new, ipc, lookup, mm,
    notify, percore, port, port_bind, power, process, region_call, ring_create, ring_poll,
    ring_register, sched, schedctx, smp, sys, system_args, timer, timer_create, trace_info,
    waitaddr,
};

/// Вызов, который завершается сразу (без ожидания), — общий для системного вызова и
/// операции кольца: одни и те же разбор и проверки (11.4).
/// `a` указывает на локальный снимок регистров или копию SQE,
/// действительную и после смены состояния потока.
pub(super) fn call(pid: u32, nr: u64, a: &[u64; 8]) -> Result<[u64; 4], Error> {
    match nr {
        sys::DEBUG_WRITE => debug_write(pid, a[0], a[1], a[2]),
        sys::SYSTEM_ARGS => system_args(pid, a[0], a[1]),
        sys::POWER => power(pid, a[0], a[1]),
        sys::TRACE_INFO => trace_info(pid, a[0]),
        sys::CONSOLE_WRITE => console_write(pid, *a),
        sys::TRACE_CONTROL => lookup(pid, a[0], ObjKind::Trace, Rights::MANAGE)
            .and_then(|_| crate::trace::control(a[1], a[2], a[3]))
            .map(|prev| [prev, 0, 0, 0]),
        sys::TRACE_CONSUMED => lookup(pid, a[0], ObjKind::Trace, Rights::READ)
            .and_then(|_| crate::trace::consumed(a[1], a[2]))
            .map(|_| [0; 4]),
        sys::SYSTEM_INFO => Ok([
            u64::from(ABI_VERSION),
            features(),
            mm::state().granule.size(),
            0,
        ]),
        sys::SYSTEM_SNAPSHOT => {
            let d = lookup(pid, a[0], ObjKind::Diag, Rights::READ)?;
            crate::diag::snapshot(pid, d.rights.contains(Rights::INSPECT), a[1], a[2], a[3])
        }
        sys::LOG_READ => lookup(pid, a[0], ObjKind::Log, Rights::READ)
            .and_then(|_| crate::klog::read(pid, a[1], a[2], a[3])),
        sys::WATCHDOG_PET => lookup(pid, a[0], ObjKind::Power, Rights::MANAGE).and_then(|_| {
            if a[1] != 0 {
                return Err(Error::InvalidArgs);
            }
            Ok([crate::watchdog::pet(), 0, 0, 0])
        }),
        sys::CLOCK_READ => {
            lookup(pid, a[0], ObjKind::Clock, Rights::READ).map(|_| [timer::now_ns(), 0, 0, 0])
        }
        sys::HANDLE_CLOSE => handle_close(pid, a[0]),
        sys::HANDLE_DUP => handle_mint(pid, a[0], a[1], 0, 0),
        sys::HANDLE_MINT => handle_mint(pid, a[0], a[1], a[2], a[3]),
        sys::HANDLE_INSPECT => handle_inspect(pid, a[0], a[1]),
        sys::HANDLE_LIST => handle_list(pid, a[0], a[1], a[2]),
        sys::REVOKER_CREATE => revoker_create(pid),
        sys::REVOKE => revoke(pid, a[0]),
        sys::TOPOLOGY_INFO => lookup(pid, a[0], ObjKind::Topology, Rights::READ).map(|_| {
            let online = (0..smp::MAX_CORES)
                .filter(|&i| percore::get(i).is_some_and(|c| c.online.load(Ordering::Relaxed) != 0))
                .count();
            [online as u64, smp::table().count as u64, 0, 0]
        }),
        sys::THREAD_CREATE => thread_create(pid, [a[0], a[1], a[2], a[3]]),
        sys::THREAD_START => lookup(pid, a[0], ObjKind::Thread, Rights::MANAGE).and_then(|c| {
            if sched::start(c.obj.id) {
                Ok([0; 4])
            } else {
                Err(Error::BadState)
            }
        }),
        sys::THREAD_YIELD => {
            sched::yield_now();
            Ok([0; 4])
        }
        sys::THREAD_INFO => thread_info(pid, a[0]),
        sys::SCHEDCTX_CREATE => schedctx_create(pid),
        sys::SCHEDCTX_CONFIGURE => schedctx_configure(pid, *a),
        sys::SCHEDCTX_BIND => schedctx_bind(pid, a[0], a[1]),
        sys::PROCESS_SPAWN => process_spawn(pid, *a),
        sys::EXCEPTION_SET => exception_set(pid, a[0], a[1]),
        sys::CHANNEL_CREATE => channel_create(pid),
        sys::CHANNEL_WRITE => channel_write(pid, *a),
        sys::CHANNEL_BIND => channel_bind(pid, *a),
        sys::TIMER_CREATE => timer_create(pid, *a),
        sys::TIMER_SET => lookup(pid, a[0], ObjKind::Timer, Rights::MANAGE)
            .and_then(|c| crate::ktimer::set(pid, c.obj.id, a[1], a[2], a[3]))
            .map(|_| [0; 4]),
        sys::DEVICE_INFO => lookup(pid, a[0], ObjKind::Devices, Rights::INSPECT).and_then(|_| {
            let i = u32::try_from(a[1]).map_err(|_| Error::NotFound)?;
            match a[2] {
                0 => {}
                aid_abi::device::INFO_PCI_ROUTE => return crate::dev::route(i),
                aid_abi::device::INFO_FLAGS => {
                    let f = crate::dev::flags(i).ok_or(Error::NotFound)?;
                    return Ok([f, 0, 0, 0]);
                }
                _ => return Err(Error::InvalidArgs),
            }
            let e = crate::dev::info(i).ok_or(Error::NotFound)?;
            let ids = e.pci.map_or(0, |p| p.ids);
            Ok([
                e.dev.kind,
                e.dev.base,
                e.dev.size,
                u64::from(e.dev.intid) | (u64::from(ids) << 32),
            ])
        }),
        sys::DEVICE_CLAIM => device_claim(pid, a[0], a[1], a[2]),
        sys::FB_CLAIM => {
            lookup(pid, a[0], ObjKind::Devices, Rights::MANAGE)?;
            crate::console::frame::claim()?;
            grant_new(
                pid,
                ObjKind::Framebuffer,
                Some(0),
                ROOT_RIGHTS.union(Rights::WRITE),
            )
        }
        sys::FB_INFO => {
            let _frame = lookup(pid, a[0], ObjKind::Framebuffer, Rights::INSPECT)?;
            crate::console::frame::info()
        }
        sys::FB_PRESENT | sys::FB_FILL => {
            let _frame = lookup(pid, a[0], ObjKind::Framebuffer, Rights::WRITE)?;
            crate::console::frame::draw(pid, *a, nr == sys::FB_FILL)
        }
        sys::MMIO_READ => lookup(pid, a[0], ObjKind::Mmio, Rights::READ)
            .and_then(|c| crate::dev::mmio_read(c.obj.id, a[1], a[2]))
            .map(|v| [v, 0, 0, 0]),
        sys::MMIO_WRITE => lookup(pid, a[0], ObjKind::Mmio, Rights::WRITE)
            .and_then(|c| crate::dev::mmio_write(c.obj.id, a[1], a[2], a[3]))
            .map(|_| [0; 4]),
        sys::IRQ_BIND => irq_bind(pid, a[0], a[1], a[2]),
        sys::IRQ_VECTOR_BIND => irq_vector_bind(pid, *a),
        sys::IRQ_VECTOR_ROUTE => {
            let irq = lookup(pid, a[0], ObjKind::Interrupt, Rights::MANAGE)?;
            if a[3..].iter().any(|&v| v != 0) {
                return Err(Error::InvalidArgs);
            }
            let event = u16::try_from(a[1]).map_err(|_| Error::OutOfRange)?;
            let cpu = crate::arch::index_nospec(a[2], smp::MAX_CORES).ok_or(Error::OutOfRange)?;
            crate::dev::irq_vector_route(irq.obj.id, event, cpu).map(|()| [0; 4])
        }
        sys::IRQ_VECTOR_INFO => {
            let irq = lookup(pid, a[0], ObjKind::Interrupt, Rights::INSPECT)?;
            let event = u16::try_from(a[1]).map_err(|_| Error::OutOfRange)?;
            let count = match a[2] {
                0 => false,
                aid_abi::irq::INFO_COUNT => true,
                _ => return Err(Error::InvalidArgs),
            };
            crate::dev::irq_vector_info(irq.obj.id, event, count)
        }
        sys::IRQ_ACK => lookup(pid, a[0], ObjKind::Interrupt, Rights::MANAGE)
            .and_then(|c| crate::dev::irq_ack(c.obj.id))
            .map(|_| [0; 4]),
        // Устройство и читает, и пишет: права DMA не шире прав объекта (10.2, 12.5). Адрес —
        // для названного устройства: только когерентного и мимо SMMU (ADR 041).
        sys::DMA_ADDR => lookup(pid, a[0], ObjKind::Dma, Rights::MANAGE)
            .and_then(|_| lookup(pid, a[3], ObjKind::Mmio, Rights::READ))
            .and_then(|d| crate::dev::dma_direct(d.obj.id))
            .and_then(|()| lookup(pid, a[1], ObjKind::MemObj, DMA_RIGHTS))
            .and_then(|c| crate::vm::dma_addr(c.obj.id, a[2]))
            .map(|pa| [pa, 0, 0, 0]),
        sys::DMA_MAP => dma_map(pid, *a),
        sys::DMA_UNMAP => lookup(pid, a[0], ObjKind::DmaDomain, Rights::MAP)
            .and_then(|c| crate::dma::unmap(c.obj.id, a[1], a[2]))
            .map(|_| {
                crate::vm::settle();
                [0; 4]
            }),
        sys::DMA_INFO => lookup(pid, a[0], ObjKind::DmaDomain, Rights::INSPECT)
            .and_then(|c| crate::dma::info(c.obj.id))
            .map(|(faults, last, maps)| [faults, last, maps, 0]),
        sys::DMA_BIND => dma_bind(pid, a[0], a[1], a[2]),
        sys::DMA_WATCH => dma_watch(pid, *a),
        sys::PCI_HOST_INFO => lookup(pid, a[0], ObjKind::Mmio, Rights::READ)
            .and_then(|c| crate::dev::pci_host_info(c.obj.id, a[1]))
            .map(|(x, y, flags)| [x, y, flags, 0]),
        sys::PCI_ATTACH => {
            let host = lookup(pid, a[0], ObjKind::Mmio, Rights::MANAGE)?;
            let rid = u32::try_from(a[1]).map_err(|_| Error::OutOfRange)?;
            // Заказанный отказ (x2) — только отладочное ядро.
            let fault = match a[2] {
                0 => false,
                aid_abi::pci::ATTACH_FAULT if cfg!(debug_assertions) => true,
                _ => return Err(Error::NotSupported),
            };
            crate::dev::pci_attach(host.obj.id, rid, fault).map(|i| [u64::from(i), 0, 0, 0])
        }
        sys::MMIO_REGION => lookup(pid, a[0], ObjKind::Mmio, Rights::INSPECT)
            .and_then(|c| crate::dev::region(c.obj.id, a[1]))
            .map(|(base, size)| [base, size, 0, 0]),
        sys::PROCESS_CREATE => process_create(pid, *a),
        sys::HANDLE_GIVE => handle_give(pid, a[0], a[1], a[2], false).map(|(v, _)| v),
        sys::BOOTPKG_READ => bootpkg_read(pid, *a),
        sys::BOOTPKG_LIST => bootpkg_list(pid, *a),
        sys::MEMOBJ_CREATE => memobj_create(pid, *a),
        sys::MEMOBJ_PAGED => {
            let pool = lookup(pid, a[0], ObjKind::Pool, Rights::WRITE)?;
            let port = lookup(pid, a[2], ObjKind::Port, Rights::MANAGE)?;
            let id = crate::vm::pager::create(pid, pool.obj.id as u16, a[1], port.obj.id, a[3])?;
            grant_new(pid, ObjKind::MemObj, Some(id), MEMOBJ_RIGHTS)
        }
        sys::MEMOBJ_REQUEST => lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
            .and_then(|c| crate::vm::pager::request(c.obj.id)),
        sys::MEMOBJ_EVICT => {
            let mo = lookup(
                pid,
                a[0],
                ObjKind::MemObj,
                Rights::MANAGE.union(Rights::WRITE),
            )?;
            if a[3..].iter().any(|&v| v != 0) {
                return Err(Error::InvalidArgs);
            }
            crate::vm::pager::evict(mo.obj.id, a[1], a[2])
        }
        sys::MEMOBJ_SUPPLY => {
            let dst = lookup(
                pid,
                a[0],
                ObjKind::MemObj,
                Rights::MANAGE.union(Rights::WRITE),
            )?;
            let src = lookup(pid, a[2], ObjKind::MemObj, PIN_RIGHTS)?;
            crate::vm::pager::supply(dst.obj.id, a[1], src.obj.id, a[3], a[4], a[5])?;
            Ok([0; 4])
        }
        sys::MEMOBJ_MARK_CLEAN | sys::MEMOBJ_FAIL => {
            let mo = lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)?;
            crate::vm::pager::complete(mo.obj.id, a[1], a[2], a[3], nr == sys::MEMOBJ_FAIL)?;
            Ok([0; 4])
        }
        sys::MEMOBJ_DETACH => lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
            .and_then(|c| crate::vm::pager::detach(c.obj.id))
            .map(|()| [0; 4]),
        sys::MEMOBJ_INFO => lookup(pid, a[0], ObjKind::MemObj, Rights::INSPECT)
            .and_then(|c| crate::vm::info(c.obj.id))
            .map(|(size, present, committed)| [size, present, committed, 0]),
        sys::MEMOBJ_DECOMMIT => {
            // Заказанная пауза (x3) — только отладочное ядро.
            let pause = match a[3] {
                0 => false,
                aid_abi::decommit_fault::PAUSE if cfg!(debug_assertions) => true,
                _ => return Err(Error::NotSupported),
            };
            lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
                .and_then(|c| crate::vm::decommit(c.obj.id, a[1], a[2], pause))
                .map(|()| [0; 4])
        }
        sys::MEMOBJ_COMMIT => lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
            .and_then(|c| crate::vm::commit(c.obj.id, a[1], a[2]))
            .map(|()| [0; 4]),
        sys::MEMOBJ_RESIZE => lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
            .and_then(|c| crate::vm::resize(c.obj.id, a[1]))
            .map(|size| [size, 0, 0, 0]),
        sys::POOL_CREATE => pool_create(pid, *a),
        sys::POOL_INFO => pool_info(pid, a[0], a[1]),
        sys::ASPACE_MAP | sys::ASPACE_UNMAP | sys::ASPACE_PROTECT => region_call(pid, None, nr, *a),
        sys::PROCESS_TERMINATE => process_terminate(pid, *a),
        sys::PROCESS_INFO => lookup(pid, a[0], ObjKind::Process, Rights::INSPECT).map(|c| {
            let (state, code, threads) = process::info(c.obj.id);
            [
                state,
                code as u64,
                u64::from(threads),
                process::pages(c.obj.id),
            ]
        }),
        sys::ENDPOINT_CREATE => {
            let id = charged(pid, Quota::Endpoint, || {
                ipc::create().ok_or(Error::NoResources)
            })?;
            grant_new(pid, ObjKind::Endpoint, Some(id), ENDPOINT_RIGHTS)
        }
        sys::NOTIFY_CREATE => {
            let id = charged(pid, Quota::Notification, || {
                notify::create().ok_or(Error::NoResources)
            })?;
            grant_new(pid, ObjKind::Notification, Some(id), NOTIFY_RIGHTS)
        }
        sys::PORT_CREATE => {
            let id = charged(pid, Quota::Port, || {
                port::create().ok_or(Error::NoResources)
            })?;
            grant_new(pid, ObjKind::Port, Some(id), PORT_RIGHTS)
        }
        sys::PORT_BIND => port_bind(pid, *a),
        sys::PORT_QUEUE => lookup(pid, a[0], ObjKind::Port, Rights::SIGNAL)
            .and_then(|p| port::queue(p.obj.id, a[1], a[2]).map(|()| [0; 4])),
        sys::NOTIFY_SIGNAL => lookup(pid, a[0], ObjKind::Notification, Rights::SIGNAL)
            .and_then(|c| notify::signal(c.obj.id, a[1]))
            .map(|_| [0; 4]),
        sys::WAKE_ADDR => {
            if !a[0].is_multiple_of(4) {
                Err(Error::InvalidArgs)
            } else {
                Ok([waitaddr::wake(pid, a[0], a[1]), 0, 0, 0])
            }
        }
        sys::SCHEDCTX_INFO => lookup(pid, a[0], ObjKind::SchedCtx, Rights::INSPECT).map(|c| {
            let (total, throttles) = schedctx::get(c.obj.id).map_or((0, 0), |ctx| ctx.stats());
            [total, throttles, 0, 0]
        }),
        sys::RING_CREATE => ring_create(pid, a[0], a[1]),
        sys::RING_CANCEL => lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)
            .and_then(|r| crate::ring::cancel(r.obj.id, a[1]))
            .map(|n| [n, 0, 0, 0]),
        sys::RING_BUFFERS => lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)
            .and_then(|r| crate::ring::set_buffers(r.obj.id, pid, a[1], a[2], a[3], a[4]))
            .map(|()| [0; 4]),
        sys::RING_BUF_RETURN => lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)
            .and_then(|r| crate::ring::return_buffers(r.obj.id, pid, a[1], a[2]))
            .map(|()| [0; 4]),
        sys::RING_REGISTER => ring_register(pid, a[0], a[1], a[2]),
        sys::RING_POLL => ring_poll(pid, *a),
        _ => Err(Error::NotSupported),
    }
}

/// Вызовы, которые могут уйти в ожидание и сами пишут регистры результата.
pub(super) fn waiting_call(nr: u64) -> bool {
    matches!(
        nr,
        sys::IPC_CALL
            | sys::IPC_REPLY_RECV
            | sys::IPC_SEND
            | sys::IPC_RECV
            | sys::IPC_TRY_SEND
            | sys::IPC_REPLY
            | sys::NOTIFY_WAIT
            | sys::WAIT_ADDR
            | sys::CHANNEL_READ
            | sys::RING_ENTER
            | sys::CLOCK_SLEEP
            | sys::PORT_WAIT
    )
}

/// IPC, ожидание уведомления и адреса: результат кладёт сам вызов (или тот, кто
/// разбудит поток).
pub(super) fn waiting(tid: u32, pid: u32, nr: u64, x8: u64, a: [u64; 8]) -> Result<Flow, Error> {
    let msg = || -> Result<ipc::Msg, Error> {
        let (info, extra) = MsgInfo::decode_extended(x8).ok_or(Error::InvalidArgs)?;
        // Поэлементно: копия среза — вызов `memcpy`, дороже самих семи слов.
        let words = [a[1], a[2], a[3], a[4], a[5], a[6], a[7]];
        let m = ipc::Msg { info, words, extra };
        // Capabilities сообщения проверяются при посылке (у ответа — до траты права
        // ответа); забирает их доставка.
        ipc::check(pid, &m)?;
        m.snapshot(tid)?;
        Ok(m)
    };
    let ipc_call = matches!(
        nr,
        sys::IPC_CALL | sys::IPC_SEND | sys::IPC_TRY_SEND | sys::IPC_REPLY_RECV | sys::IPC_REPLY
    );
    if !ipc_call && x8 >> 16 != 0 {
        return Err(Error::InvalidArgs);
    }
    match nr {
        sys::IPC_CALL | sys::IPC_SEND | sys::IPC_TRY_SEND => {
            let m = msg()?;
            let cap = lookup(pid, a[0], ObjKind::Endpoint, Rights::WRITE)?;
            let reply = nr == sys::IPC_CALL;
            let block = nr != sys::IPC_TRY_SEND;
            ipc::send(cap.obj.id, cap.badge, tid, m, reply, block)
        }
        sys::IPC_REPLY_RECV => {
            let m = msg()?;
            let cap = lookup(pid, a[0], ObjKind::Endpoint, Rights::READ)?;
            ipc::recv(cap.obj.id, tid, Some(m))
        }
        sys::IPC_RECV => {
            let cap = lookup(pid, a[0], ObjKind::Endpoint, Rights::READ)?;
            ipc::recv(cap.obj.id, tid, None)
        }
        sys::IPC_REPLY => ipc::reply(tid, msg()?),
        sys::NOTIFY_WAIT => {
            let cap = lookup(pid, a[0], ObjKind::Notification, Rights::WAIT)?;
            notify::wait_bits(cap.obj.id, tid)
        }
        sys::PORT_WAIT => {
            let cap = lookup(pid, a[0], ObjKind::Port, Rights::WAIT)?;
            port::wait(cap.obj.id, tid, a[1])
        }
        sys::WAIT_ADDR => {
            let expected = u32::try_from(a[1]).map_err(|_| Error::InvalidArgs)?;
            waitaddr::wait_on(tid, pid, a[0], expected, a[2])
        }
        sys::CHANNEL_READ => {
            let pause = match a[6] {
                0 => false,
                _ if !cfg!(debug_assertions) => return Err(Error::NotSupported),
                aid_abi::channel_fault::REQUEUE_PAUSE => true,
                _ => return Err(Error::InvalidArgs),
            };
            let end = lookup(pid, a[0], ObjKind::Channel, Rights::READ)?;
            let args = crate::channel::ReadArgs {
                buf: a[1],
                buf_len: a[2],
                caps: a[3],
                caps_len: a[4],
            };
            crate::channel::read(
                end.obj.id,
                pid,
                tid,
                args,
                a[5] & aid_abi::channel::WAIT != 0,
                pause,
            )
        }
        sys::CLOCK_SLEEP => {
            // Время — тоже ресурс по capability (ADR 007): спать можно по своим часам.
            let _clock = lookup(pid, a[0], ObjKind::Clock, Rights::READ)?;
            if a[2] != 0 {
                return Err(Error::InvalidArgs);
            }
            if a[1] == 0 {
                return Ok(Flow::OK);
            }
            crate::sleep::sleep(tid, a[1])
        }
        sys::RING_ENTER => {
            // Кольцо удержано на время входа: его память не уйдёт, даже если дескриптор
            // закроют посреди подачи.
            let ring = lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)?;
            crate::ring::enter(ring.obj.id, tid, pid, a[1], a[2], a[3])
        }
        _ => Err(Error::NotSupported),
    }
}
