// SPDX-License-Identifier: Apache-2.0
//! Два потока передают пакеты и биты в один цикл событий драйвера.
//! Порядок между двумя источниками не оговорён, внутри источника строгий.
#![forbid(unsafe_code)]
use super::*;
use aid_driver::events::{Event, Reactor};

const ROUNDS: u32 = 35;
const LIMIT: u64 = 3_000_000_000;
static PORT: AtomicU64 = AtomicU64::new(0);
static SIGNAL: AtomicU64 = AtomicU64::new(0);
static ACK: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

extern "C" fn sender(id: u64) -> ! {
    let port = PORT.load(Ordering::Acquire);
    let signal = SIGNAL.load(Ordering::Acquire);
    let ack = &ACK[id as usize];
    let clock = CLOCK.load(Ordering::Relaxed);
    for seq in 1..=ROUNDS {
        if !ok(syscall(sys::PORT_QUEUE, [port, id, u64::from(seq), 0]))
            || !ok(syscall(sys::NOTIFY_SIGNAL, [signal, 1 << id, 0, 0]))
        {
            exit(1);
        }
        let start = now(clock);
        loop {
            let at = ack.load(Ordering::Acquire);
            if at == seq {
                break;
            }
            if at == u32::MAX || now(clock).saturating_sub(start) > LIMIT {
                exit(2);
            }
            wait_addr(ack, at, 50_000_000);
        }
    }
    exit(0)
}

async fn collect(events: &Reactor<Ring>) -> Result<(), Error> {
    let mut count = [0u32; 2];
    let (mut packets, mut bits) = (0u64, 0u64);
    while count != [ROUNDS; 2] {
        match events.next().await? {
            Event::Port { key, info } if key < 2 => {
                let at = key as usize;
                if packets & (1 << key) != 0
                    || port::signals(info) != port::USER
                    || port::count(info) != 1
                    || port::value(info) != count[at] + 1
                {
                    return Err(Error::BadState);
                }
                packets |= 1 << key;
            }
            Event::Signal(s) if s & !3 == 0 && s & bits == 0 => bits |= s,
            _ => return Err(Error::BadState),
        }
        let ready = packets & bits;
        packets &= !ready;
        bits &= !ready;
        for i in 0..2 {
            if ready & (1 << i) != 0 {
                count[i] += 1;
                ACK[i].store(count[i], Ordering::Release);
                wake_addr(&ACK[i], 1);
            }
        }
    }
    if bits != 0 || packets != 0 {
        return Err(Error::BadState);
    }
    Ok(())
}

pub(super) fn check(
    t: &mut Checks,
    log: u64,
    clock: u64,
    process: u64,
    ctl: u64,
    main: u64,
    online: u64,
) {
    const BASE: u64 = vm::MAP_BASE + (18 << 30);
    let Some((rh, mo, ring)) = ring_at(process, BASE, aid_driver::ENTRIES) else {
        t.check("aid-driver — создание кольца", false);
        return;
    };
    let p = new_handle(call1(sys::PORT_CREATE, 0));
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    PORT.store(p, Ordering::Release);
    SIGNAL.store(n, Ordering::Release);
    for ack in &ACK {
        ack.store(0, Ordering::Relaxed);
    }
    let mut passed = false;
    let mut homes = [u64::MAX; 2];
    if let Ok(events) = Reactor::new(ring, p, Some(n)) {
        let local = spawn_on(process, ctl, 6, sender, 0, main);
        let remote = spawn_on(process, ctl, 7, sender, 1, (main + 1) % online.max(1));
        let done = local.0 != 0 && remote.0 != 0 && events.drive(LIMIT, collect(&events)).is_ok();
        if !done {
            for ack in &ACK {
                ack.store(u32::MAX, Ordering::Release);
                wake_addr(ack, 1);
            }
        }
        let exited = wait_dead(clock, &[local.0, remote.0]);
        homes = [local.0, remote.0].map(|h| ipc_raw(sys::THREAD_INFO, h, [0; 7]).w[3]);
        passed = done
            && exited
            && !homes.contains(&u64::MAX)
            && thread_code(local.0) == 0
            && thread_code(remote.0) == 0;
        for h in [local.0, local.1, remote.0, remote.1] {
            close(h);
        }
    }
    t.check(
        "aid-driver — два потока, 70 пакетов и уведомления без потерь",
        passed,
    );
    let released = ok(syscall(sys::PORT_QUEUE, [p, 17, 19, 0]))
        && matches!(syscall(sys::PORT_WAIT,[p,50_000_000,0,0]),[0,17,info,_] if port::value(info)==19);
    t.check("aid-driver — подписка на порт снята при выходе", released);
    ring_drop(process, BASE, aid_driver::ENTRIES, rh, mo);
    close(p);
    close(n);
    if passed && released {
        let (mut a, mut b) = ([0; 20], [0; 20]);
        let split = if homes[0] == homes[1] { "0" } else { "1" };
        write_parts(
            log,
            &[
                "@driver-events workers=2 packets=70 signals=70 detached=1 split=",
                split,
                " first=",
                decimal(homes[0], &mut a),
                " second=",
                decimal(homes[1], &mut b),
            ],
        );
    }
}
