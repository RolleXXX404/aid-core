// SPDX-License-Identifier: Apache-2.0
//! Обмен между двумя портами одного изолированного концентратора QEMU.
//! Запускается только для машины aidctl с параметром aid.net_pair=1.
use super::{
    Checks, Driver, Got, TT_WAIT_NS, arg_value, ch_write, claim_virtio, close, now, ok, sleep_ns,
    start_driver, tt_recv, write,
};
use aid_abi::ethernet::{self as eth, MAX_FRAME};

fn call(clock: u64, driver: &Driver, msg: &[u8], reply: &mut [u8]) -> Option<usize> {
    if !ok(ch_write(driver.client, msg, &[])) {
        return None;
    }
    match tt_recv(clock, driver.client, reply, &mut [], TT_WAIT_NS) {
        Got::Msg(n) => Some(n),
        _ => None,
    }
}

fn mac(clock: u64, d: &Driver) -> Option<[u8; 6]> {
    let mut m = [0; 6];
    (call(clock, d, &[eth::INFO], &mut m) == Some(6) && m[0] & 1 == 0 && m != [0; 6]).then_some(m)
}

fn exchange(
    clock: u64,
    from: &Driver,
    to: &Driver,
    src: [u8; 6],
    dst: [u8; 6],
    size: usize,
) -> bool {
    let mut msg = [0; MAX_FRAME + 1];
    msg[0] = eth::TRANSMIT;
    msg[1..7].copy_from_slice(&dst);
    msg[7..13].copy_from_slice(&src);
    // Локальный экспериментальный EtherType, полезная нагрузка известна обоим концам.
    msg[13..15].copy_from_slice(&[0x88, 0xb5]);
    for (i, b) in msg[15..=size].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(57) ^ src[5];
    }
    let mut ack = [0];
    if call(clock, from, &msg[..=size], &mut ack) != Some(1) || ack != [1] {
        return false;
    }
    let mut frame = [0; MAX_FRAME];
    let start = now(clock);
    loop {
        match call(clock, to, &[eth::RECEIVE], &mut frame) {
            Some(0) if now(clock).saturating_sub(start) < 3_000_000_000 => {
                sleep_ns(clock, 1_000_000)
            }
            Some(n) => return frame[..n] == msg[1..=size],
            None => return false,
        }
    }
}

pub(super) fn test(t: &mut Checks, log: u64, clock: u64, devs: u64, dma: u64, pkg: u64) {
    if arg_value("aid.net_pair", &mut [0; 1024]) != Some("1") {
        return;
    }
    let launch = || {
        let (m, irq, coherent) = claim_virtio(devs, eth::DEVICE_ID)?;
        if !coherent {
            close(m);
            close(irq);
            return None;
        }
        start_driver(log, clock, dma, pkg, "vnet", (m, irq), 0)
    };
    let Some(a) = launch() else {
        t.check("первый драйвер virtio-net запущен", false);
        return;
    };
    let Some(b) = launch() else {
        super::finish_driver(clock, a);
        t.check("второй драйвер virtio-net запущен", false);
        return;
    };
    let mut ack = [1];
    t.check(
        "virtio-net отклоняет неполный заголовок Ethernet",
        call(clock, &a, &[eth::TRANSMIT, 0], &mut ack) == Some(1) && ack == [0],
    );
    let pair = mac(clock, &a).zip(mac(clock, &b)).filter(|(x, y)| x != y);
    t.check("два разных MAC от устройств", pair.is_some());
    let exchanged = pair.is_some_and(|(x, y)| {
        [60, MAX_FRAME, 79, 512, 96, 220, 1024, 68, 128]
            .into_iter()
            .all(|n| exchange(clock, &a, &b, x, y, n) && exchange(clock, &b, &a, y, x, n))
    });
    t.check("virtio-net передаёт целые кадры в обе стороны", exchanged);
    let stopped = super::finish_driver(clock, a) & super::finish_driver(clock, b);
    t.check("оба драйвера virtio-net сбросили устройства", stopped);
    if exchanged && stopped {
        write(
            log,
            "virtio-net передал 18 кадров в обе стороны через изолированный концентратор",
        );
    }
}
