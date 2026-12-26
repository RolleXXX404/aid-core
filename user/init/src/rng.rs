// SPDX-License-Identifier: Apache-2.0
//! Драйвер источника случайных байтов. В журнал идут только размеры и исходы.
use super::{
    Checks, Driver, Got, TT_WAIT_NS, ch_write, claim_virtio, finish_driver, ok, start_driver,
    tt_recv, write,
};
use aid_abi::entropy;
use aid_sys::{decimal, write_parts};

fn read(clock: u64, driver: &Driver, request: &[u8], want: usize) -> bool {
    let mut bytes = [0; entropy::MAX_BYTES];
    ok(ch_write(driver.client, request, &[]))
        && matches!(tt_recv(clock, driver.client, &mut bytes, &mut [], TT_WAIT_NS), Got::Msg(n) if n == want)
}

pub(super) fn test(t: &mut Checks, log: u64, clock: u64, devs: u64, dma: u64, pkg: u64) {
    let Some((mmio, irq, coherent)) = claim_virtio(devs, entropy::DEVICE_ID) else {
        if super::arg_value("aid.rng_test", &mut [0; 1024]) == Some("1") {
            t.check("запрошенное устройство virtio-rng найдено", false);
        }
        return;
    };
    // С отказом выдачи DMA канал не примет конфигурацию. Проверяем, что
    // супервизор немедленно вернул оба права устройства и объект очередей.
    let (mmio, irq) = if coherent {
        let failed = start_driver(log, clock, 0, pkg, "vrng", (mmio, irq), 0);
        t.check(
            "без права DMA передача конфигурации vrng отклонена",
            failed.is_none(),
        );
        if let Some(d) = failed {
            finish_driver(clock, d);
        }
        let again = claim_virtio(devs, entropy::DEVICE_ID);
        t.check(
            "после отказа передачи конфигурации vrng устройство доступно",
            again.is_some(),
        );
        let Some((m, i, _)) = again else { return };
        (m, i)
    } else {
        (mmio, irq)
    };
    let (mut mmio, mut irq) = (mmio, irq);
    if coherent {
        for kind in [aid_abi::pool::MEMOBJ, aid_abi::pool::RING] {
            let before = super::pool_used(super::pool());
            let mut quota = super::CHILD_QUOTA;
            quota[kind] = 0;
            let denied = super::start_driver_with(
                log,
                clock,
                super::DriverDma::Trusted(dma),
                pkg,
                "vrng",
                (mmio, irq),
                0,
                &quota,
            );
            let refused = denied.is_none();
            if let Some(d) = denied {
                finish_driver(clock, d);
            }
            let again = claim_virtio(devs, entropy::DEVICE_ID);
            t.check(
                "aid-driver — отказ квоты возвращает память и устройство",
                refused && again.is_some() && super::pool_used(super::pool()) == before,
            );
            let Some((m, i, _)) = again else {
                return;
            };
            (mmio, irq) = (m, i);
        }
    }
    let driver = start_driver(log, clock, dma, pkg, "vrng", (mmio, irq), 0);
    if !coherent {
        t.check(
            "virtio-rng не запущен без когерентного DMA",
            driver.is_none(),
        );
        if let Some(d) = driver {
            finish_driver(clock, d);
        } else {
            write(log, "virtio-rng без когерентного DMA отклонён");
        }
        return;
    }
    t.check("драйвер virtio-rng запущен", driver.is_some());
    let Some(d) = driver else { return };
    t.check(
        "virtio-rng отклонил неполный запрос",
        read(clock, &d, &[1, 0], 0),
    );
    t.check(
        "virtio-rng отклонил нулевой размер",
        read(clock, &d, &0u32.to_le_bytes(), 0),
    );
    t.check(
        "virtio-rng отклонил слишком большой запрос",
        read(clock, &d, &u32::MAX.to_le_bytes(), 0),
    );
    // Через границы очереди, с возвратами короче размера запроса (ограничение QEMU).
    let sizes = [1, 33, entropy::MAX_BYTES, 7, 61, 8, 2, 31, 4, 17, 127];
    let received = sizes
        .into_iter()
        .all(|n| read(clock, &d, &(n as u32).to_le_bytes(), n));
    t.check("virtio-rng возвращает запрошенное число байтов", received);
    if super::has_arg("aid.rng_burst=1") {
        // Много коротких ответов подряд. Клиент может принести
        // следующую заявку прежде, чем драйвер уснёт на порту.
        let mut times = [0; 64];
        let burst = times.iter_mut().all(|sample| {
            let start = super::now(clock);
            let ok = read(clock, &d, &1u32.to_le_bytes(), 1);
            *sample = super::now(clock).saturating_sub(start);
            ok
        });
        t.check("virtio-rng: 64 коротких запроса подряд", burst);
        if burst {
            times.sort_unstable();
            let (mut a, mut b, mut c) = ([0; 20], [0; 20], [0; 20]);
            // Ближайший ранг ceil(0,99 × 64) совпадает с максимумом.
            let max = decimal(times[63], &mut c);
            write_parts(
                log,
                &[
                    "@rng-burst reads=64 bytes=64 p50_ns=",
                    decimal(times[31], &mut a),
                    " p95_ns=",
                    decimal(times[60], &mut b),
                    " p99_ns=",
                    max,
                    " max_ns=",
                    max,
                ],
            );
        }
    }
    if super::has_arg("aid.wasm_test=1") {
        let mut entropy = [[0; aid_sys::wasm::ENTROPY]; 2];
        let ready = entropy.iter_mut().all(|buf| {
            let n = buf.len();
            ok(ch_write(d.client, &(n as u32).to_le_bytes(), &[]))
                && matches!(tt_recv(clock, d.client, buf, &mut [], TT_WAIT_NS), Got::Msg(m) if m == n)
        });
        t.check(
            "WASI: отдельная порция virtio-rng для каждого клиента",
            ready,
        );
        if ready {
            super::files::wasm::check(t, log, clock, pkg, &entropy);
        }
    }
    let stopped = finish_driver(clock, d);
    t.check("после закрытия канала virtio-rng сброшен", stopped);
    let restart = claim_virtio(devs, entropy::DEVICE_ID)
        .and_then(|(m, irq, _)| start_driver(log, clock, dma, pkg, "vrng", (m, irq), 0));
    let restarted = restart.is_some_and(|d| {
        let read_back = read(clock, &d, &64u32.to_le_bytes(), 64);
        finish_driver(clock, d) && read_back
    });
    t.check("после перезапуска virtio-rng снова читает", restarted);
    if received && stopped && restarted {
        write(
            log,
            "virtio-rng проверен, устройство сброшено и повторно открыто",
        );
    }
}
