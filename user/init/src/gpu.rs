// SPDX-License-Identifier: Apache-2.0
//! Контрольный кадр для проверки QEMU. Рисуем только по запросу aidctl.
use super::{
    Checks, Driver, Got, TT_WAIT_NS, arg_value, ch_write, claim_virtio, close, finish_driver, ok,
    sleep_ns, start_driver, tt_recv, write,
};
use aid_abi::display as gpu;

fn call(clock: u64, d: &Driver, req: &[u8], expected: &[u8]) -> bool {
    let mut reply = [0; 8];
    ok(ch_write(d.client, req, &[]))
        && matches!(tt_recv(clock, d.client, &mut reply, &mut [], TT_WAIT_NS),
            Got::Msg(n) if &reply[..n] == expected)
}

fn frame(clock: u64, d: &Driver) -> bool {
    // Две заливки и полоса, скопированная из буфера клиента. В PPM
    // каждый RGB-триплет проверяется независимо на стороне aidctl.
    let mut strip = [0u8; 9 + 4 * gpu::WIDTH];
    strip[..9].copy_from_slice(&[gpu::BLIT, 0, 0, 121, 0, 64, 1, 1, 0]);
    for (x, px) in strip[9..].as_chunks_mut::<4>().0.iter_mut().enumerate() {
        px.copy_from_slice(&[0x33, (x >> 1) as u8, x as u8, 0]);
    }
    call(
        clock,
        d,
        &[gpu::FILL, 0, 0, 0, 0, 64, 1, 240, 0, 0x68, 0x37, 0x13, 0],
        &[1],
    ) && call(
        clock,
        d,
        &[gpu::FILL, 160, 0, 0, 0, 160, 0, 240, 0, 0x98, 0xc2, 0x18, 0],
        &[1],
    ) && call(clock, d, &strip, &[1])
        && call(clock, d, &[gpu::PRESENT], &[1])
}

pub(super) fn test(t: &mut Checks, log: u64, clock: u64, devs: u64, dma: u64, pkg: u64) {
    if arg_value("aid.gpu_test", &mut [0; 1024]) != Some("1") {
        return;
    }
    let Some((m, irq, coherent)) = claim_virtio(devs, gpu::DEVICE_ID) else {
        t.check("virtio-gpu найден", false);
        return;
    };
    if !coherent {
        close(m);
        close(irq);
        t.check("virtio-gpu поддерживает DMA", false);
        return;
    }
    let Some(d) = start_driver(log, clock, dma, pkg, "vgpu", (m, irq), 0) else {
        t.check("драйвер virtio-gpu запущен", false);
        return;
    };
    t.check(
        "virtio-gpu сообщил размеры поверхности",
        call(clock, &d, &[gpu::INFO], &[64, 1, 240, 0]),
    );
    t.check(
        "virtio-gpu отклонил прямоугольник за краем",
        call(
            clock,
            &d,
            &[gpu::FILL, 64, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0],
            &[0],
        ),
    );
    let visible = frame(clock, &d);
    t.check("virtio-gpu подтвердил вывод кадра", visible);
    if visible {
        write(log, "virtio-gpu показывает контрольный кадр");
        // Снимки монитора QEMU снимаются асинхронно, пока поверхность подключена.
        sleep_ns(clock, 500_000_000);
    }
    t.check(
        "virtio-gpu освободил ресурс",
        call(clock, &d, &[gpu::RELEASE], &[1]),
    );
    t.check("virtio-gpu сброшен", finish_driver(clock, d));
}
