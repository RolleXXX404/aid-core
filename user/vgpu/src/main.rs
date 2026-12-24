// SPDX-License-Identifier: Apache-2.0
//! Сервис двумерного вывода в EL0. Отдельный ресурс, одна поверхность B8G8R8X8.
//! https://docs.oasis-open.org/virtio/virtio/v1.3/virtio-v1.3.html §5.7

#![no_std]
#![no_main]

use aid_abi::{
    channel,
    display::{self, Command, HEIGHT, WIDTH},
};
use aid_virtio::Device;
use aid_virtq::{gpu::*, transfer::PAGE};

const RESOURCE: u32 = 1;
const PAGES: usize = display::BYTES.div_ceil(PAGE);
const REQUEST: usize = 32 + 16 * PAGES;
const _: () = assert!(REQUEST <= PAGE);
const W: u32 = WIDTH as u32;
const H: u32 = HEIGHT as u32;

struct Screen<'a> {
    dev: &'a mut Device,
    fence: u64,
    scanout: u32,
    visible: bool,
}

impl Screen<'_> {
    fn command(&mut self, op: u32, fields: &[u32]) -> u32 {
        self.fence = self.fence.wrapping_add(1);
        let mut req = [0; REQUEST];
        let mut reply = [0; DISPLAY_BYTES];
        let Some(n) = encode(op, self.fence, fields, &mut req) else {
            self.dev.fail("vgpu — команда не помещается");
        };
        self.dev.submit(0, &req[..n], reply.len());
        let n = self.dev.complete(0, &mut reply);
        let Some(result) = response(op, self.fence, &reply[..n]) else {
            self.dev
                .fail("vgpu — неверный ответ или команда не выполнена");
        };
        result
    }

    fn create(&mut self) {
        self.scanout = self.command(GET_DISPLAY_INFO, &[]);
        self.command(CREATE_2D, &[RESOURCE, B8G8R8X8, W, H]);
        let mut fields = [0; 2 + PAGES * 4];
        fields[0] = RESOURCE;
        fields[1] = PAGES as u32;
        for page in fields[2..].as_chunks_mut::<4>().0 {
            let addr = self.dev.add_backing_page();
            *page = [addr as u32, (addr >> 32) as u32, PAGE as u32, 0];
        }
        self.command(ATTACH_BACKING, &fields);
    }

    fn present(&mut self) {
        self.command(TRANSFER_TO_HOST_2D, &[0, 0, W, H, 0, 0, RESOURCE, 0]);
        if !self.visible {
            self.command(SET_SCANOUT, &[0, 0, W, H, self.scanout, RESOURCE]);
            self.visible = true;
        }
        self.command(FLUSH, &[0, 0, W, H, RESOURCE, 0]);
    }

    fn release(&mut self) {
        if self.visible {
            self.command(SET_SCANOUT, &[0, 0, 0, 0, self.scanout, 0]);
        }
        self.command(DETACH_BACKING, &[RESOURCE, 0]);
        self.command(UNREF, &[RESOURCE, 0]);
    }
}

fn serve(d: &mut Device) -> ! {
    let mut s = Screen {
        dev: d,
        fence: 0,
        scanout: 0,
        visible: false,
    };
    s.create();
    s.dev.ready();
    let mut request = [0; channel::DATA_MAX];
    let mut row = [0; WIDTH * 4];
    let mut released = false;
    loop {
        let n = s.dev.receive(&mut request);
        let Some(cmd) = display::parse(&request[..n]).filter(|_| !released) else {
            s.dev.reply(&[0]);
            continue;
        };
        match cmd {
            Command::Info => {
                let mut mode = [0; 4];
                mode[..2].copy_from_slice(&(WIDTH as u16).to_le_bytes());
                mode[2..].copy_from_slice(&(HEIGHT as u16).to_le_bytes());
                s.dev.reply(&mode);
                continue;
            }
            Command::Fill(r, pixel) => {
                let strip = &mut row[..r.width * 4];
                strip.as_chunks_mut::<4>().0.fill(pixel);
                for y in r.y..r.y + r.height {
                    s.dev.backing_write((y * WIDTH + r.x) * 4, strip);
                }
            }
            Command::Blit(r, bytes) => {
                for (dy, strip) in bytes.chunks_exact(4 * r.width).enumerate() {
                    s.dev.backing_write(((r.y + dy) * WIDTH + r.x) * 4, strip);
                }
            }
            Command::Present => s.present(),
            Command::Release => {
                s.release();
                released = true;
            }
        }
        s.dev.reply(&[1]);
    }
}

/// # Safety
/// Супервизор передаёт StartInfo и отображает объект с памятью очередей
/// и кадром целиком по vm::MAP_BASE до выхода программы.
/// Кольцо событий отображено отдельно до выхода драйвера.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: гарантии точки входа совпадают с контрактом транспорта.
    unsafe { aid_virtio::run(start, display::DEVICE_ID, 0, 1, serve) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    aid_virtio::abort()
}
