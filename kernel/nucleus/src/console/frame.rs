// SPDX-License-Identifier: Apache-2.0
//! Кадровый буфер GOP как устройство (Э5, ADR 069). Ни самого адреса,
//! ни отображения на запись в EL0 нет. Выдача и рисование под общей
//! блокировкой с зеркалом консоли. Последняя ссылка отпускается и под
//! CSpace, поэтому на этом пути — только атомарный счётчик.
#![forbid(unsafe_code)]

use super::{FB_BASE, FB_STRIDE, FB_TERM, OWNER, fb_pixel, fb_pixels};
use aid_abi::{
    Error,
    framebuffer::{self, Rect},
};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static REFS: AtomicU32 = AtomicU32::new(0);
static RESET: AtomicBool = AtomicBool::new(false);
pub(super) static RED_FIRST: AtomicBool = AtomicBool::new(false);

/// Текст ядра при поломанной блокировке всё равно печатается, но из
/// программы в этом случае рисовать нельзя. После freeze новые вызовы
/// не проходят, даже на том же ЦП-ядре.
fn exclusive(f: impl FnOnce() -> Result<(), Error>) -> Result<(), Error> {
    let mut result = Err(Error::Busy);
    super::with_lock(|held| {
        if held && OWNER.load(Ordering::Acquire) == 0 {
            result = f();
        }
    });
    result
}

pub fn claim() -> Result<(), Error> {
    fb_pixels().ok_or(Error::NotFound)?;
    exclusive(|| {
        REFS.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
            .map_err(|_| Error::Busy)?;
        Ok(())
    })
}

pub fn retain() {
    REFS.fetch_add(1, Ordering::Relaxed);
}

pub fn release() {
    REFS.fetch_sub(1, Ordering::Release);
}

/// Под блокировкой консоли или на пути аварийной печати. До MMU
/// RESET всегда false. При возврате начинаем с первой строки, оставляя
/// в силе скрытие машинных строк в режиме службы.
pub(super) fn kernel_text(base: usize, stride: usize, screen: aid_fbcon::Screen) -> bool {
    let frozen = OWNER.load(Ordering::Acquire) != 0;
    if (frozen && !super::can_write()) || (!frozen && REFS.load(Ordering::Acquire) != 0) {
        return false;
    }
    if RESET.load(Ordering::Acquire) {
        RESET.store(false, Ordering::Relaxed);
        let quiet = aid_fbcon::Term::from_bits(FB_TERM.load(Ordering::Relaxed)).quiet;
        let at = aid_fbcon::start(screen, &mut |x, y, on| {
            super::fb_put(base, stride, x, y, on)
        });
        // При завершении работы чужой текст под коротким отчётом
        // не должен выглядеть его продолжением. start уже стёр две
        // строки. Предел — те же 1920×1080, что у консоли ядра.
        if frozen {
            for y in 2 * aid_fbcon::H..screen.rows * aid_fbcon::H {
                for x in 0..screen.cols * aid_fbcon::W {
                    super::fb_put(base, stride, x, y, false);
                }
            }
        }
        let mut term = aid_fbcon::Term::at(at);
        term.quiet = quiet;
        FB_TERM.store(term.to_bits(), Ordering::Relaxed);
    }
    true
}

pub fn info() -> Result<[u64; 4], Error> {
    let (w, h) = fb_pixels().ok_or(Error::NotFound)?;
    Ok([u64::from(w), u64::from(h), framebuffer::XRGB8888, 0])
}

/// Весь прямоугольник копируем из EL0 до первой записи и до взятия
/// блокировки. Вызов держит ссылку на объект и на этом участке.
#[inline(never)]
pub fn draw(pid: u32, a: [u64; 8], fill: bool) -> Result<[u64; 4], Error> {
    let area = fb_pixels().ok_or(Error::NotFound)?;
    let r = Rect::checked([a[1], a[2], a[3], a[4]], area, fill).ok_or(Error::InvalidArgs)?;
    let mut pixels = [0; 4 * framebuffer::PRESENT_MAX];
    if !fill {
        crate::user::read_user(pid, a[5], &mut pixels[..4 * r.w * r.h])?;
    }
    let base = FB_BASE.load(Ordering::Relaxed);
    let stride = FB_STRIDE.load(Ordering::Relaxed) as usize;
    let red = RED_FIRST.load(Ordering::Relaxed);
    let solid = framebuffer::pixel(a[5] as u32, red);
    let words = pixels.as_chunks::<4>().0;
    exclusive(|| {
        RESET.store(true, Ordering::Release);
        for y in 0..r.h {
            if OWNER.load(Ordering::Acquire) != 0 {
                crate::arch::store_barrier();
                return Err(Error::Cancelled);
            }
            for x in 0..r.w {
                let color = if fill {
                    solid
                } else {
                    framebuffer::pixel(u32::from_le_bytes(words[y * r.w + x]), red)
                };
                fb_pixel(base, stride, r.x + x, r.y + y, color);
            }
        }
        crate::arch::store_barrier();
        Ok(())
    })?;
    // Вне блокировки. Вызов ещё держит экран, другие ЦП-ядра работают.
    #[cfg(debug_assertions)]
    if !fill
        && crate::bootargs::service_mode()
        && crate::bootargs::selftests() & crate::bootargs::SELFTEST_FBPANIC != 0
    {
        panic!("самопроверка: возврат экрана от fbterm");
    }
    Ok([0; 4])
}
