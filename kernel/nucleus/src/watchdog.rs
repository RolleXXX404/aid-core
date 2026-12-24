// SPDX-License-Identifier: Apache-2.0
//! Сторож пользовательской среды (В8, ADR 060, концепт 8.3): init в режиме службы «гладит»
//! сторожа (`WATCHDOG_PET`); не гладил дольше срока — ядро печатает `@aid:watchdog reason=user`,
//! аварийную сводку и хвост самописца, показывает журнал QR-кодами и перезагружается тёплым
//! сбросом (журнал в ОЗУ — с меткой `STATE_REBOOT`: `aid-boot` сохранит его и загрузит систему
//! снова).
//!
//! Срок — `aid.wdog=<с>|off`: в режиме службы по умолчанию 60 с, в режиме проверок сторож не
//! взводится. Взвод — при запуске init (ловится и init, который до первого `WATCHDOG_PET` не
//! дошёл); таймер — однократный, в очереди загрузочного ЦП-ядра: срабатывание сверяет срок с
//! последним поглаживанием и переставляет себя на `LAST_PET + срок` (периодического тика нет,
//! 9.8). Зависание ядра с замаскированными IRQ на загрузочном ЦП-ядре этот сторож не ловит —
//! это дело аппаратного сторожа (раздел 23).
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{arch, bootargs, kprintln, mmio::Window, racy::InitCell, timer};
use aid_bootinfo::early;

struct Early {
    control: Window,
    refresh: Window,
    active: AtomicBool,
}

static EARLY: InitCell<Early> = InitCell::new();

/// Вызывается после frames::init, пока окно устройств ещё можно расширять.
/// Владелец — только загрузчик, подтвердивший собственное включение WCS.EN.
pub fn adopt(armed: bool, args: &str) {
    let Some(seconds) = early::seconds(args) else {
        return;
    };
    if !armed {
        kprintln!("@aid:bootwatch state=unavailable");
        return;
    }
    let Some(control) = Window::map(early::CONTROL, early::FRAME) else {
        panic!("не удалось отобразить управление ранним сторожем SBSA");
    };
    if control.read32(0) & 1 == 0 {
        kprintln!("@aid:bootwatch state=inactive");
        return;
    }
    let Some(refresh) = Window::map(early::REFRESH, early::FRAME) else {
        control.write32(0, 0);
        arch::dsb_sy();
        panic!("не удалось отобразить обновление раннего сторожа SBSA");
    };
    if EARLY
        .set(Early {
            control,
            refresh,
            active: AtomicBool::new(true),
        })
        .is_err()
    {
        panic!("повторный приём сторожа SBSA");
    }
    progress();
    kprintln!("@aid:bootwatch state=armed stage_s={seconds}");
}

/// Только явные точки прогресса BSP. Обновление через WRR не может
/// снова запустить таймер, выключенный на другом ЦП-ядре при панике.
pub fn progress() {
    if let Some(w) = EARLY.get()
        && w.active.load(Ordering::Acquire)
    {
        w.refresh.write32(0, 0);
        arch::dsb_sy();
    }
}

/// При панике до приёма управления метка EARLY пуста. В частности,
/// до MMU нет обращения к виртуальному адресу или к RMW-атомику.
pub fn end_boot() {
    if let Some(w) = EARLY.get()
        && w.active.swap(false, Ordering::AcqRel)
    {
        w.control.write32(0, 0);
        arch::dsb_sy();
        if w.control.read32(0) & 1 != 0 {
            kprintln!("@aid:bootwatch state=disable_failed");
        } else {
            kprintln!("@aid:bootwatch state=disarmed");
        }
    }
}

/// Срок сторожа, такты счётчика (0 — не взведён).
static PERIOD: AtomicU64 = AtomicU64::new(0);
/// Счётчик последнего поглаживания.
static LAST_PET: AtomicU64 = AtomicU64::new(0);

/// Взвести сторожа при запуске init (на загрузочном ЦП-ядре): только режим службы и
/// `aid.wdog` не `off`.
pub fn arm() {
    let Some(secs) = bootargs::user_watchdog_s() else {
        return;
    };
    let freq = arch::counter_freq().max(1);
    LAST_PET.store(arch::counter(), Ordering::Release);
    PERIOD.store(freq.saturating_mul(u64::from(secs)), Ordering::Release);
    let ns = u64::from(secs).saturating_mul(1_000_000_000);
    if timer::add(ns, ns / 64, 0, on_timer).is_none() {
        PERIOD.store(0, Ordering::Release);
        kprintln!("Сторож среды не взведён: таймеров нет.");
        kprintln!("@aid:watchdog-off reason=no_timer");
        return;
    }
    kprintln!("Сторож среды: {secs} с — init в режиме службы обязан звать WATCHDOG_PET.");
    kprintln!("@aid:watchdog-arm reason=user after_s={secs}");
}

/// Срок сторожа, мс (0 — не взведён).
pub fn period_ms() -> u64 {
    let p = PERIOD.load(Ordering::Acquire);
    p.saturating_mul(1000) / arch::counter_freq().max(1)
}

/// `WATCHDOG_PET` (право проверено вызывающим): отметить поглаживание; ответ — срок, мс.
pub fn pet() -> u64 {
    if PERIOD.load(Ordering::Acquire) != 0 {
        LAST_PET.fetch_max(arch::counter(), Ordering::AcqRel);
    }
    period_ms()
}

/// Таймер сторожа: срок вышел — конец работы; нет — ждать до `LAST_PET + срок`.
fn on_timer(_: aid_time::TimerId, _: u64) {
    let period = PERIOD.load(Ordering::Acquire);
    if period == 0 {
        return;
    }
    let now = arch::counter();
    let last = LAST_PET.load(Ordering::Acquire);
    let since = now.saturating_sub(last);
    if since >= period {
        let freq = arch::counter_freq().max(1);
        crate::panic::user_watchdog_end(period / freq, since.saturating_mul(1000) / freq);
        return;
    }
    let at = last.saturating_add(period);
    if timer::add_at(timer::Class::Kernel, at, period / 64, 0, on_timer, 0).is_none() {
        PERIOD.store(0, Ordering::Release);
        kprintln!("@aid:watchdog-off reason=no_timer");
    }
}
