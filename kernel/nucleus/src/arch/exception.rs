// SPDX-License-Identifier: Apache-2.0
//! Исключения (раздел 6.2): кадр, расшифровка ESR, диспетчер.

use core::mem::{offset_of, size_of};

use crate::{panic, selftest};

/// Состояние, сохранённое vectors.S при входе в исключение.
#[repr(C)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp_el0: u64,
    pub elr: u64,
    pub spsr: u64,
    pub esr: u64,
    pub far: u64,
    /// Указатель данных потока задаёт EL0. Ядро его не разыменовывает.
    pub tpidr_el0: u64,
    reserved: u64,
    /// Запись кадра {x29, ELR + 4}: через неё бэктрейс проходит сквозь исключение.
    pub fp_rec: [u64; 2],
}

impl TrapFrame {
    pub const ZERO: TrapFrame = TrapFrame {
        x: [0; 31],
        sp_el0: 0,
        elr: 0,
        spsr: 0,
        esr: 0,
        far: 0,
        tpidr_el0: 0,
        reserved: 0,
        fp_rec: [0; 2],
    };
}

// vectors.S сохраняет x0–x29 парами с шагом 16 и x30 по смещению 240.
const _: () = assert!(offset_of!(TrapFrame, sp_el0) == 248);
const _: () = assert!(size_of::<TrapFrame>().is_multiple_of(16));

/// Класс исключения «инструкция BRK из AArch64».
pub const EC_BRK64: u64 = 0x3c;

/// Вектор, через который пришло исключение.
#[derive(Clone, Copy, Debug)]
pub struct Vector {
    /// EL таблицы векторов (1 или 2).
    pub el: u8,
    /// Номер вектора 0..15.
    pub index: u8,
}

impl Vector {
    pub const fn from_kind(kind: u64) -> Self {
        Vector {
            el: (kind >> 8) as u8,
            index: (kind & 0xf) as u8,
        }
    }

    pub const fn is_sync(self) -> bool {
        self.index & 3 == 0
    }

    pub const fn class(self) -> &'static str {
        match self.index & 3 {
            0 => "синхронное",
            1 => "IRQ",
            2 => "FIQ",
            _ => "SError",
        }
    }

    pub const fn source(self) -> &'static str {
        match self.index >> 2 {
            0 => "текущий EL, SP_EL0",
            1 => "текущий EL, SP_ELx",
            2 => "нижний EL, AArch64",
            _ => "нижний EL, AArch32",
        }
    }
}

/// Название класса исключения (ESR.EC).
pub const fn ec_name(ec: u64) -> &'static str {
    match ec {
        0x00 => "неизвестная причина (UDF или неопределённая инструкция)",
        0x01 => "ловушка WFI/WFE",
        0x07 => "обращение к FP/SIMD (ловушка CPACR/CPTR)",
        0x0d => "исключение BTI",
        0x0e => "недопустимое состояние исполнения",
        0x15 => "SVC из AArch64",
        0x16 => "HVC из AArch64",
        0x17 => "SMC из AArch64",
        0x18 => "ловушка MSR/MRS",
        0x19 => "обращение к SVE",
        0x1c => "сбой проверки PAC",
        0x1d => "обращение к SME",
        0x20 => "Instruction Abort с нижнего EL",
        0x21 => "Instruction Abort в текущем EL",
        0x22 => "невыровненный PC",
        0x24 => "Data Abort с нижнего EL",
        0x25 => "Data Abort в текущем EL",
        0x26 => "невыровненный SP",
        0x27 => "исключение MOPS",
        0x2c => "исключение FP",
        0x2d => "исключение GCS",
        0x2f => "SError",
        0x30 | 0x31 => "аппаратная точка останова",
        0x32 | 0x33 => "пошаговое исполнение",
        0x34 | 0x35 => "точка наблюдения",
        0x3c => "инструкция BRK",
        _ => "иная причина",
    }
}

/// Расшифровка FSC (ISS[5:0]) у Data/Instruction Abort.
pub const fn fault_status(fsc: u64) -> &'static str {
    match fsc {
        0x00..=0x03 => "ошибка размера адреса",
        0x04..=0x07 => "ошибка трансляции",
        0x09..=0x0b => "флаг доступа",
        0x0d..=0x0f => "нарушение прав",
        0x10 => "синхронная внешняя ошибка",
        0x11 => "сбой проверки тега MTE",
        0x21 => "ошибка выравнивания",
        0x30 => "конфликт TLB",
        _ => "иная ошибка",
    }
}

/// Переполнение стека ЦП-ядра: вход исключения увидел указатель стека `sp` в защитной
/// половине и перешёл на запасной стек (vectors.S, ADR 039). `fp` — цепочка кадров
/// прерванного кода.
#[unsafe(no_mangle)]
extern "C" fn aid_stack_overflow(sp: u64, elr: u64, far: u64, fp: u64) -> ! {
    panic::stack_overflow(sp, elr, far, fp)
}

/// Диспетчер исключений в ядре (текущий EL); зовётся из vectors.S.
#[unsafe(no_mangle)]
extern "C" fn aid_exception(frame: &mut TrapFrame, kind: u64) {
    let vector = Vector::from_kind(kind);
    // IRQ в ядре (простой ЦП-ядра) — к контроллеру прерываний.
    if vector.index == 5 {
        crate::irq::handle();
        return;
    }
    if vector.is_sync() {
        let ec = (frame.esr >> 26) & 0x3f;
        if ec == EC_BRK64 && frame.esr & 0xffff == u64::from(selftest::BRK_IMM) {
            selftest::on_brk();
            frame.elr += 4;
            return;
        }
    }
    panic::exception(frame, vector)
}

/// Исключение из EL0: регистры уже лежат в TCB текущего потока, работаем на стеке
/// ЦП-ядра. Возвращает кадр потока, в который вернуться, — возможно, другого (6.1).
/// Кадр передаётся сырым указателем: поток может завершиться, и его TCB — уйти другому.
#[unsafe(no_mangle)]
extern "C" fn aid_user_exception(frame: *mut TrapFrame, kind: u64) -> *mut TrapFrame {
    // Поток может смениться, сам обработчик остаётся на исходном ЦП.
    let here = crate::percore::here().expect("вход из EL0 без номера ЦП");
    let entry = crate::sched::metrics::from_user(here, frame);
    let next = if Vector::from_kind(kind).index == 8
        && let Some(next) = crate::user::fast_syscall(&entry)
    {
        next
    } else {
        user_exception_slow(entry, kind)
    };
    next.frame(here)
}

/// Обычный путь исключения из EL0 — отдельной функцией: его пролог (большой кадр стека,
/// все сохраняемые регистры) не должен доставаться быстрому пути IPC.
#[inline(never)]
fn user_exception_slow(entry: crate::sched::Entered, kind: u64) -> crate::sched::Selected {
    let here = entry.here();
    let frame = entry.frame();
    let vector = Vector::from_kind(kind);
    #[cfg(debug_assertions)]
    let vector = if vector.index == 8
        && crate::bootargs::selftests() & crate::bootargs::SELFTEST_SERROR != 0
    {
        // Только проверка диспетчера. Доставка аппаратного сигнала
        // не моделируется. Кадр получен при настоящем входе из EL0.
        crate::kprintln!("@aid:injection name=serror input=synthetic");
        // SAFETY: единственный владелец кадра текущего потока до выхода
        // из диспетчера. Тест завершает машину, кадр не возобновляется.
        unsafe {
            (*frame).esr = 0x2f << 26;
            (*frame).far = 0;
        }
        Vector { index: 11, ..vector }
    } else {
        vector
    };
    match vector.index {
        8 => crate::user::on_sync(entry),
        9 => crate::irq::handle(),
        // Асинхронная ошибка могла быть вызвана более ранним обращением
        // ядра или устройства. ELR не указывает на виновный процесс.
        11 | 15 => {
            // SAFETY: кадр текущего потока на этом ЦП-ядре, переключения
            // не будет. panic::exception не возвращает управление.
            panic::exception(unsafe { &*frame }, vector)
        }
        _ => crate::user::on_async(frame, vector),
    }
    crate::user::deferred_work();
    crate::sched::next_frame(here)
}
