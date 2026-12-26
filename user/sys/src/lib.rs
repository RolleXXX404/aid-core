// SPDX-License-Identifier: Apache-2.0
//! aid-sys — «сырые» системные вызовы AID для программ EL0 (раздел 19.6): обёртки над
//! `svc #0`, IPC, стартовое сообщение, вывод в журнал без `core::fmt` (его таблицы vtable
//! — лишние релокации и объём).
#![no_std]

pub mod io;
pub mod message;
pub mod runtime;
pub mod session;
pub mod ucb;
pub mod wasm;

use core::arch::asm;

use aid_abi::ipc::MsgInfo;
use aid_abi::{DEBUG_WRITE_MAX, Error, StartInfo, log, sys};

/// Системный вызов: номер (и метка) в x8, аргументы x0–x7; ответ — x0–x3.
pub fn syscall8(n: u64, a: [u64; 8]) -> [u64; 4] {
    let (r0, r1, r2, r3): (u64, u64, u64, u64);
    // SAFETY: `svc #0` — вход в ядро по ABI AID (раздел 19.1); ядро сохраняет все
    // регистры, кроме результатов x0–x7.
    unsafe {
        asm!(
            "svc #0",
            in("x8") n,
            inlateout("x0") a[0] => r0,
            inlateout("x1") a[1] => r1,
            inlateout("x2") a[2] => r2,
            inlateout("x3") a[3] => r3,
            inlateout("x4") a[4] => _,
            inlateout("x5") a[5] => _,
            inlateout("x6") a[6] => _,
            inlateout("x7") a[7] => _,
            options(nostack),
        )
    };
    [r0, r1, r2, r3]
}

/// Системный вызов с аргументами x0–x3.
pub fn syscall(n: u64, a: [u64; 4]) -> [u64; 4] {
    syscall8(n, [a[0], a[1], a[2], a[3], 0, 0, 0, 0])
}

pub fn call1(n: u64, a0: u64) -> [u64; 4] {
    syscall(n, [a0, 0, 0, 0])
}

/// Успех вызова.
pub fn ok(r: [u64; 4]) -> bool {
    r[0] == 0
}

/// Вызов вернул именно эту ошибку.
pub fn failed_with(r: [u64; 4], e: Error) -> bool {
    r[0] as i64 == e.status()
}

/// Новый дескриптор из ответа (0 — вызов не удался).
pub fn new_handle(r: [u64; 4]) -> u64 {
    if ok(r) { r[1] } else { 0 }
}

/// Ответ IPC: статус, слова x1–x7, метка (x8) и бэдж отправителя (x9).
#[derive(Clone, Copy, Debug)]
pub struct IpcRet {
    pub status: i64,
    pub w: [u64; 7],
    pub x8: u64,
    pub badge: u64,
}

impl IpcRet {
    #[inline(always)]
    pub fn label(&self) -> u32 {
        MsgInfo::decode_extended(self.x8)
            .unwrap_or_default()
            .0
            .label
    }

    /// Слов данных в сообщении.
    #[inline(always)]
    pub fn words(&self) -> u8 {
        MsgInfo::decode_extended(self.x8)
            .unwrap_or_default()
            .0
            .words
    }

    /// Capabilities в сообщении: их номера — в словах сразу за данными.
    #[inline(always)]
    pub fn caps(&self) -> u8 {
        MsgInfo::decode_extended(self.x8).unwrap_or_default().0.caps
    }

    /// Число дополнительных слов в UCB получателя.
    #[inline(always)]
    pub fn extra_words(&self) -> usize {
        if self.status != 0 {
            return 0;
        }
        usize::from(MsgInfo::decode_extended(self.x8).unwrap_or_default().1)
    }
}

/// Вызов с полным набором регистров IPC: x8 — номер и метка, x0 — дескриптор,
/// x1–x7 — слова; ядро пишет x0–x9.
pub fn ipc_raw(x8: u64, x0: u64, w: [u64; 7]) -> IpcRet {
    let (r0, r1, r2, r3, r4, r5, r6, r7, r8, r9): (
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
    );
    // SAFETY: `svc #0` по ABI AID; для IPC ядро пишет x0–x9.
    unsafe {
        asm!(
            "svc #0",
            inlateout("x8") x8 => r8,
            inlateout("x0") x0 => r0,
            inlateout("x1") w[0] => r1,
            inlateout("x2") w[1] => r2,
            inlateout("x3") w[2] => r3,
            inlateout("x4") w[3] => r4,
            inlateout("x5") w[4] => r5,
            inlateout("x6") w[5] => r6,
            inlateout("x7") w[6] => r7,
            lateout("x9") r9,
            options(nostack),
        )
    };
    IpcRet {
        status: r0 as i64,
        w: [r1, r2, r3, r4, r5, r6, r7],
        x8: r8,
        badge: r9,
    }
}

/// Ноль до успешного `THREAD_UCB`. Значение обновляет ядро при
/// каждом возврате в EL0, включая переключение на быстром пути IPC.
pub fn ucb_address() -> u64 {
    let va;
    // SAFETY: читается доступный в EL0 регистр вызывающего потока.
    unsafe { asm!("mrs {}, tpidrro_el0", out(reg) va, options(nostack, preserves_flags)) }
    va
}

/// IPC с меткой `label` и `words` словами.
pub fn ipc(nr: u64, h: u64, label: u32, words: u8, w: [u64; 7]) -> IpcRet {
    ipc_raw(MsgInfo::new(label, words).encode() | nr, h, w)
}

/// IPC с `words` словами данных и `caps` capabilities: их номера — в словах сразу за
/// данными, и они перемещаются получателю (ADR 036).
pub fn ipc_caps(nr: u64, h: u64, label: u32, words: u8, caps: u8, w: [u64; 7]) -> IpcRet {
    ipc_raw(MsgInfo { label, words, caps }.encode() | nr, h, w)
}

/// Дополнительные слова берутся из UCB текущего потока (`ucb::store`).
pub fn ipc_extended(nr: u64, h: u64, info: MsgInfo, w: [u64; 7], extra: usize) -> IpcRet {
    let Some(header) = info.encode_extended(extra) else {
        return IpcRet {
            status: Error::InvalidArgs.status(),
            x8: 0,
            badge: 0,
            w: [0; 7],
        };
    };
    ipc_raw(header | nr, h, w)
}

/// Строка в журнал (`DEBUG_WRITE`, ADR 059): кусками до `DEBUG_WRITE_MAX` по границам знаков;
/// ядро принимает начало куска (x1) — остаток идёт следующим вызовом. Бюджет процесса исчерпан
/// (`WOULD_BLOCK`) — подождать пополнения и повторить: у послушной программы ничего не теряется.
/// Ответ — итог последнего вызова (другой отказ обрывает запись).
pub fn write(log: u64, s: &str) -> [u64; 4] {
    let mut rest = s;
    loop {
        let mut cut = rest.len().min(DEBUG_WRITE_MAX);
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        let r = syscall(sys::DEBUG_WRITE, [log, rest.as_ptr() as u64, cut as u64, 0]);
        if failed_with(r, Error::WouldBlock) {
            // Строки журнала из куска — чуть больше двух его длин: столько ведро и наберёт.
            pause((2 * cut as u64 + 128) * 1_000_000_000 / log::RATE);
            continue;
        }
        let took = r[1] as usize;
        match rest.get(took..) {
            Some(tail) if ok(r) && took != 0 && !tail.is_empty() => rest = tail,
            _ => return r,
        }
    }
}

/// Подождать `ns` без часов: `WAIT_ADDR` со сроком на своём слове (будить его некому).
fn pause(ns: u64) {
    let word = core::sync::atomic::AtomicU32::new(0);
    syscall(sys::WAIT_ADDR, [word.as_ptr() as u64, 0, ns.max(1), 0]);
}

/// Завершить поток (последний поток — и процесс) с кодом `code`.
pub fn exit(code: u64) -> ! {
    call1(sys::THREAD_EXIT, code);
    loop {
        core::hint::spin_loop();
    }
}

/// Десятичная запись числа в буфер.
pub fn decimal(mut v: u64, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("?")
}

/// Строка из частей одним вызовом (чтобы строки разных программ не перемешивались).
pub fn write_parts(log: u64, parts: &[&str]) {
    let mut line = [0u8; 256];
    let mut len = 0;
    for part in parts {
        for &b in part.as_bytes() {
            if len < line.len() {
                line[len] = b;
                len += 1;
            }
        }
    }
    let text = match core::str::from_utf8(&line[..len]) {
        Ok(text) => text,
        // Обрезано посреди символа — до последнего целого.
        Err(e) => core::str::from_utf8(&line[..e.valid_up_to()]).unwrap_or("?"),
    };
    write(log, text);
}

/// Стартовое сообщение по адресу из x0 точки входа.
///
/// # Safety
/// `start` — адрес, переданный ядром в x0: `StartInfo::BYTES` читаемых байт.
pub unsafe fn start_info(start: *const u8) -> Option<StartInfo> {
    // SAFETY: условия — в контракте.
    let bytes = unsafe { core::slice::from_raw_parts(start, StartInfo::BYTES) };
    StartInfo::from_bytes(bytes)
}

/// Свой дескриптор вида `kind` с правами `need` (все биты) — по `HANDLE_LIST` (ADR 061): так
/// программа находит capability, отданную ей после запуска (`HANDLE_GIVE`). Нет — `None`.
pub fn find_handle(kind: u16, need: u32) -> Option<u64> {
    use aid_abi::handle_list::RECORD;
    let mut buf = [0u8; RECORD * 16];
    let mut cursor = 0u64;
    loop {
        let [st, n, next, _] =
            syscall(sys::HANDLE_LIST, [buf.as_mut_ptr() as u64, buf.len() as u64, cursor, 0]);
        if st != 0 {
            return None;
        }
        let (records, _) = buf[..(n as usize * RECORD).min(buf.len())].as_chunks::<RECORD>();
        for rec in records {
            let h = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            let k = u16::from_le_bytes([rec[4], rec[5]]);
            let r = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
            if k == kind && r & need == need {
                return Some(u64::from(h));
            }
        }
        if next == 0 {
            return None;
        }
        cursor = next;
    }
}

/// Подождать `ns` наносекунд по часам `clock` (`CLOCK_SLEEP`).
pub fn sleep(clock: u64, ns: u64) -> [u64; 4] {
    syscall(sys::CLOCK_SLEEP, [clock, ns, 0, 0])
}

/// Кольцо AID Rings (11.4) со стороны программы: SQ и CQ в отображённом объекте памяти.
/// Хвост SQ и голову CQ ведёт программа — их копии у обёртки, поэтому обёртка на кольцо
/// одна; ядро ведёт голову SQ и хвост CQ. Одновременную подачу из двух потоков ядро
/// отвергает (`BUSY`).
pub struct Ring {
    pub handle: u64,
    base: *mut u8,
    entries: u32,
    sq_tail: u32,
    cq_head: u32,
}

impl Ring {
    /// Обёртка над кольцом `handle` на `entries` заявок.
    ///
    /// # Safety
    /// `base` — отображение (чтение и запись) объекта памяти, на котором создано кольцо,
    /// не меньше `ring::bytes(entries)` байт; другие обёртки этого кольца не пишут.
    pub unsafe fn new(handle: u64, base: *mut u8, entries: u32) -> Ring {
        Ring {
            handle,
            base,
            entries,
            sq_tail: 0,
            cq_head: 0,
        }
    }

    /// Обёртка над кольцом, которым уже пользовались (другой процесс, прежняя обёртка): хвост
    /// SQ и голова CQ — из заголовка кольца.
    ///
    /// # Safety
    /// Как у `new`; прежняя обёртка кольца больше не пишет.
    pub unsafe fn attach(handle: u64, base: *mut u8, entries: u32) -> Ring {
        // SAFETY: условия `new` — в контракте.
        let mut r = unsafe { Ring::new(handle, base, entries) };
        let load = |w: usize| r.word(w).load(core::sync::atomic::Ordering::Acquire);
        (r.sq_tail, r.cq_head) = (load(aid_abi::ring::SQ_TAIL), load(aid_abi::ring::CQ_HEAD));
        r
    }

    fn word(&self, offset: usize) -> &core::sync::atomic::AtomicU32 {
        // SAFETY: заголовок кольца — в отображении (контракт `new`), слова выровнены на
        // 4; ядро пишет их одновременно — доступ только атомарный.
        unsafe { core::sync::atomic::AtomicU32::from_ptr(self.base.add(offset).cast()) }
    }

    /// Свободных мест в SQ.
    pub fn sq_space(&self) -> u32 {
        let head = self
            .word(aid_abi::ring::SQ_HEAD)
            .load(core::sync::atomic::Ordering::Acquire);
        self.entries - self.sq_tail.wrapping_sub(head).min(self.entries)
    }

    /// Поставить заявку, не входя в ядро; `false` — SQ полна.
    pub fn push(&mut self, sqe: &aid_abi::ring::Sqe) -> bool {
        self.push_batch(core::slice::from_ref(sqe))
    }

    /// Опубликовать весь пакет одной записью хвоста, в том числе
    /// при переходе через ноль. Опрос не увидит префикс LINK | UNDO.
    /// При отказе ни одна ячейка не изменяется.
    pub fn push_batch(&mut self, entries: &[aid_abi::ring::Sqe]) -> bool {
        if entries.len() > self.sq_space() as usize {
            return false;
        }
        for sqe in entries {
            let at = aid_abi::ring::sq_offset(self.sq_tail & (self.entries - 1));
            let words = sqe.to_words();
            // SAFETY: свободное место SQ внутри отображения (контракт
            // new), выровнено на 64. Чтение ядром — после общего Release.
            unsafe {
                core::ptr::copy_nonoverlapping(words.as_ptr(), self.base.add(at).cast(), words.len())
            };
            self.sq_tail = self.sq_tail.wrapping_add(1);
        }
        self.word(aid_abi::ring::SQ_TAIL)
            .store(self.sq_tail, core::sync::atomic::Ordering::Release);
        true
    }

    /// Войти в ядро: подать до `to_submit` заявок, ждать `min_complete` завершений
    /// (`timeout_ns` — 0 без таймаута). x1 ← подано, x2 ← завершений в CQ.
    /// Режим опроса на ЦП-ядре `core` (`ANY_CORE` — выйти): `RING_POLL`.
    pub fn poll(&self, ctl: u64, core: u64, idle_ns: u64) -> [u64; 4] {
        syscall(sys::RING_POLL, [self.handle, ctl, core, idle_ns])
    }

    /// Опрашивающее ЦП-ядро уснуло — его надо разбудить входом в кольцо.
    pub fn need_wakeup(&self) -> bool {
        // Хвост SQ записан до чтения флага: пара с барьером ядра между флагом и хвостом.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.word(aid_abi::ring::SQ_FLAGS)
            .load(core::sync::atomic::Ordering::Acquire)
            & aid_abi::ring::NEED_WAKEUP
            != 0
    }

    /// После подачи в режиме опроса: разбудить ЦП-ядро, если оно уснуло.
    pub fn kick(&self) {
        if self.need_wakeup() {
            self.enter(0, 0, 0);
        }
    }

    pub fn enter(&self, to_submit: u32, min_complete: u32, timeout_ns: u64) -> [u64; 4] {
        syscall(
            sys::RING_ENTER,
            [
                self.handle,
                u64::from(to_submit),
                u64::from(min_complete),
                timeout_ns,
            ],
        )
    }

    /// Следующее завершение, если есть.
    pub fn pop(&mut self) -> Option<aid_abi::ring::Cqe> {
        let tail = self
            .word(aid_abi::ring::CQ_TAIL)
            .load(core::sync::atomic::Ordering::Acquire);
        if tail == self.cq_head {
            return None;
        }
        let at = aid_abi::ring::cq_offset(self.entries, self.cq_head & (2 * self.entries - 1));
        let mut words = [0u64; aid_abi::ring::CQE_WORDS];
        // SAFETY: завершение — внутри отображения (контракт `new`), выровнено на 32; ядро
        // его не трогает, пока голова CQ не сдвинута.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.base.add(at).cast(),
                words.as_mut_ptr(),
                words.len(),
            )
        };
        self.cq_head = self.cq_head.wrapping_add(1);
        self.word(aid_abi::ring::CQ_HEAD)
            .store(self.cq_head, core::sync::atomic::Ordering::Release);
        Some(aid_abi::ring::Cqe::from_words(&words))
    }

    /// Отменить ждущие заявки с меткой `user_data`; x1 ← отменено.
    pub fn cancel(&self, user_data: u64) -> [u64; 4] {
        syscall(sys::RING_CANCEL, [self.handle, user_data, 0, 0])
    }

    /// Группа `group` из `count` буферов по `size` байт с адреса `base`.
    pub fn buffers(&self, group: u64, base: u64, size: u64, count: u64) -> [u64; 4] {
        syscall8(
            sys::RING_BUFFERS,
            [self.handle, group, base, size, count, 0, 0, 0],
        )
    }

    /// Вернуть буферы группы `group` с маской `mask`.
    pub fn buf_return(&self, group: u64, mask: u64) -> [u64; 4] {
        syscall(sys::RING_BUF_RETURN, [self.handle, group, mask, 0])
    }

    /// Положить в слот `slot` копию capability `handle` (0 — очистить слот); в операциях
    /// кольца она доступна как `ring::FIXED | slot`.
    pub fn register(&self, slot: u64, handle: u64) -> [u64; 4] {
        syscall(sys::RING_REGISTER, [self.handle, slot, handle, 0])
    }

    /// Завершений, потерянных из-за полной CQ.
    pub fn overflow(&self) -> u32 {
        self.word(aid_abi::ring::OVERFLOW)
            .load(core::sync::atomic::Ordering::Acquire)
    }
}
