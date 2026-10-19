//! Исключения как сообщения (раздел 8.4, веха M2.5).
//!
//! Исключение потока в EL0 (кроме системного вызова и ленивой FP-ловушки) не завершает
//! процесс сразу: поток приостанавливается, и ядро от его имени делает `call` в точку
//! входа обработчика — сначала обработчика потока, иначе процесса. Регистры потока при
//! этом не трогаются (сообщение лежит в TCB), чтобы его можно было продолжить. Ответ
//! обработчика: `RESUME` — продолжить (можно с другим адресом и стеком), `TERMINATE` —
//! завершить процесс с кодом. Без обработчика, а также если обработчик исчез, не
//! ответив, процесс завершается.
#![forbid(unsafe_code)]

use core::sync::atomic::Ordering;

use aid_abi::exception::{LABEL, RESUME};
use aid_abi::ipc::MsgInfo;

use crate::ipc::{self, Msg};
use crate::{mm, process, sched, thread, wait};

/// Код завершения процесса, чьё исключение никто не обработал.
pub const UNHANDLED: i64 = -11;

/// Поставить обработчик потока или процесса (`ep` — `None` снимает). Ссылка на точку
/// входа держится, пока обработчик стоит. Завершённому потоку или процессу обработчик не
/// остаётся: его уже забыли (`forget_*`), и ссылка бы потерялась.
pub fn set(target: Target, ep: Option<(u32, u64)>) {
    let (new_ep, new_badge) = ep.unwrap_or((thread::NONE, 0));
    let slot = match target {
        Target::Thread(tid) => thread::get(tid).map(|t| (&t.exc_ep, &t.exc_badge)),
        Target::Process(pid) => process::get(pid).map(|p| (&p.exc_ep, &p.exc_badge)),
    };
    let Some((slot, badge)) = slot else {
        return;
    };
    if new_ep != thread::NONE {
        ipc::retain(new_ep);
    }
    badge.store(new_badge, Ordering::Relaxed);
    let old = slot.swap(new_ep, Ordering::AcqRel);
    if old != thread::NONE {
        ipc::release(old);
    }
    // Уже забыт — забрать поставленное обратно. Каждая перестановка забирает ровно то
    // значение, которое получила, поэтому двойного освобождения нет.
    let gone = match target {
        Target::Thread(tid) => thread::get(tid)
            .is_none_or(|t| matches!(t.state(), thread::State::Dead | thread::State::Free)),
        Target::Process(pid) => !process::get(pid).is_some_and(process::Process::accepts_caps),
    };
    if gone {
        let cur = slot.swap(thread::NONE, Ordering::AcqRel);
        if cur != thread::NONE {
            ipc::release(cur);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Target {
    Thread(u32),
    Process(u32),
}

/// Обработчик для исключения потока: его собственный, иначе процесса.
fn handler_of(tid: u32, pid: u32) -> Option<(u32, u64)> {
    let t = thread::get(tid)?;
    match t.exc_ep.load(Ordering::Acquire) {
        thread::NONE => {
            let p = process::get(pid)?;
            match p.exc_ep.load(Ordering::Acquire) {
                thread::NONE => None,
                ep => Some((ep, p.exc_badge.load(Ordering::Relaxed))),
            }
        }
        ep => Some((ep, t.exc_badge.load(Ordering::Relaxed))),
    }
}

/// Регистры исключения потока для сообщения обработчику (их снимает вход в ядро).
#[derive(Clone, Copy, Debug)]
pub struct Regs {
    pub esr: u64,
    pub elr: u64,
    pub far: u64,
    pub sp: u64,
}

/// Исключение текущего потока: отдать обработчику. `false` — обработчика нет (или его
/// точка входа уже закрыта): решать вызывающему.
pub fn deliver(tid: u32, pid: u32, regs: Regs, ec: u64) -> bool {
    let Some((ep, badge)) = handler_of(tid, pid) else {
        return false;
    };
    let info = MsgInfo::new(LABEL | ec as u32, 5);
    let words = [regs.esr, regs.elr, regs.far, regs.sp, u64::from(pid), 0, 0];
    let mut stored = [0u64; 8];
    stored[..7].copy_from_slice(&words);
    stored[7] = info.encode();
    thread::set_exc_msg(tid, stored);
    if let Some(t) = thread::get(tid) {
        t.in_exception.store(true, Ordering::Release);
    }
    let msg = Msg { info, words };
    match ipc::send_from_kernel(ep, badge, tid, msg) {
        Ok(()) => true,
        Err(_) => {
            if let Some(t) = thread::get(tid) {
                t.in_exception.store(false, Ordering::Release);
            }
            false
        }
    }
}

/// Сообщение об исключении забранного потока (для очереди отправителей).
pub fn stored_msg(c: &wait::Claimed) -> Msg {
    let m = thread::exc_msg(c.tid());
    let mut words = [0u64; 7];
    words.copy_from_slice(&m[..7]);
    Msg {
        info: MsgInfo::decode(m[7]).unwrap_or_default(),
        words,
    }
}

/// Ответ обработчика забранному потоку (ещё в ожидании): применить решение.
pub fn on_reply(mut c: wait::Claimed, msg: &Msg) {
    let Some(t) = thread::get(c.tid()) else {
        wait::abandon(c);
        return;
    };
    t.in_exception.store(false, Ordering::Release);
    let pid = t.process.load(Ordering::Relaxed);
    if msg.info.label == RESUME {
        let (pc, sp) = (msg.words[0], msg.words[1]);
        let top = 1u64 << mm::state().va_bits;
        let pc_ok = pc == 0 || (pc.is_multiple_of(4) && pc < top);
        let sp_ok = sp == 0 || (sp.is_multiple_of(16) && sp <= top);
        if pc_ok && sp_ok {
            let f = c.frame();
            if pc != 0 {
                f.elr = pc;
            }
            if sp != 0 {
                f.sp_el0 = sp;
            }
            wait::finish(c);
            return;
        }
        terminate(c, pid, UNHANDLED);
        return;
    }
    terminate(c, pid, msg.words[0] as i64);
}

/// Обработчик исчез, не ответив: процесс забранного потока завершается.
pub fn abandoned(c: wait::Claimed) {
    let pid = thread::get(c.tid()).map_or(0, |t| {
        t.in_exception.store(false, Ordering::Release);
        t.process.load(Ordering::Relaxed)
    });
    terminate(c, pid, UNHANDLED);
}

/// Завершить процесс забранного потока: сам поток снимается вместе с остальными.
fn terminate(c: wait::Claimed, pid: u32, code: i64) {
    let tid = c.tid();
    match wait::ready(c) {
        Ok(r) => r.release(),
        Err(c) => wait::abandon(c),
    }
    process::kill(pid, code);
    // Процесс мог уже завершаться — тогда kill его потоков не трогает: снять и этот.
    sched::kill(tid);
}

/// Поток ушёл: его обработчик больше не нужен.
pub fn forget_thread(tid: u32) {
    if let Some(t) = thread::get(tid) {
        let ep = t.exc_ep.swap(thread::NONE, Ordering::AcqRel);
        if ep != thread::NONE {
            ipc::release(ep);
        }
    }
}

/// Процесс разобран: его обработчик больше не нужен.
pub fn forget_process(pid: u32) {
    if let Some(p) = process::get(pid) {
        let ep = p.exc_ep.swap(thread::NONE, Ordering::AcqRel);
        if ep != thread::NONE {
            ipc::release(ep);
        }
    }
}
