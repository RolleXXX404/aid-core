// SPDX-License-Identifier: Apache-2.0
//! Общие операции init и супервизора с процессами, пулами, сроками и IPC.

use aid_abi::{Error, port, process_state, rights, sys, thread_state};
use aid_sys::{call1, new_handle, ok, syscall, syscall8};
use core::sync::atomic::{AtomicU64, Ordering};

pub fn dup(h: u64, mask: u32) -> [u64; 4] {
    syscall(sys::HANDLE_DUP, [h, u64::from(mask), 0, 0])
}

pub fn close(h: u64) -> [u64; 4] {
    call1(sys::HANDLE_CLOSE, h)
}

/// Корневой пул программ (ADR 057) — из стартового сообщения.
pub static ROOT_POOL: AtomicU64 = AtomicU64::new(0);

pub fn pool() -> u64 {
    ROOT_POOL.load(Ordering::Relaxed)
}

/// Объект памяти с корневого пула: весь размер оплачен при создании.
pub fn memobj(size: u64) -> [u64; 4] {
    syscall(sys::MEMOBJ_CREATE, [pool(), size, 0, 0])
}

/// Дочерний пул с лимитом `limit`, мягким лимитом `soft` и квотами `quota`.
pub fn pool_create(parent: u64, limit: u64, soft: u64, quota: &[u32]) -> [u64; 4] {
    syscall8(
        sys::POOL_CREATE,
        [
            parent,
            limit,
            soft,
            quota.as_ptr() as u64,
            quota.len() as u64,
            0,
            0,
            0,
        ],
    )
}

/// Пул программы из пакета (`spawn`): 16 МиБ и квоты на её собственные объекты — процесс
/// (она сама), потоки, объекты памяти, IPC и события; дочерних пулов программам из пакета не
/// нужно.
pub const CHILD_LIMIT: u64 = 16 << 20;

/// Однопоточные драйверы и tty. Память очередей оплачена отдельно.
pub const DAEMON_LIMIT: u64 = 2 << 20;

pub const CHILD_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 8, 16, 8, 8, 8, 4, 4, 4, 4, 4, 0];

/// Пул оболочки режима службы (кошелёк администратора, ADR 061): её объекты — процесс, поток,
/// порт сеанса, каналы конвейера (на k звеньев — k − 1 между ними, k − 1 потоков ошибок, вывод
/// последнего и подсеанс) и пулы на запуск — и квоты этих пулов: до четырёх звеньев (ADR 063), у последнего —
/// `RUN_QUOTA` оболочки [1, 2, 4, 1, 2, 2, 2, 1, 1, 1, 1, 0], у прочих — то же без порта (они
/// ждут на уведомлении). Квоты вырезаются у корня (ADR 057): у программ режима службы они — по
/// делу, а не с запасом, иначе стек на три терминала не уместится в таблицы объектов ядра
/// (портов в системе — 16, каналов — 64, процессов — 32). Память — пулы четырёх звеньев по 4 МиБ
/// и своя.
pub const SHELL_LIMIT: u64 = 20 << 20;

pub const SHELL_QUOTA: [u32; aid_abi::pool::KINDS] = [5, 9, 16, 4, 8, 16, 8, 4, 2, 4, 4, 4];

/// Сервер терминалов: процесс, главный поток, порт; каналы оплачивает и передаёт родитель.
pub const TTY_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];

/// Драйвер консоли режима службы: процесс, главный поток, уведомление (`vcon`) или порт (`uart`, `kbd`);
/// очереди и каналы поступают извне.
pub const DRIVER_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0];

pub fn now(clock: u64) -> u64 {
    call1(sys::CLOCK_READ, clock)[1]
}

/// Подождать `ns`: сон по часам (`CLOCK_SLEEP`) оставляет ЦП-ядро другим потокам. Срок не
/// взвёлся (квота таймеров ЦП-ядра) — уступать ЦП-ядро до срока.
pub fn sleep_ns(clock: u64, ns: u64) {
    // Сторож среды взведён (режим службы, ADR 060): спать кусками не длиннее четверти срока,
    // гладя его перед каждым — долгие паузы и ожидания службы его не будят.
    let ms = WDOG_MS.load(Ordering::Relaxed);
    if WDOG_POWER.load(Ordering::Relaxed) != 0 && ms != 0 {
        let chunk = (ms * 1_000_000 / 4).max(1_000_000);
        let mut left = ns;
        while left > 0 {
            pet();
            let step = left.min(chunk);
            sleep_once(clock, step);
            left -= step;
        }
        pet();
        return;
    }
    sleep_once(clock, ns);
}

pub fn sleep_once(clock: u64, ns: u64) {
    let t0 = now(clock);
    if !ok(aid_sys::sleep(clock, ns)) {
        while now(clock).saturating_sub(t0) < ns {
            call1(sys::THREAD_YIELD, 0);
        }
    }
}

/// Дождаться завершения потоков (не дольше 10 с).
pub fn wait_dead(clock: u64, handles: &[u64]) -> bool {
    wait_dead_bounded(clock, handles, 10_000_000_000)
}

/// `wait_dead` с явным сроком: для фаззера он зависит от его бюджета (прогон длиннее 10 с).
pub fn wait_dead_bounded(clock: u64, handles: &[u64], bound_ns: u64) -> bool {
    let t0 = now(clock);
    loop {
        if handles
            .iter()
            .all(|&h| call1(sys::THREAD_INFO, h)[1] == thread_state::DEAD)
        {
            return true;
        }
        if now(clock).saturating_sub(t0) > bound_ns {
            return false;
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

/// Дождаться, пока поток заснёт в ожидании (до 2 с). Синхронизация по состоянию, а не по
/// времени: под TCG пауза хоста растягивает любой фиксированный сон, и поток мог ещё не
/// дойти до ожидания.
pub fn wait_blocked(clock: u64, th: u64) -> bool {
    let t0 = now(clock);
    loop {
        if call1(sys::THREAD_INFO, th)[1] == thread_state::BLOCKED {
            return true;
        }
        if now(clock).saturating_sub(t0) > 2_000_000_000 {
            return false;
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

/// Запустить программу пакета, переместив в неё `caps`; `sc` — контекст главного потока.
pub fn spawn(pkg: u64, name: &str, caps: &[u32], sc: u64) -> [u64; 4] {
    spawn_failing(pkg, name, caps, sc, 0)
}

/// `spawn` с отказом на шаге `fault` (`spawn_fault`; 0 — без отказа): отладочное ядро
/// откажет там по заказу, release-ядро на заказ ответит `NOT_SUPPORTED`. Программе — свой
/// дочерний пул (ADR 057): первым из перемещаемых; не запустилась — пул закрывается.
pub fn spawn_failing(pkg: u64, name: &str, caps: &[u32], sc: u64, fault: u64) -> [u64; 4] {
    spawn_with(pkg, name, caps, sc, fault, CHILD_LIMIT, &CHILD_QUOTA)
}

/// `spawn_failing` с лимитом и квотами пула программы.
pub fn spawn_with(
    pkg: u64,
    name: &str,
    caps: &[u32],
    sc: u64,
    fault: u64,
    limit: u64,
    quota: &[u32],
) -> [u64; 4] {
    spawn_with_args(pkg, name, caps, sc, fault, limit, quota, 0, 0)
}

/// Печать всех перемещаемых (`spawn_with_args`): маска шире любого массива.
pub const SEAL_ALL: u16 = u16::MAX;

/// Права программы на её пул (`spawn_with_args`): всё, кроме TERMINATE (ADR 062).
pub const PROGRAM_POOL: u32 =
    rights::DUPLICATE | rights::TRANSFER | rights::INSPECT | rights::WRITE | rights::MANAGE;

/// `spawn_with` с блоком аргументов по адресу `args` (x7 `PROCESS_SPAWN`, ADR 061; 0 — без них) и
/// маской запечатанных `seal` (ADR 061) по всему массиву: бит 0 — пул программы, бит i + 1 —
/// `caps[i]`; биты за числом перемещаемых отбрасываются.
#[allow(clippy::too_many_arguments)]
pub fn spawn_with_args(
    pkg: u64,
    name: &str,
    caps: &[u32],
    sc: u64,
    fault: u64,
    limit: u64,
    quota: &[u32],
    args: u64,
    seal: u16,
) -> [u64; 4] {
    spawn_pooled(pkg, name, caps, sc, fault, limit, quota, args, seal, false).0
}

/// `spawn_with_args`, а пул программы остаётся и у родителя — со всеми правами, TERMINATE в том числе
/// (ADR 062, В-Э3-1): по нему завершается всё дерево программы (оболочка и её потомки — дерево
/// сеанса). Ответ — ответ вызова и дескриптор пула (при отказе — 0).
pub fn spawn_tree(
    pkg: u64,
    name: &str,
    caps: &[u32],
    limit: u64,
    quota: &[u32],
    args: u64,
    seal: u16,
) -> ([u64; 4], u64) {
    spawn_pooled(pkg, name, caps, 0, 0, limit, quota, args, seal, true)
}

/// Запуск программы на своём дочернем пуле; `keep` — оставить родителю дескриптор пула (иначе он
/// закрыт ещё до запуска: пул держит сама программа).
#[allow(clippy::too_many_arguments)]
pub fn spawn_pooled(
    pkg: u64,
    name: &str,
    caps: &[u32],
    sc: u64,
    fault: u64,
    limit: u64,
    quota: &[u32],
    args: u64,
    seal: u16,
    keep: bool,
) -> ([u64; 4], u64) {
    let mut all = [0u32; aid_abi::SPAWN_CAPS_MAX];
    if caps.len() >= all.len() {
        return ([Error::InvalidArgs.status() as u64, 0, 0, 0], 0);
    }
    let p = pool_create(pool(), limit, 0, quota);
    if !ok(p) {
        return (p, 0);
    }
    // Программе — её пул без TERMINATE (ADR 062): завершить своё поддерево (и себя) ей нечем.
    let own = new_handle(dup(p[1], PROGRAM_POOL));
    let kept = if keep { p[1] } else { 0 };
    if !keep {
        close(p[1]);
    }
    if own == 0 {
        close(kept);
        return ([Error::NoResources.status() as u64, 0, 0, 0], 0);
    }
    let n = caps.len() + 1;
    all[0] = own as u32;
    all[1..n].copy_from_slice(caps);
    let seal = seal & ((1u32 << n) - 1) as u16;
    let r = spawn_raw_sealed(pkg, name, &all[..n], sc, fault, args, seal);
    if !ok(r) {
        close(own);
        close(kept);
        return (r, 0);
    }
    (r, kept)
}

/// `spawn_raw_args` с маской запечатанных `seal` в x4 (ADR 061: бит i — `caps[i]` придёт без
/// TRANSFER).
pub fn spawn_raw_sealed(
    pkg: u64,
    name: &str,
    caps: &[u32],
    sc: u64,
    fault: u64,
    args: u64,
    seal: u16,
) -> [u64; 4] {
    syscall8(
        sys::PROCESS_SPAWN,
        [
            pkg,
            name.as_ptr() as u64,
            name.len() as u64,
            caps.as_ptr() as u64,
            aid_abi::seal::spawn_count(caps.len(), seal),
            sc,
            fault,
            args,
        ],
    )
}

/// Дождаться завершения процесса и вернуть его код. Поток помечается мёртвым чуть
/// раньше, чем завершается разбор процесса на его ЦП-ядре, — ждать состояния процесса.
pub fn process_code(clock: u64, proc_h: u64, th: u64) -> Option<i64> {
    if !wait_dead(clock, &[th]) {
        return None;
    }
    let t0 = now(clock);
    loop {
        let [st, state, code, _] = call1(sys::PROCESS_INFO, proc_h);
        if st != 0 {
            return None;
        }
        if state == process_state::DEAD {
            return Some(code as i64);
        }
        if now(clock).saturating_sub(t0) > 10_000_000_000 {
            return None;
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

/// Сторож пользовательской среды (ADR 060): capability `Power` для `WATCHDOG_PET` и срок, мс;
/// 0 — сторож не взведён или служба его не гладит (`aid.init.stall=1`).
pub static WDOG_POWER: AtomicU64 = AtomicU64::new(0);

pub static WDOG_MS: AtomicU64 = AtomicU64::new(0);

/// Погладить сторожа среды, если обслуживание включено.
pub fn pet() {
    let p = WDOG_POWER.load(Ordering::Relaxed);
    if p != 0 {
        let _ = syscall(sys::WATCHDOG_PET, [p, 0, 0, 0]);
    }
}

/// Значение параметра `key=<значение>` из строки параметров ядра (копия — в `buf`).
pub fn arg_value<'a>(key: &str, buf: &'a mut [u8; 1024]) -> Option<&'a str> {
    let [st, len, _, _] = syscall(
        sys::SYSTEM_ARGS,
        [buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0],
    );
    if st != 0 {
        return None;
    }
    let text = core::str::from_utf8(buf.get(..len as usize)?).ok()?;
    text.split_ascii_whitespace()
        .find_map(|t| t.strip_prefix(key)?.strip_prefix('='))
}

/// Параметр `arg` есть в строке параметров ядра (`SYSTEM_ARGS`).
pub fn has_arg(arg: &str) -> bool {
    let mut buf = [0u8; 1024];
    let [st, len, _, _] = syscall(
        sys::SYSTEM_ARGS,
        [buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0],
    );
    st == 0
        && core::str::from_utf8(buf.get(..len as usize).unwrap_or(&[]))
            .is_ok_and(|a| a.split_ascii_whitespace().any(|t| t == arg))
}

/// Число параметра `key=<число>` из строки параметров ядра.
pub fn arg_number(key: &str) -> Option<u64> {
    let mut buf = [0u8; 1024];
    arg_value(key, &mut buf)?.parse().ok()
}

pub fn aspace_map(proc_h: u64, mo: u64, va: u64, off: u64, len: u64, prot: u64) -> [u64; 4] {
    syscall8(sys::ASPACE_MAP, [proc_h, mo, va, off, len, prot, 0, 0])
}

pub fn ch_write(end: u64, data: &[u8], caps: &[u32]) -> [u64; 4] {
    syscall8(
        sys::CHANNEL_WRITE,
        [
            end,
            data.as_ptr() as u64,
            data.len() as u64,
            caps.as_ptr() as u64,
            caps.len() as u64,
            0,
            0,
            0,
        ],
    )
}

pub fn ch_read(end: u64, buf: &mut [u8], caps: &mut [u32], flags: u64) -> [u64; 4] {
    syscall8(
        sys::CHANNEL_READ,
        [
            end,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            caps.as_mut_ptr() as u64,
            caps.len() as u64,
            flags,
            0,
            0,
        ],
    )
}

/// Пакет порта `p` (срок — `timeout_ns`): (статус, ключ, сигналы, счётчик, значение).
pub fn port_wait(p: u64, timeout_ns: u64) -> (i64, u64, u16, u16, u32) {
    let [st, key, info, _] = syscall(sys::PORT_WAIT, [p, timeout_ns, 0, 0]);
    (
        st as i64,
        key,
        port::signals(info),
        port::count(info),
        port::value(info),
    )
}
