// SPDX-License-Identifier: Apache-2.0
//! echo — эхо-сервер IPC в отдельном процессе (веха M2.4). Запускает его init из
//! загрузочного пакета и передаёт capabilities: журнал и точку входа. Ничего другого
//! процесс не получает — окружающей власти нет (раздел 10).
//!
//! Отвечает меткой + 1, словами + 1 и бэджем клиента в последнем слове. Метка
//! `0xffff_0001` — ответить и завершиться; `0xffff_0002` — завершиться без ответа. Метки
//! capabilities (ADR 036) — для проверки их переноса init'ом.
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::AtomicU32;

use aid_abi::{DEBUG_WRITE_MAX, Error, obj, rights, sys};
use aid_sys::{IpcRet, decimal, exit, ipc, ipc_caps, ok, start_info, syscall, write};

const LABEL_STOP: u32 = 0xffff_0001;
const LABEL_DIE: u32 = 0xffff_0002;
/// Вернуть пришедшие capabilities ответом: x1 — сколько пришло, x2 — их типы (биты
/// `1 << obj`), за ними — они сами.
const LABEL_CAPS: u32 = 0xffff_0003;
/// Оставить пришедшие capabilities себе; ответ — как у `LABEL_CAPS`, но без них.
const LABEL_KEEP: u32 = 0xffff_0004;
/// Занять свою CSpace копиями журнала до отказа; x1 ответа — сколько копий вышло.
const LABEL_FILL: u32 = 0xffff_0005;
/// Вернуть пришедшие capabilities ответом сразу, ничего с ними не делая: круг замера обычного
/// пути IPC с переносом (AID Labs).
const LABEL_BOUNCE: u32 = 0xffff_0006;
/// Ждать на своём слове `WAIT_ADDR` со сроком x1 нс (значение совпадает — ждёт до срока); x1
/// ответа — статус ожидания: срок таймера на ЦП-ядре сервера взводится или нет (AUD-06).
const LABEL_WAIT: u32 = 0xffff_0007;

/// Писать в журнал до отказа бюджета процесса (ADR 059): вызов — событие `@flood k=<номер>` во
/// всю длину `DEBUG_WRITE_MAX`, номер растёт только с принятым вызовом; после первого отказа —
/// ещё попытки, всего `FLOOD_REFUSALS` отказов. Итог — `@budget accepted=<принято>` во всю длину
/// через `aid_sys::write` (ждёт пополнения). Ответ: x1 — принято, x2 — статус первого отказа, x3 —
/// отказов, x4 — статус записи итога. aidctl сверяет: событий `@flood` — по одному на принятый
/// вызов, с номерами меньше принятых (отказ ничего не вывел).
const LABEL_FLOOD: u32 = 0xffff_0008;
/// Одна строка журнала во всю длину сырым `DEBUG_WRITE` (ADR 059): ответ x1 — статус. Так init
/// видит бюджет нового процесса в слоте, где прежний echo бюджет исчерпал.
const LABEL_LOG_ONCE: u32 = 0xffff_0009;
/// Вернуть свои аргументы из стартового сообщения (ADR 061): x1 — длина, x2–x7 — первые 48 байт.
const LABEL_ARGS: u32 = 0xffff_000a;
/// Права своих capabilities (печать, ADR 061): x1 запроса — дескриптор или 0. Для 0 — пришедшие
/// в стартовом сообщении: ответ x1 — сколько их, x2–x7 — права первых шести по порядку
/// (`HANDLE_INSPECT`; отказ — `u64::MAX`); для дескриптора — x1 — статус `HANDLE_INSPECT`, x2 —
/// вид, x3 — права.
const LABEL_RIGHTS: u32 = 0xffff_000b;
/// Ответить и крутиться в EL0 без системных вызовов (Э3, ADR 062): такой процесс завершит только
/// `PROCESS_TERMINATE` — поток не ждёт в ядре и сам не выйдет.
const LABEL_SPIN: u32 = 0xffff_000c;
/// Завершить себя `PROCESS_TERMINATE` по своей capability: x1 запроса — её дескриптор, x2 — код.
/// Удалось — потоки снимаются, ответа нет; нет — ответ x1 — статус.
const LABEL_TERMINATE_SELF: u32 = 0xffff_000d;
/// Роли записей стартового сообщения (ADR 063): ответ x1 — сколько записей, x2 — роли словом
/// (`role::with` по порядку записей), x3 — виды первых четырёх записей по 16 бит.
const LABEL_ROLES: u32 = 0xffff_000e;
const LABEL_UCB: u32 = 0xffff_000f;
const LABEL_EXTENDED: u32 = 0xffff_0010;
/// Попыток после первого отказа (повтор без пополнения бюджета не возвращает).
const FLOOD_REFUSALS: u64 = 8;
/// Вызовов не больше: без бюджета флуд кончится здесь.
const FLOOD_MAX: u64 = 256;

/// Слово для `LABEL_WAIT`: всегда 0, будить его некому.
static IDLE_WORD: AtomicU32 = AtomicU32::new(0);

/// `LABEL_FLOOD`: (принято, статус первого отказа, отказов, статус итога).
fn flood(log: u64) -> [u64; 4] {
    let mut line = [b'.'; DEBUG_WRITE_MAX];
    let (mut accepted, mut first, mut refusals) = (0u64, 0u64, 0u64);
    while accepted < FLOOD_MAX && refusals < FLOOD_REFUSALS {
        let mut num = [0u8; 20];
        let head = [b"@flood k=", decimal(accepted, &mut num).as_bytes(), b" "];
        let mut at = 0;
        for part in head {
            line[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        let r = syscall(sys::DEBUG_WRITE, [log, line.as_ptr() as u64, line.len() as u64, 0]);
        if r[0] == 0 {
            accepted += 1;
            continue;
        }
        if first == 0 {
            first = r[0];
        }
        refusals += 1;
        if r[0] as i64 != Error::WouldBlock.status() {
            break;
        }
    }
    // Итог — тоже во всю длину: он дороже остатка бюджета после отказа, и `aid_sys::write`
    // сначала получит `WOULD_BLOCK` — проверяется её ожидание пополнения.
    let mut num = [0u8; 20];
    let head = [b"@budget accepted=", decimal(accepted, &mut num).as_bytes(), b" "];
    let mut text = [b'.'; DEBUG_WRITE_MAX];
    let mut at = 0;
    for part in head {
        text[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    let done = core::str::from_utf8(&text).map_or(u64::MAX, |t| write(log, t)[0]);
    [accepted, first, refusals, done]
}

/// Пришедшие capabilities: сколько и каких типов (биты `1 << obj`). Уведомлению с номером
/// `i` среди них — сигнал `1 << i`: так видно, что объект в руках сервера тот самый.
fn touch(r: &IpcRet) -> (usize, u64) {
    let at = usize::from(r.words()).min(r.w.len());
    let n = usize::from(r.caps()).min(r.w.len() - at);
    let mut kinds = 0;
    for (i, &h) in r.w[at..at + n].iter().enumerate() {
        let k = syscall(sys::HANDLE_INSPECT, [h, 0, 0, 0]);
        if !ok(k) {
            continue;
        }
        kinds |= 1 << k[1];
        if k[1] == u64::from(obj::NOTIFICATION) {
            syscall(sys::NOTIFY_SIGNAL, [h, 1 << i, 0, 0]);
        }
    }
    (n, kinds)
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на стартовое сообщение (его кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(ep)) = (info.find(obj::LOG), info.find(obj::ENDPOINT)) else {
        exit(91)
    };
    let (log, ep) = (u64::from(log), u64::from(ep));
    write(log, "echo: процесс запущен, жду вызовов");
    let mut r = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    loop {
        if r.status != 0 {
            exit(if r.status == Error::PeerClosed.status() {
                0
            } else {
                1
            });
        }
        match r.label() {
            #[cfg(debug_assertions)]
            aid_abi::vm::STEPS_LABEL => {
                use aid_abi::vm;
                let result = aid_sys::syscall8(
                    sys::ASPACE_MAP,
                    [
                        r.w[0],
                        r.w[1],
                        vm::STEPS_BASE,
                        0,
                        vm::STEPS_LEN,
                        vm::PROT_READ | vm::PROT_WRITE | vm::POPULATE,
                        0,
                        0,
                    ],
                );
                // Контрольный прогон должен завершить процесс в точке
                // вытеснения до того, как этот вызов вернётся.
                exit(if ok(result) { 75 } else { 76 });
            }
            LABEL_EXTENDED => {
                let extra = r.extra_words();
                for i in 0..extra {
                    let Some(v) = aid_sys::ucb::load(i) else {
                        exit(93);
                    };
                    if !aid_sys::ucb::store(i, !v) {
                        exit(94);
                    }
                }
                let head = aid_abi::ipc::MsgInfo {
                    label: LABEL_EXTENDED + 1,
                    words: r.words(),
                    caps: r.caps(),
                };
                r = aid_sys::ipc_extended(sys::IPC_REPLY_RECV, ep, head, r.w, extra);
            }
            LABEL_UCB => {
                let old = aid_sys::ucb_address();
                let [status, va, size, _] = aid_sys::call1(sys::THREAD_UCB, 0);
                let after = aid_sys::ucb_address();
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_UCB+1, 5, [status, old, after, va, size, 0, 0]);
            }
            LABEL_STOP => {
                ipc(sys::IPC_REPLY, 0, LABEL_STOP, 0, [0; 7]);
                exit(0)
            }
            LABEL_DIE => exit(7),
            label @ (LABEL_CAPS | LABEL_KEEP) => {
                let (n, kinds) = touch(&r);
                let back = if label == LABEL_CAPS {
                    n.min(usize::from(aid_abi::ipc::CAPS_MAX))
                } else {
                    0
                };
                let at = usize::from(r.words());
                let mut w = [n as u64, kinds, 0, 0, 0, 0, 0];
                w[2..2 + back].copy_from_slice(&r.w[at..at + back]);
                r = ipc_caps(sys::IPC_REPLY_RECV, ep, label + 1, 2, back as u8, w);
            }
            LABEL_BOUNCE => {
                let at = usize::from(r.words()).min(r.w.len());
                let n = usize::from(r.caps())
                    .min(r.w.len() - at)
                    .min(usize::from(aid_abi::ipc::CAPS_MAX));
                let mut w = [0u64; 7];
                w[..n].copy_from_slice(&r.w[at..at + n]);
                r = ipc_caps(sys::IPC_REPLY_RECV, ep, LABEL_BOUNCE + 1, 0, n as u8, w);
            }
            LABEL_FLOOD => {
                let w = flood(log);
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_FLOOD + 1, 4, [w[0], w[1], w[2], w[3], 0, 0, 0]);
            }
            LABEL_LOG_ONCE => {
                let mut line = [b'.'; DEBUG_WRITE_MAX];
                line[..7].copy_from_slice(b"@probe ");
                let st = syscall(sys::DEBUG_WRITE, [log, line.as_ptr() as u64, line.len() as u64, 0])[0];
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_LOG_ONCE + 1, 1, [st, 0, 0, 0, 0, 0, 0]);
            }
            LABEL_ARGS => {
                let a = info.args();
                let mut w = [a.len() as u64, 0, 0, 0, 0, 0, 0];
                for (i, b) in a.iter().take(48).enumerate() {
                    w[1 + i / 8] |= u64::from(*b) << (8 * (i % 8));
                }
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_ARGS + 1, 7, w);
            }
            LABEL_RIGHTS => {
                let mut w = [0u64; 7];
                if r.w[0] == 0 {
                    w[0] = info.count as u64;
                    for (i, c) in info.caps[..info.count].iter().take(6).enumerate() {
                        let [st, _, rights, _] = syscall(sys::HANDLE_INSPECT, [u64::from(c.handle), 0, 0, 0]);
                        w[1 + i] = if st == 0 { rights } else { u64::MAX };
                    }
                } else {
                    let [st, kind, rights, _] = syscall(sys::HANDLE_INSPECT, [r.w[0], 0, 0, 0]);
                    w[..3].copy_from_slice(&[st, kind, rights]);
                }
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_RIGHTS + 1, 7, w);
            }
            LABEL_ROLES => {
                let caps = &info.caps[..info.count];
                let roles = caps.iter().enumerate().fold(0u32, |w, (i, c)| aid_abi::role::with(w, i, c.role));
                let kinds = caps.iter().take(4).enumerate().fold(0u64, |w, (i, c)| w | u64::from(c.kind) << (16 * i));
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_ROLES + 1, 3, [info.count as u64, u64::from(roles), kinds, 0, 0, 0, 0]);
            }
            LABEL_SPIN => {
                ipc(sys::IPC_REPLY, 0, LABEL_SPIN + 1, 0, [0; 7]);
                loop {
                    core::hint::spin_loop();
                }
            }
            LABEL_TERMINATE_SELF => {
                let st = syscall(sys::PROCESS_TERMINATE, [r.w[0], r.w[1], 0, 0])[0];
                if st == 0 {
                    // Код процесса уже записан вызовом; этот — не в счёт.
                    exit(0);
                }
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_TERMINATE_SELF + 1, 1, [st, 0, 0, 0, 0, 0, 0]);
            }
            LABEL_WAIT => {
                let st = syscall(
                    sys::WAIT_ADDR,
                    [IDLE_WORD.as_ptr() as u64, 0, r.w[0], 0],
                )[0];
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_WAIT + 1, 1, [st, 0, 0, 0, 0, 0, 0]);
            }
            LABEL_FILL => {
                let mut n = 0;
                while ok(syscall(
                    sys::HANDLE_DUP,
                    [log, u64::from(rights::SAME), 0, 0],
                )) {
                    n += 1;
                }
                r = ipc(
                    sys::IPC_REPLY_RECV,
                    ep,
                    LABEL_FILL + 1,
                    1,
                    [n, 0, 0, 0, 0, 0, 0],
                );
            }
            label => {
                let mut w = r.w;
                for x in &mut w[..6] {
                    *x = x.wrapping_add(1);
                }
                w[6] = r.badge;
                r = ipc(sys::IPC_REPLY_RECV, ep, label.wrapping_add(1), 7, w);
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
