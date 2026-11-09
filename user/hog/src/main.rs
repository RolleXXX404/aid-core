//! hog — программа-пожиратель (раздел 7.2, ADR 057): тратит свой пул до отказа и проверяет,
//! что отказ приходит ровно у лимита и квот, а не раньше и не позже. init запускает её с пулом,
//! вырезанным почти из всего свободного у корневого пула программ, и, пока она держит всё,
//! проверяет, что ядро и сам init продолжают работать.
//!
//! Capabilities: пул (первым — к нему привязан процесс), журнал, конец канала отчёта;
//! свой процесс (MANAGE) init присылает первым сообщением канала — с ним объекты отображаются и
//! заполняются (`POPULATE`: кадры уже оплачены при создании объекта, таблицы страниц
//! списываются с того же пула).
//!
//! Отчёт — сообщение в канал: пять слов `[код, лимит, занято, точек входа, потоков]`; затем
//! программа ждёт ответа init (пустое сообщение) и выходит с тем же кодом. Код 0 — все её
//! проверки прошли; иначе — номер первой проваленной.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use aid_abi::{Error, channel, obj, rights, sys, vm};
use aid_sys::{call1, decimal, exit, ok, start_info, syscall, syscall8, write, write_parts};

/// Окно отображений пожирателя.
const VA: u64 = vm::MAP_BASE;
/// Регионов процесса не больше 32 (`vm::MAX_REGIONS`): отображаются первые 24 объекта.
const MAPS: usize = 24;
/// Заполняется (`POPULATE`) не больше 512 МиБ: этого хватает, чтобы кадры пула программ
/// выдавались оплаченными целыми кусками, а прогон с ОЗУ в гигабайты не ждал, пока TCG
/// обнулит всё. Деньги тратятся до конца в любом случае.
const POPULATE_MAX: u64 = 512 << 20;
/// Объектов памяти не больше (квота пула — столько же): первый кусок — 1/64 лимита, дальше
/// куски вчетверо меньше, на каждом размере — меньше четырёх объектов.
const OBJS: usize = 128;

fn info(pool: u64) -> (u64, u64) {
    let r = syscall(sys::POOL_INFO, [pool, 0, 0, 0]);
    (r[1], r[2])
}

fn status(r: [u64; 4]) -> i64 {
    r[0] as i64
}

/// Свой процесс: init присылает его первым сообщением канала.
fn receive_self_proc(end: u64) -> u64 {
    let (mut buf, mut caps) = ([0u8; 8], [0u32; 1]);
    let r = syscall8(
        sys::CHANNEL_READ,
        [
            end,
            buf.as_mut_ptr() as u64,
            8,
            caps.as_mut_ptr() as u64,
            1,
            channel::WAIT,
            0,
            0,
        ],
    );
    if !ok(r) || r[2] != 1 {
        return 0;
    }
    let h = u64::from(caps[0]);
    let k = call1(sys::HANDLE_INSPECT, h);
    if ok(k) && k[1] as u16 == obj::PROCESS && k[2] as u32 & rights::MANAGE != 0 {
        h
    } else {
        0
    }
}

extern "C" fn idle(_: u64) -> ! {
    exit(0)
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на стартовое сообщение (его кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро.
    let Some(si) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(pool), Some(log), Some(end)) = (
        si.find(obj::POOL),
        si.find(obj::LOG),
        si.find(obj::CHANNEL),
    ) else {
        exit(91)
    };
    let (pool, log, end) = (u64::from(pool), u64::from(log), u64::from(end));
    let me = receive_self_proc(end);
    if me == 0 {
        exit(92);
    }
    write(log, "hog: трачу свой пул до отказа");
    let code = devour(pool, me, log);
    let (limit, used) = info(pool);
    let (eps, threads) = (count_endpoints(), count_threads(me));
    let report = [code, limit, used, eps, threads];
    let mut bytes = [0u8; 40];
    for (c, w) in bytes.chunks_mut(8).zip(report) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    let w = syscall8(
        sys::CHANNEL_WRITE,
        [end, bytes.as_ptr() as u64, 40, 0, 0, 0, 0, 0],
    );
    if !ok(w) {
        exit(93);
    }
    // Держим всё, пока init проверяет систему; его ответ — отпустить.
    let mut buf = [0u8; 8];
    syscall8(
        sys::CHANNEL_READ,
        [end, buf.as_mut_ptr() as u64, 8, 0, 0, channel::WAIT, 0, 0],
    );
    exit(code)
}

/// Потратить деньги пула объектами памяти (крупными, потом мельче), заполнив первые `MAPS`
/// из них; итог — код первой проваленной проверки (0 — всё верно).
fn devour(pool: u64, me: u64, log: u64) -> u64 {
    // Неожиданный отказ — в журнал: какой вызов, с каким статусом, на каком объекте.
    let note = |what: &str, st: i64, n: usize| {
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        write_parts(
            log,
            &[
                "hog: ",
                what,
                " — статус -",
                decimal(st.unsigned_abs(), &mut a),
                ", объект ",
                decimal(n as u64, &mut b),
            ],
        );
    };
    // Заполненные отображения: адрес и метка.
    let mut mapped = [(0u64, 0u64); MAPS];
    let (mut n, mut maps, mut va, mut populated) = (0usize, 0usize, VA, 0u64);
    let (limit, _) = info(pool);
    let mut size = (limit / 64 / vm::ALIGN * vm::ALIGN).max(32 << 20);
    loop {
        if n == OBJS {
            return 10;
        }
        let (_, before) = info(pool);
        let r = syscall(sys::MEMOBJ_CREATE, [pool, size, 0, 0]);
        if status(r) == Error::NoMemory.status() {
            // Отказ — без частичных изменений.
            if info(pool).1 != before {
                return 11;
            }
            if size == vm::ALIGN {
                break;
            }
            // Мельче вчетверо — по-прежнему кратно 64 КиБ (единица адресов и длин).
            size = (size / 4 / vm::ALIGN * vm::ALIGN).max(vm::ALIGN);
            continue;
        }
        if !ok(r) {
            note("MEMOBJ_CREATE", status(r), n);
            return 12;
        }
        n += 1;
        if info(pool).1 > limit {
            return 13;
        }
        // Заполнить: кадры оплачены при создании, таблицы — с того же пула (их может уже не
        // хватить — тогда отказ отображения без частичных изменений).
        if maps < MAPS && populated + size <= POPULATE_MAX {
            let m = syscall8(
                sys::ASPACE_MAP,
                [
                    me,
                    r[1],
                    va,
                    0,
                    size,
                    vm::PROT_READ | vm::PROT_WRITE | vm::POPULATE,
                    0,
                    0,
                ],
            );
            if ok(m) {
                // Страница — нулевая и записываемая.
                let p = va as *mut u64;
                // SAFETY: регион только что отображён на запись (POPULATE) и принадлежит нам.
                let fresh = unsafe { p.read_volatile() } == 0;
                // SAFETY: как выше.
                unsafe { p.write_volatile(0x4000 + n as u64) };
                if !fresh {
                    return 14;
                }
                mapped[maps] = (va, 0x4000 + n as u64);
                maps += 1;
                va += size;
                populated += size;
            } else if status(m) != Error::NoMemory.status() {
                note("ASPACE_MAP", status(m), n);
                return 15;
            }
        }
    }
    // Деньги кончились: свободного меньше цены самого малого объекта с таблицами под него.
    let (limit, used) = info(pool);
    if used > limit || limit - used >= 8 * vm::ALIGN {
        return 16;
    }
    // Заполненное читается (кадры не отняты).
    for &(at, mark) in &mapped[..maps] {
        // SAFETY: регион по `at` отображён (выше) и не снимался.
        if unsafe { (at as *const u64).read_volatile() } != mark {
            return 17;
        }
    }
    if maps == 0 {
        return 18;
    }
    0
}

/// Точки входа — до исчерпания квоты (NO_RESOURCES, не другой отказ); сколько вышло.
fn count_endpoints() -> u64 {
    let mut n = 0;
    loop {
        let r = call1(sys::ENDPOINT_CREATE, 0);
        if !ok(r) {
            return if status(r) == Error::NoResources.status() {
                n
            } else {
                u64::MAX
            };
        }
        n += 1;
    }
}

/// Потоки — до исчерпания квоты (не запускаются); сколько вышло.
fn count_threads(me: u64) -> u64 {
    let mut n = 0;
    loop {
        // Стек — любой годный адрес: поток не запускается.
        let r = syscall(sys::THREAD_CREATE, [me, idle as *const () as u64, 0x10_0000, 0]);
        if !ok(r) {
            return if status(r) == Error::NoResources.status() {
                n
            } else {
                u64::MAX
            };
        }
        n += 1;
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
