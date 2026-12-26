// SPDX-License-Identifier: Apache-2.0
//! fuzz — стресс системных вызовов AID над собственными объектами (раздел 21.4): ядро не
//! должно ни паниковать, ни терять объекты, ни отвечать статусом вне `Error`. Фаззер
//! «с состоянием»: он держит пул живых дескрипторов всех видов (каналы, уведомления, объекты
//! памяти, кольца, таймеры, порты, потоки, процессы, отзыватели, контексты планирования) и
//! строит последовательности вызовов, которые эти объекты используют, копируют (`HANDLE_DUP`
//! /`HANDLE_MINT`), передают, отзывают и закрывают, а не только случайные аргументы. Если init
//! передал фаззеру capability на него самого, фаззер ещё отображает память (настоящие кольца
//! с заявками, регионы `ASPACE_*`), создаёт потоки и процессы — почти весь ABI.
//!
//! Воспроизводимость: зерно — в строке `@fuzz` журнала; повтор прогона —
//! `AID_FUZZ_SEED=<зерно> cargo aidctl run` или `cargo aidctl fuzz --seed <зерно>`.
//! Бюджет и число заявок берутся из `AID_FUZZ_BUDGET_MS`/`AID_FUZZ_ITERS`, параллельные
//! потоки — из `AID_FUZZ_THREADS` (по умолчанию 0 — один поток, строгие проверки).
//!
//! Оракулы. Всегда: статус вызова — только 0 или код из `Error`; живость ядра и отсутствие
//! утечек проверяет init по счётчикам в конце работы (кольца, каналы, потоки, процессы,
//! страницы). В один поток (без гонок) ещё: закрытый дескриптор не должен работать, а
//! `*_CREATE`/`HANDLE_DUP` — возвращать годный дескриптор обещанного типа. Нарушение — выход
//! с ненулевым кодом (init это ловит).
#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aid_abi::ipc::MsgInfo;
use aid_abi::{Error, obj, rights, ring, sys, vm};
use aid_sys::{Ring, call1, decimal, exit, start_info, syscall, syscall8, write_parts};

/// Длительность прогона по умолчанию и предел вызовов (на случай, если программа закроет
/// себе часы). Переопределяются средой при сборке.
const DEFAULT_BUDGET_MS: u64 = 2_000;
const DEFAULT_ITERS: u64 = 300_000;
/// Дескрипторов в пуле аргументов.
const POOL: usize = 64;
const BUF_LEN: usize = 16 << 10;
/// Рабочих потоков не больше (стеки статические); каждый берёт свой кусок буфера.
const WORKERS_MAX: usize = 4;
const WORKER_STACK: usize = 12 << 10;
/// Заявок в выделенном кольце с настоящей подачей.
const RING_ENTRIES: u32 = 32;
/// Адрес выделенного кольца и окна случайных отображений (не пересекаются, оба — в окне
/// отображений `vm::MAP_BASE..MAP_END`, вне образа и стека программы).
const RING_VA: u64 = vm::MAP_BASE + (1 << 30);
const ASPACE_LO: u64 = vm::MAP_BASE + (16 << 30);
const ASPACE_SPAN: u64 = 8 << 30;

/// Вызовы без ожидания (ждущие берёт кольцо отдельно). У `CHANNEL_READ` и `RING_ENTER`
/// ожидание снимается в аргументах; `THREAD_START`, `PROCESS_SPAWN`, `DEBUG_WRITE` и ждущие
/// вызовы (IPC с ответом, `NOTIFY_WAIT`, `WAIT_ADDR`, `CLOCK_SLEEP`, `PORT_WAIT`) не берутся:
/// первые запустили бы чужой код, последние заняли бы поток навсегда.
const CALLS: &[u64] = &[
    sys::SYSTEM_INFO,
    sys::CLOCK_READ,
    sys::HANDLE_CLOSE,
    sys::HANDLE_DUP,
    sys::HANDLE_MINT,
    sys::HANDLE_INSPECT,
    sys::REVOKER_CREATE,
    sys::REVOKE,
    sys::TOPOLOGY_INFO,
    sys::THREAD_YIELD,
    sys::THREAD_INFO,
    sys::THREAD_CREATE,
    sys::SCHEDCTX_CREATE,
    sys::SCHEDCTX_CONFIGURE,
    sys::SCHEDCTX_BIND,
    sys::SCHEDCTX_INFO,
    sys::ENDPOINT_CREATE,
    sys::IPC_TRY_SEND,
    sys::IPC_REPLY,
    sys::NOTIFY_CREATE,
    sys::NOTIFY_SIGNAL,
    sys::WAKE_ADDR,
    sys::PROCESS_INFO,
    sys::SYSTEM_ARGS,
    sys::TRACE_INFO,
    sys::TRACE_CONTROL,
    sys::TRACE_CONSUMED,
    sys::CONSOLE_WRITE,
    sys::PROCESS_CREATE,
    sys::HANDLE_GIVE,
    sys::MEMOBJ_CREATE,
    sys::MEMOBJ_INFO,
    sys::MEMOBJ_DECOMMIT,
    sys::MEMOBJ_COMMIT,
    sys::MEMOBJ_RESIZE,
    sys::MEMOBJ_PAGED,
    sys::MEMOBJ_REQUEST,
    sys::MEMOBJ_SUPPLY,
    sys::MEMOBJ_MARK_CLEAN,
    sys::MEMOBJ_FAIL,
    sys::MEMOBJ_DETACH,
    sys::MEMOBJ_EVICT,
    sys::FB_CLAIM,
    sys::FB_INFO,
    sys::FB_PRESENT,
    sys::FB_FILL,
    sys::IRQ_VECTOR_BIND,
    sys::IRQ_VECTOR_INFO,
    sys::IRQ_VECTOR_ROUTE,
    sys::POOL_CREATE,
    sys::POOL_INFO,
    sys::CHANNEL_CREATE,
    sys::CHANNEL_WRITE,
    sys::CHANNEL_READ,
    sys::CHANNEL_BIND,
    sys::TIMER_CREATE,
    sys::TIMER_SET,
    sys::RING_CREATE,
    sys::RING_ENTER,
    sys::RING_CANCEL,
    sys::RING_BUFFERS,
    sys::RING_BUF_RETURN,
    sys::RING_REGISTER,
    sys::RING_POLL,
    sys::DMA_MAP,
    sys::DMA_UNMAP,
    sys::DMA_INFO,
    sys::DMA_BIND,
    sys::DMA_WATCH,
    sys::THREAD_UCB,
    sys::PCI_HOST_INFO,
    sys::PCI_ATTACH,
    sys::MMIO_REGION,
    sys::PORT_CREATE,
    sys::PORT_BIND,
    sys::PORT_QUEUE,
    sys::SYSTEM_SNAPSHOT,
    sys::LOG_READ,
    sys::WATCHDOG_PET,
    sys::HANDLE_LIST,
    sys::PROCESS_TERMINATE,
    sys::BOOTPKG_LIST,
];

// ───────────────────────── буфер и стеки ─────────────────────────

/// Буфер для аргументов-адресов: в него ядро пишет и из него читает. Главный поток берёт
/// первые 4 КиБ, рабочий `i` — свой кусок за ними (куски не пересекаются — без гонок за байты).
#[repr(align(16))]
struct Buf(UnsafeCell<[u8; BUF_LEN]>);

// SAFETY: потоки пишут в непересекающиеся куски буфера; ядро по адресам из аргументов — тоже
// в чужой кусок не пишет (адреса заявок — из кусков самих потоков).
unsafe impl Sync for Buf {}

static BUF: Buf = Buf(UnsafeCell::new([0; BUF_LEN]));

#[repr(C, align(16))]
struct Stack(UnsafeCell<[u8; WORKER_STACK]>);

// SAFETY: каждый стек отдаётся ровно одному рабочему потоку, другие его не трогают.
unsafe impl Sync for Stack {}

static STACKS: [Stack; WORKERS_MAX] =
    [const { Stack(UnsafeCell::new([0; WORKER_STACK])) }; WORKERS_MAX];

/// Кусок буфера рабочего потока, байт (у главного — 4 КиБ; длина-аргумент — не больше этого).
const BUF_CHUNK: usize = 2048;

/// Кусок буфера потока `w` (0 — главный): базовый адрес.
fn buf_base(w: usize) -> u64 {
    let base = BUF.0.get() as u64;
    if w == 0 {
        base
    } else {
        base + 4096 + (w as u64 - 1) * BUF_CHUNK as u64
    }
}

// ───────────────────────── общее состояние ─────────────────────────

/// Пул дескрипторов: слово = `(тип << 32) | дескриптор`; 0 — пусто. Дескриптор — 32 бита
/// (значения `FIXED`/`RESULT` колец здесь не хранятся). Доступ атомарный: рабочие потоки
/// гоняются за объектами (закрытие против использования), но не за память Rust.
static SLOTS: [AtomicU64; POOL] = [const { AtomicU64::new(0) }; POOL];
/// Зерно для рабочих потоков.
static SEED: AtomicU64 = AtomicU64::new(1);
/// Главный поток просит рабочих остановиться.
static STOP: AtomicBool = AtomicBool::new(false);
/// Часы (для срока рабочих) и крайний срок прогона, нс: по нему останавливаются и главный,
/// и рабочие — процесс разбирается около бюджета, даже если `STOP` запоздает между ЦП-ядрами.
static CLOCK_H: AtomicU64 = AtomicU64::new(0);
static DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);
/// Журнал, часы и capability на свой процесс — эти дескрипторы нужны до конца (итог, срок,
/// отображения); закрытие их как случайного аргумента пропускается, иначе поток (чаще
/// рабочий) оборвал бы прогон или итоговую строку `@fuzz` себе и другим.
static LOG_RAW: AtomicU64 = AtomicU64::new(0);
static CLOCK_RAW: AtomicU64 = AtomicU64::new(0);
static SELF_RAW: AtomicU64 = AtomicU64::new(0);
/// Свой пул (ADR 057): из него — объекты памяти и процессы; не закрывать.
static POOL_RAW: AtomicU64 = AtomicU64::new(0);
/// Диагностика и журнал с READ от init (ADR 060): копии в пуле вытесняются новыми объектами —
/// снимок и `LOG_READ` берут эти, если копий нет; не закрывать.
static DIAG_RAW: AtomicU64 = AtomicU64::new(0);
static KLOG_RAW: AtomicU64 = AtomicU64::new(0);
/// Счётчики (общие для всех потоков).
static N_CALLS: AtomicU64 = AtomicU64::new(0);
static N_OK: AtomicU64 = AtomicU64::new(0);
static N_MADE: AtomicU64 = AtomicU64::new(0);
static N_ODD: AtomicU64 = AtomicU64::new(0);
static N_BUG: AtomicU64 = AtomicU64::new(0);
/// Счёт по номерам вызовов (последняя ячейка — номера вне таблицы): всего и успешных.
const PER_NR: usize = sys::MEMOBJ_EVICT as usize + 2;
static PER_CALLS: [AtomicU64; PER_NR] = [const { AtomicU64::new(0) }; PER_NR];
static PER_OK: [AtomicU64; PER_NR] = [const { AtomicU64::new(0) }; PER_NR];

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

// ───────────────────────── среда сборки ─────────────────────────

fn env_u64(text: Option<&str>, default: u64) -> u64 {
    match text {
        Some(t) => t.bytes().try_fold(0u64, |v, b| {
            b.is_ascii_digit()
                .then(|| v.wrapping_mul(10).wrapping_add(u64::from(b - b'0')))
        }),
        None => None,
    }
    .filter(|&v| v != 0)
    .unwrap_or(default)
}

fn fixed_seed() -> Option<u64> {
    let text = option_env!("AID_FUZZ_SEED")?;
    text.bytes().try_fold(0u64, |v, b| {
        b.is_ascii_digit()
            .then(|| v.wrapping_mul(10).wrapping_add(u64::from(b - b'0')))
    })
}

fn budget_ns() -> u64 {
    env_u64(option_env!("AID_FUZZ_BUDGET_MS"), DEFAULT_BUDGET_MS) * 1_000_000
}

fn max_calls() -> u64 {
    env_u64(option_env!("AID_FUZZ_ITERS"), DEFAULT_ITERS)
}

fn want_threads() -> usize {
    (env_u64(option_env!("AID_FUZZ_THREADS"), 0) as usize).min(WORKERS_MAX)
}

/// Сколько потоков-однодневок проверяет зонд кода выхода.
const EXIT_PROBES: u64 = 400;
/// Однодневок, чей код зонд проверил, и расхождений кода.
static N_EXIT_CHECKED: AtomicU64 = AtomicU64::new(0);
static N_EXIT_MISMATCH: AtomicU64 = AtomicU64::new(0);

// ───────────────────────── генератор ─────────────────────────

/// xorshift64*: воспроизводим по зерну.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// Граничный аргумент: малое число, 0/1/страница±1/u32·u64 max, невыровненное, адрес ядра,
    /// адрес в своём буфере или сразу за ним, длина.
    fn arg(&mut self, buf: u64) -> u64 {
        let len = BUF_LEN as u64;
        match self.below(11) {
            0 | 1 => self.below(8),
            2 => [
                0,
                1,
                vm::ALIGN - 1,
                vm::ALIGN,
                vm::ALIGN + 1,
                u64::from(u32::MAX),
                u64::MAX,
                1 << 63,
            ][self.below(8) as usize],
            3 => self.next(),
            4 | 5 => buf + self.below(len.min(4096)),
            6 => self.below(len),
            7 => [
                0x10,
                0xffff_8000_0000_0000 | (self.next() & 0xffff_fff8),
                buf + len,
                self.next() & !0xfff,
            ][self.below(4) as usize],
            8 => ring::FIXED | self.below(ring::FIXED_MAX + 2),
            9 => ring::RESULT | self.below(2 * u64::from(ring::CHAIN_MAX)),
            _ => pick_any(self),
        }
    }

    /// Маска прав: часто `SAME` или настоящие права, иногда — мусор со старшими битами.
    fn mask(&mut self) -> u64 {
        match self.below(4) {
            0 => u64::from(rights::SAME),
            1 => u64::from(rights::ALL),
            2 => self.below(u64::from(rights::ALL) + 1),
            _ => self.next(),
        }
    }

    fn size(&mut self) -> u64 {
        [
            0,
            1,
            vm::ALIGN,
            vm::ALIGN + 1,
            64 << 10,
            256 << 10,
            self.next() & 0xf_ffff,
        ][self.below(7) as usize]
    }
}

// ───────────────────────── пул ─────────────────────────

fn pack(h: u64, kind: u16) -> u64 {
    (u64::from(kind) << 32) | (h & 0xffff_ffff)
}

/// Положить дескриптор типа `kind` в случайный слот (вытесненный закроет разбор процесса).
fn put(r: &mut Rng, h: u64, kind: u16) {
    if h != 0 {
        SLOTS[r.below(POOL as u64) as usize].store(pack(h, kind), Ordering::Relaxed);
        bump(&N_MADE);
    }
}

/// Любой дескриптор из пула (может быть 0).
fn pick_any(r: &mut Rng) -> u64 {
    SLOTS[r.below(POOL as u64) as usize].load(Ordering::Relaxed) & 0xffff_ffff
}

/// Дескриптор нужного типа, если есть, иначе любой: тогда операции чаще попадают в
/// настоящий объект и доходят до глубоких веток, а не отбиваются `WRONG_TYPE`.
fn pick_kind(r: &mut Rng, kind: u16) -> u64 {
    let start = r.below(POOL as u64) as usize;
    for k in 0..POOL {
        let v = SLOTS[(start + k) % POOL].load(Ordering::Relaxed);
        if (v >> 32) as u16 == kind && v & 0xffff_ffff != 0 {
            return v & 0xffff_ffff;
        }
    }
    let raw = match kind {
        obj::DIAG => DIAG_RAW.load(Ordering::Relaxed),
        obj::LOG => KLOG_RAW.load(Ordering::Relaxed),
        _ => 0,
    };
    if raw != 0 {
        return raw;
    }
    pick_any(r)
}

/// Убрать дескриптор из пула (после закрытия): протухший больше не выбирается.
fn forget(h: u64) {
    for s in &SLOTS {
        let v = s.load(Ordering::Relaxed);
        if v & 0xffff_ffff == h && v != 0 {
            let _ = s.compare_exchange(v, 0, Ordering::Relaxed, Ordering::Relaxed);
        }
    }
}

// ───────────────────────── один вызов ─────────────────────────

/// Тип объекта в первом аргументе вызова `nr` (0 — любой/нет).
fn primary(nr: u64) -> u16 {
    match nr {
        sys::CLOCK_READ => obj::CLOCK,
        sys::REVOKE => obj::REVOKER,
        sys::THREAD_INFO => obj::THREAD,
        sys::THREAD_CREATE | sys::PROCESS_INFO | sys::HANDLE_GIVE | sys::PROCESS_TERMINATE => obj::PROCESS,
        sys::MEMOBJ_CREATE | sys::MEMOBJ_PAGED | sys::PROCESS_CREATE | sys::POOL_CREATE | sys::POOL_INFO => obj::POOL,
        sys::SCHEDCTX_CONFIGURE => obj::SCHED_CONTROL,
        sys::SCHEDCTX_BIND | sys::SCHEDCTX_INFO => obj::SCHED_CTX,
        sys::IPC_TRY_SEND | sys::IPC_REPLY => obj::ENDPOINT,
        sys::NOTIFY_SIGNAL => obj::NOTIFICATION,
        sys::MEMOBJ_INFO | sys::MEMOBJ_DECOMMIT | sys::MEMOBJ_COMMIT | sys::MEMOBJ_RESIZE
        | sys::MEMOBJ_REQUEST | sys::MEMOBJ_SUPPLY | sys::MEMOBJ_MARK_CLEAN | sys::MEMOBJ_FAIL
        | sys::MEMOBJ_DETACH | sys::MEMOBJ_EVICT => {
            obj::MEMOBJ
        }
        sys::CHANNEL_WRITE | sys::CHANNEL_READ | sys::CHANNEL_BIND => obj::CHANNEL,
        sys::TIMER_SET => obj::TIMER,
        sys::RING_CREATE => obj::MEMOBJ,
        sys::RING_ENTER
        | sys::RING_CANCEL
        | sys::RING_BUFFERS
        | sys::RING_BUF_RETURN
        | sys::RING_REGISTER
        | sys::RING_POLL => obj::RING,
        sys::PORT_BIND | sys::PORT_QUEUE => obj::PORT,
        sys::DMA_MAP | sys::DMA_UNMAP | sys::DMA_INFO | sys::DMA_BIND | sys::DMA_WATCH => obj::DMA_DOMAIN,
        sys::MMIO_REGION | sys::PCI_HOST_INFO | sys::PCI_ATTACH => obj::MMIO,
        sys::TOPOLOGY_INFO => obj::TOPOLOGY,
        sys::SYSTEM_SNAPSHOT => obj::DIAG,
        sys::FB_CLAIM => obj::DEVICES,
        sys::IRQ_VECTOR_BIND | sys::IRQ_VECTOR_INFO | sys::IRQ_VECTOR_ROUTE => obj::INTERRUPT,
        sys::FB_INFO | sys::FB_PRESENT | sys::FB_FILL => obj::FRAMEBUFFER,
        sys::LOG_READ => obj::LOG,
        sys::WATCHDOG_PET => obj::POWER,
        _ => 0,
    }
}

/// Метка IPC в x8 для `IPC_TRY_SEND`/`IPC_REPLY` (ADR 036): через раз — случайная, с
/// дескрипторами пула в словах за данными, в том числе с неверными сочетаниями.
fn ipc_info(r: &mut Rng, nr: u64, a: &mut [u64; 8]) -> u64 {
    if !matches!(nr, sys::IPC_TRY_SEND | sys::IPC_REPLY) || r.below(2) == 0 {
        return 0;
    }
    let words = r.below(8) as u8;
    let caps = r.below(8) as u8;
    for k in 0..usize::from(caps) {
        if let Some(x) = a.get_mut(1 + usize::from(words) + k) {
            *x = pick_any(r);
        }
    }
    MsgInfo {
        label: r.next() as u32,
        words,
        caps,
    }
    .encode()
}

/// Собрать аргументы вызова `nr`: первый — чаще подходящий объект, остальные — структурные.
fn build_args(r: &mut Rng, buf: u64, nr: u64) -> ([u64; 8], u64) {
    let mut a = [0u64; 8];
    for x in a.iter_mut() {
        *x = r.arg(buf);
    }
    let pk = primary(nr);
    if pk != 0 && r.below(4) != 0 {
        a[0] = pick_kind(r, pk);
    }
    match nr {
        sys::HANDLE_DUP => a[1] = r.mask(),
        sys::HANDLE_MINT => {
            a[0] = pick_any(r);
            a[1] = r.mask();
            a[2] = if r.below(2) == 0 { 0 } else { r.next() };
            a[3] = if r.below(2) == 0 {
                0
            } else {
                pick_kind(r, obj::REVOKER)
            };
        }
        sys::SCHEDCTX_BIND => a[1] = pick_kind(r, obj::THREAD),
        sys::THREAD_CREATE => {
            // Поток создаётся незапущенным — запускать его (чужой код) фаззер не станет; но
            // годные вход/стек иногда дают успех и проверяют выделение слота потока.
            if r.below(2) == 0 {
                a[1] = 0x40_0000 & !3;
                a[2] = 0x7000_0000 & !15;
            }
        }
        // Имя — чаще допустимое (`[A-Za-z0-9_.-]`, 1..=16): иначе процессов в пуле почти не
        // будет; изредка один байт портится — проверка отказа (N2).
        sys::PROCESS_CREATE => {
            const OK: &[u8] = b"abcxyzABZ019_.-";
            let len = 1 + r.below(16) as usize;
            for i in 0..len {
                let mut b = OK[r.below(OK.len() as u64) as usize];
                if r.below(16) == 0 {
                    b = [b'\n', b' ', b'=', 0, 0xff][r.below(5) as usize];
                }
                // SAFETY: первые 16 байт своего куска буфера; его пишет только этот поток.
                unsafe { (buf as *mut u8).add(i).write(b) };
            }
            a[1] = buf;
            a[2] = if r.below(8) == 0 { r.below(20) } else { len as u64 };
        }
        sys::HANDLE_GIVE => a[1] = pick_any(r),
        sys::MEMOBJ_CREATE => {
            a[1] = r.size();
            a[2] = if r.below(8) == 0 { r.next() } else { 0 };
        }
        // Диапазоны — чаще кратные `vm::ALIGN` и внутри небольших объектов.
        sys::MEMOBJ_DECOMMIT | sys::MEMOBJ_COMMIT => {
            a[1] = r.below(4) * vm::ALIGN;
            a[2] = if r.below(4) == 0 { r.size() } else { (1 + r.below(3)) * vm::ALIGN };
            // x3 `DECOMMIT` — заказанная пауза отладочного ядра (`decommit_fault`): чаще 0, иначе
            // вызов почти всегда кончался бы `NOT_SUPPORTED` до проверки диапазона.
            if nr == sys::MEMOBJ_DECOMMIT {
                a[3] = if r.below(16) == 0 { r.next() } else { 0 };
            }
        }
        sys::MEMOBJ_RESIZE => a[1] = r.size(),
        sys::MEMOBJ_EVICT => {
            a[1] = r.below(32) * 4096;
            a[2] = r.below(19) * 4096;
            if r.below(8) != 0 {
                a[3..].fill(0);
            }
        }
        sys::MEMOBJ_PAGED => {
            a[1] = r.size();
            a[2] = pick_kind(r, obj::PORT);
        }
        sys::MEMOBJ_SUPPLY => {
            a[1] = r.below(32) * 4096;
            a[2] = pick_kind(r, obj::MEMOBJ);
            a[3] = r.below(8) * 4096;
            a[4] = r.below(19) * 4096;
            a[5] = r.below(4);
        }
        sys::MEMOBJ_MARK_CLEAN | sys::MEMOBJ_FAIL => {
            a[1] = r.below(32) * 4096;
            a[2] = r.below(19) * 4096;
            a[3] = r.below(4);
        }
        // Снимок: длина через раз — вопрос о размере, мала или весь кусок буфера; маска — чаще
        // известные разделы, изредка с неизвестным битом.
        sys::SYSTEM_SNAPSHOT => {
            a[1] = buf;
            a[2] = match r.below(4) {
                0 => 0,
                1 => r.below(256),
                _ => BUF_CHUNK as u64,
            };
            a[3] = match r.below(8) {
                0 => 0,
                1 => 1 << (9 + r.below(55)),
                _ => r.next() & aid_abi::diag::ALL,
            };
        }
        // Завершение процесса (ADR 062): код — обычный, отрицательный или вне i32; резерв — чаще 0.
        // Свой процесс фаззер получил без TERMINATE, завершает только созданные им.
        sys::PROCESS_TERMINATE => {
            a[1] = match r.below(4) {
                0 => r.below(256),
                1 => (-(r.below(200) as i64)) as u64,
                2 => r.next(),
                _ => 0,
            };
            a[2] = if r.below(8) == 0 { r.next() } else { 0 };
            a[3] = 0;
        }
        // Свои дескрипторы: длина — справка, мала или кусок; курсор — сначала, случайный.
        sys::HANDLE_LIST => {
            a[0] = buf;
            a[1] = match r.below(4) {
                0 => 0,
                1 => r.below(32),
                _ => BUF_CHUNK as u64,
            };
            a[2] = if r.below(2) == 0 { 0 } else { r.below(300) };
        }
        // Записи пакета: номер — в пакете и за ним, буфер — мал или достаточен.
        sys::BOOTPKG_LIST => {
            a[1] = r.below(80);
            a[2] = buf;
            a[3] = match r.below(3) {
                0 => r.below(8),
                _ => BUF_CHUNK as u64,
            };
        }
        // Журнал: курсор — с начала, случайный или «из будущего»; длина — справка, мала или кусок.
        sys::LOG_READ => {
            a[1] = match r.below(4) {
                0 => 0,
                1 => u64::MAX,
                _ => r.below(4096),
            };
            a[2] = buf;
            a[3] = match r.below(4) {
                0 => 0,
                1 => r.below(64),
                _ => BUF_CHUNK as u64,
            };
        }
        // Дочерний пул: лимит и мягкий — небольшие, квоты — из своего куска буфера.
        sys::POOL_CREATE => {
            a[1] = r.size();
            a[2] = if r.below(2) == 0 { 0 } else { r.size() };
            let n = r.below(aid_abi::pool::KINDS as u64 + 2);
            for i in 0..(n as usize).min(aid_abi::pool::KINDS) {
                let q = r.below(3) as u32;
                // SAFETY: первые 48 байт своего куска буфера; его пишет только этот поток.
                unsafe { (buf as *mut u32).add(i).write(q) };
            }
            a[3] = buf;
            a[4] = n;
        }
        sys::POOL_INFO => a[1] = r.below(aid_abi::pool::KINDS as u64 + 3),
        sys::RING_CREATE => {
            a[1] = [0, 1, 2, 4, 16, 256, 512, r.next()][r.below(8) as usize];
        }
        sys::RING_ENTER => {
            a[1] = r.below(8);
            a[2] = 0;
            a[3] = 0;
        }
        sys::RING_REGISTER => {
            a[1] = r.below(ring::FIXED_MAX + 2);
            a[2] = pick_any(r);
        }
        sys::RING_BUFFERS => {
            a[1] = r.below(ring::GROUPS + 1);
            a[2] = buf;
            a[3] = r.size();
            a[4] = r.below(ring::GROUP_SLOTS + 2);
        }
        sys::CHANNEL_READ => {
            a[1] = buf + 256;
            a[2] = r.below(512);
            a[3] = buf + 1024;
            a[4] = r.below(8);
            a[5] = 0;
        }
        // Пишет строку параметров по x0 (до x1 байт): только в свой кусок буфера, как
        // `CHANNEL_READ`, — случайный адрес попал бы в счётчики фаззера; иногда — адрес ядра.
        sys::SYSTEM_ARGS => {
            a[0] = if r.below(4) == 0 {
                0xffff_8000_0000_0000 | (r.next() & 0xffff_fff8)
            } else {
                buf + 2048
            };
            a[1] = r.below(2048);
        }
        sys::CHANNEL_BIND => {
            a[1] = if r.below(2) == 0 {
                0
            } else {
                pick_kind(r, obj::NOTIFICATION)
            };
        }
        // Таймер: x0 — уведомление или 0 (цель даст `PORT_BIND`), x1 — биты.
        sys::TIMER_CREATE => {
            a[0] = if r.below(3) == 0 {
                0
            } else {
                pick_kind(r, obj::NOTIFICATION)
            };
            a[1] = r.next();
        }
        // Чаще — настоящие дескрипторы в сообщении: передача, вложения, циклы.
        sys::CHANNEL_WRITE if r.below(2) == 0 => {
            let k = 1 + r.below(3) as usize;
            for i in 0..k {
                let h = pick_any(r) as u32;
                // SAFETY: первые 12 байт своего куска буфера; его пишет только этот поток.
                unsafe { (buf as *mut u32).add(i).write(h) };
            }
            a[1] = buf;
            a[2] = r.below(64);
            a[3] = buf;
            a[4] = k as u64;
        }
        sys::PORT_BIND => a[1] = pick_any(r),
        // Журнал, часы и свой процесс нужны до конца прогона: не закрывать их как случайный
        // аргумент (0 — слот 0 не выдаётся, закрытие — безвредный отказ).
        sys::HANDLE_CLOSE
            if a[0] != 0
                && (a[0] == LOG_RAW.load(Ordering::Relaxed)
                    || a[0] == CLOCK_RAW.load(Ordering::Relaxed)
                    || a[0] == SELF_RAW.load(Ordering::Relaxed)
                    || a[0] == POOL_RAW.load(Ordering::Relaxed)
                    || a[0] == DIAG_RAW.load(Ordering::Relaxed)
                    || a[0] == KLOG_RAW.load(Ordering::Relaxed)) =>
        {
            a[0] = 0;
        }
        _ => {}
    }
    let info = ipc_info(r, nr, &mut a);
    (a, info)
}

/// Разложить новые дескрипторы из ответа по пулу и — в строгом режиме — проверить оракулы.
fn keep(r: &mut Rng, nr: u64, a: &[u64; 8], ret: [u64; 4], buf: u64, strict: bool) {
    let kind = |nr| match nr {
        sys::ENDPOINT_CREATE => obj::ENDPOINT,
        sys::NOTIFY_CREATE => obj::NOTIFICATION,
        sys::MEMOBJ_CREATE | sys::MEMOBJ_PAGED => obj::MEMOBJ,
        sys::FB_CLAIM => obj::FRAMEBUFFER,
        sys::POOL_CREATE => obj::POOL,
        sys::TIMER_CREATE => obj::TIMER,
        sys::RING_CREATE => obj::RING,
        sys::REVOKER_CREATE => obj::REVOKER,
        sys::SCHEDCTX_CREATE => obj::SCHED_CTX,
        sys::PORT_CREATE => obj::PORT,
        sys::PROCESS_CREATE => obj::PROCESS,
        sys::THREAD_CREATE => obj::THREAD,
        _ => 0,
    };
    match nr {
        sys::CHANNEL_CREATE => {
            put(r, ret[1], obj::CHANNEL);
            put(r, ret[2], obj::CHANNEL);
        }
        sys::HANDLE_DUP | sys::HANDLE_MINT => put(r, ret[1], 0),
        sys::CHANNEL_READ => {
            let got = (ret[2] as usize).min(8);
            for i in 0..got {
                let p = a[3].wrapping_add(4 * i as u64);
                if p >= buf && p + 4 <= buf + BUF_LEN as u64 {
                    // SAFETY: адрес внутри своего куска буфера (проверено), без выравнивания.
                    put(
                        r,
                        u64::from(unsafe { (p as *const u32).read_unaligned() }),
                        0,
                    );
                }
            }
        }
        sys::HANDLE_CLOSE => {
            forget(a[0]);
            // Оракул: закрытый дескриптор больше не находится (поколение слота протухло).
            if strict && a[0] != 0 && call1(sys::HANDLE_INSPECT, a[0])[0] == 0 {
                bump(&N_BUG);
            }
        }
        _ => {
            let k = kind(nr);
            if k != 0 {
                let h = ret[1];
                put(r, h, k);
                // Оракул: созданный объект — обещанного типа.
                if strict && h != 0 {
                    let got = call1(sys::HANDLE_INSPECT, h);
                    if got[0] != 0 || got[1] as u16 != k {
                        bump(&N_BUG);
                    }
                }
            }
        }
    }
}

/// Один случайный вызов над пулом (изредка — номер вне таблицы).
fn one_call(r: &mut Rng, buf: u64, strict: bool) {
    let i = r.below(CALLS.len() as u64 + 1) as usize;
    let nr = CALLS
        .get(i)
        .copied()
        .unwrap_or(sys::MEMOBJ_EVICT + 1 + r.below(64));
    let (a, info) = build_args(r, buf, nr);
    let ret = syscall8(nr | info, a);
    bump(&N_CALLS);
    let slot = (nr as usize).min(PER_NR - 1);
    bump(&PER_CALLS[slot]);
    if ret[0] == 0 {
        bump(&N_OK);
        bump(&PER_OK[slot]);
        keep(r, nr, &a, ret, buf, strict);
    } else if Error::from_status(ret[0] as i64).is_none() {
        bump(&N_ODD);
    }
}

// ───────────────────────── сценарии с точными оракулами ─────────────────────────

/// Нарушение оракула сценария.
fn expect(cond: bool) {
    if !cond {
        bump(&N_BUG);
    }
}

fn inspect(h: u64) -> [u64; 4] {
    call1(sys::HANDLE_INSPECT, h)
}

fn fresh(nr: u64) -> u64 {
    aid_sys::new_handle(call1(nr, 0))
}

/// Короткие последовательности над свежими собственными объектами, у которых исход
/// известен заранее (только в один поток: никто другой их не трогает). Нехватка ресурсов
/// (пул и рабочие могли выбрать таблицы ядра) — не нарушение: сценарий пропускается.
fn scenario(r: &mut Rng, buf: u64) {
    match r.below(5) {
        // Отзыв: копия через отзыватель гибнет, исходник — нет.
        0 => {
            let (n, rv) = (fresh(sys::NOTIFY_CREATE), fresh(sys::REVOKER_CREATE));
            if n != 0 && rv != 0 {
                let m = aid_sys::new_handle(syscall(
                    sys::HANDLE_MINT,
                    [n, u64::from(rights::SAME), r.next() | 1, rv],
                ));
                if m != 0 {
                    expect(inspect(m)[1] as u16 == obj::NOTIFICATION);
                    expect(aid_sys::ok(call1(sys::REVOKE, rv)));
                    expect(aid_sys::failed_with(inspect(m), Error::InvalidHandle));
                    expect(aid_sys::ok(inspect(n)));
                    // Отозванный ведёт себя как закрытый: повторное закрытие — отказ.
                    expect(aid_sys::failed_with(
                        call1(sys::HANDLE_CLOSE, m),
                        Error::InvalidHandle,
                    ));
                }
            }
            call1(sys::HANDLE_CLOSE, n);
            call1(sys::HANDLE_CLOSE, rv);
        }
        // Сужение прав: копия несёт ровно пересечение; без DUPLICATE копий нет.
        1 => {
            let n = fresh(sys::NOTIFY_CREATE);
            if n != 0 {
                let mask = rights::SIGNAL | rights::INSPECT;
                let d = aid_sys::new_handle(syscall(sys::HANDLE_DUP, [n, u64::from(mask), 0, 0]));
                if d != 0 {
                    let got = inspect(d);
                    expect(got[0] == 0 && got[2] as u32 == mask);
                    expect(aid_sys::ok(syscall(sys::NOTIFY_SIGNAL, [d, 1, 0, 0])));
                    expect(aid_sys::failed_with(
                        syscall(sys::HANDLE_DUP, [d, u64::from(rights::SAME), 0, 0]),
                        Error::AccessDenied,
                    ));
                    call1(sys::HANDLE_CLOSE, d);
                }
            }
            call1(sys::HANDLE_CLOSE, n);
        }
        // Канал: данные и capability доходят как посланы, мал буфер — сообщение остаётся.
        2 => {
            let [st, c0, c1, _] = call1(sys::CHANNEL_CREATE, 0);
            let x = fresh(sys::NOTIFY_CREATE);
            if st == 0 && x != 0 {
                let len = 1 + r.below(200);
                let salt = r.next() as u8;
                for i in 0..len {
                    // SAFETY: свой кусок буфера (первые 200 байт), его пишет только этот поток.
                    unsafe {
                        (buf as *mut u8)
                            .add(i as usize)
                            .write((i as u8).wrapping_mul(7) ^ salt)
                    };
                }
                // SAFETY: слово 2048 своего куска буфера.
                unsafe { ((buf + 2048) as *mut u32).write(x as u32) };
                let sent = syscall8(sys::CHANNEL_WRITE, [c0, buf, len, buf + 2048, 1, 0, 0, 0]);
                if aid_sys::ok(sent) {
                    // Перемещённая capability у отправителя пропала.
                    expect(aid_sys::failed_with(inspect(x), Error::InvalidHandle));
                    let small = syscall8(
                        sys::CHANNEL_READ,
                        [c1, buf + 512, len - 1, buf + 3072, 8, 0, 0, 0],
                    );
                    expect(
                        aid_sys::failed_with(small, Error::BufferTooSmall)
                            && small[1] == len
                            && small[2] == 1,
                    );
                    let got = syscall8(
                        sys::CHANNEL_READ,
                        [c1, buf + 512, 512, buf + 3072, 8, 0, 0, 0],
                    );
                    expect(aid_sys::ok(got) && got[1] == len && got[2] == 1);
                    if aid_sys::ok(got) {
                        let same = (0..len).all(|i| {
                            // SAFETY: свой кусок буфера, ядро записало туда `len` байт.
                            let b = unsafe { ((buf + 512) as *const u8).add(i as usize).read() };
                            b == (i as u8).wrapping_mul(7) ^ salt
                        });
                        expect(same);
                        // SAFETY: слово 3072 своего куска буфера, туда ядро записало номер.
                        let y = u64::from(unsafe { ((buf + 3072) as *const u32).read() });
                        expect(inspect(y)[1] as u16 == obj::NOTIFICATION);
                        call1(sys::HANDLE_CLOSE, y);
                    }
                } else {
                    call1(sys::HANDLE_CLOSE, x);
                }
                // Очередь пуста, другой конец закрыт — `PEER_CLOSED`.
                call1(sys::HANDLE_CLOSE, c0);
                expect(aid_sys::failed_with(
                    syscall8(
                        sys::CHANNEL_READ,
                        [c1, buf + 512, 512, buf + 3072, 8, 0, 0, 0],
                    ),
                    Error::PeerClosed,
                ));
                call1(sys::HANDLE_CLOSE, c1);
            } else {
                for h in [c0, c1, x] {
                    call1(sys::HANDLE_CLOSE, h);
                }
            }
        }
        // Уведомление: выставленные биты забираются сразу (ожидания нет) и ровно те.
        3 => {
            let n = fresh(sys::NOTIFY_CREATE);
            if n != 0 {
                let (b1, b2) = (r.next() | 1, r.next());
                expect(aid_sys::ok(syscall(sys::NOTIFY_SIGNAL, [n, b1, 0, 0])));
                expect(aid_sys::ok(syscall(sys::NOTIFY_SIGNAL, [n, b2, 0, 0])));
                let got = call1(sys::NOTIFY_WAIT, n);
                expect(aid_sys::ok(got) && got[1] == b1 | b2);
            }
            call1(sys::HANDLE_CLOSE, n);
        }
        // Порт: пакет программы приходит с тем же ключом и значением (ожидание со сроком).
        _ => {
            let p = fresh(sys::PORT_CREATE);
            if p != 0 {
                let (key, value) = (r.next(), r.next() as u32);
                let q = syscall(sys::PORT_QUEUE, [p, key, u64::from(value), 0]);
                if aid_sys::ok(q) {
                    let got = syscall(sys::PORT_WAIT, [p, 1_000_000_000, 0, 0]);
                    expect(
                        aid_sys::ok(got)
                            && got[1] == key
                            && aid_abi::port::signals(got[2]) & aid_abi::port::USER != 0
                            && aid_abi::port::value(got[2]) == value,
                    );
                }
            }
            call1(sys::HANDLE_CLOSE, p);
        }
    }
}

// ───────────────────────── кольцо и память (нужен свой процесс) ─────────────────────────

/// Подача настоящих заявок в выделенное кольцо `rg`: случайные SQE — любой вызов, флаги
/// `LINK`/`MULTISHOT`/`DRAIN`/`UNDO` и неизвестные, срок, аргументы (с `FIXED`/`RESULT`),
/// затем вход без ожидания и выборка завершений; изредка — отмена, группы буферов,
/// регистрация дескриптора.
fn ring_round(r: &mut Rng, buf: u64, rg: &mut Ring) {
    let n = 1 + r.below(6);
    for _ in 0..n {
        let nr = CALLS[r.below(CALLS.len() as u64) as usize];
        let (a, _) = build_args(r, buf, nr);
        let flags = match r.below(4) {
            0 => 0,
            1 => ring::FLAGS & (r.next() as u16),
            2 => r.next() as u16, // в том числе неизвестные флаги (должны отвергаться)
            _ => ring::LINK,
        };
        let sqe = ring::Sqe {
            op: nr as u16,
            flags,
            deadline_us: if r.below(2) == 0 { 0 } else { r.next() as u32 },
            user_data: r.below(8),
            args: [a[0], a[1], a[2], a[3], a[4], a[5]],
        };
        if !rg.push(&sqe) {
            break;
        }
    }
    let ret = rg.enter(n as u32, 0, 0);
    bump(&N_CALLS);
    if Error::from_status(ret[0] as i64).is_none() && ret[0] != 0 {
        bump(&N_ODD);
    }
    // Выбрать все готовые завершения: статус каждого — тоже из `Error`.
    for _ in 0..4 * RING_ENTRIES {
        match rg.pop() {
            Some(cqe) if cqe.status != 0 && Error::from_status(i64::from(cqe.status)).is_none() => {
                bump(&N_BUG);
            }
            Some(_) => {}
            None => break,
        }
    }
    match r.below(4) {
        0 => {
            rg.cancel(r.below(8));
        }
        1 => {
            rg.buffers(
                r.below(ring::GROUPS + 1),
                buf,
                r.size(),
                r.below(ring::GROUP_SLOTS + 1),
            );
        }
        2 => {
            rg.register(r.below(ring::FIXED_MAX + 1), pick_any(r));
        }
        _ => {}
    }
}

/// Случайные операции с адресным пространством своего процесса в отдельном окне (кольцо и
/// образ программы оно не задевает): отобразить объект памяти, снять, сменить права.
fn aspace_round(r: &mut Rng, self_proc: u64) {
    let va = ASPACE_LO + ((r.next() % ASPACE_SPAN) & !(vm::ALIGN - 1));
    let off = if r.below(2) == 0 { 0 } else { r.size() };
    let len = (1 + r.below(4)) * vm::ALIGN;
    match r.below(3) {
        0 => {
            let mo = pick_kind(r, obj::MEMOBJ);
            // С `POPULATE` таблицы ставит ядро сразу: рабочие на разных ЦП-ядрах ставят и
            // вынимают их наперегонки (ADR 056), а страниц программа не трогает — отказов нет.
            let populate = if r.below(2) == 0 { vm::POPULATE } else { 0 };
            let prot = r.below(8) | populate;
            let ret = syscall8(sys::ASPACE_MAP, [self_proc, mo, va, off, len, prot, 0, 0]);
            bump(&N_CALLS);
            if ret[0] == 0 {
                bump(&N_OK);
            } else if Error::from_status(ret[0] as i64).is_none() {
                bump(&N_ODD);
            }
        }
        1 => {
            let ret = syscall(sys::ASPACE_UNMAP, [self_proc, va, len, 0]);
            bump(&N_CALLS);
            if ret[0] != 0 && Error::from_status(ret[0] as i64).is_none() {
                bump(&N_ODD);
            }
        }
        _ => {
            let ret = syscall(sys::ASPACE_PROTECT, [self_proc, va, len, r.below(8)]);
            bump(&N_CALLS);
            if ret[0] != 0 && Error::from_status(ret[0] as i64).is_none() {
                bump(&N_ODD);
            }
        }
    }
}

// ───────────────────────── рабочий поток ─────────────────────────

/// Рабочий: гоняет вызовы над общим пулом, пока главный не поднимет `STOP` или не настанет
/// общий крайний срок. Срок по часам обязателен: `STOP` между ЦП-ядрами может запоздать, а
/// процесс обязан разобраться около бюджета, чтобы init не ждал впустую. Кольцо и отображения
/// — только у главного.
extern "C" fn worker(index: u64) -> ! {
    let mut r = Rng(SEED.load(Ordering::Relaxed) ^ index.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let buf = buf_base(index as usize);
    let clock = CLOCK_H.load(Ordering::Relaxed);
    let deadline = DEADLINE.load(Ordering::Relaxed);
    // Часы могли закрыть как случайный аргумент — тогда считаем срок истёкшим и выходим.
    let expired = |clock: u64| {
        let t = call1(sys::CLOCK_READ, clock);
        t[0] != 0 || t[1] >= deadline
    };
    let mut tick = 0u32;
    while !STOP.load(Ordering::Acquire) {
        one_call(&mut r, buf, false);
        tick += 1;
        if tick & 63 == 0 && expired(clock) {
            break;
        }
    }
    exit(0)
}

/// Поток-однодневка: сразу выходит с кодом из аргумента.
extern "C" fn exiter(code: u64) -> ! {
    exit(code)
}

/// Зонд кода выхода (F11, ADR 042): поток своего процесса выходит с известным кодом, главный
/// ждёт `DEAD` по `THREAD_INFO` и сверяет код. Пока ядро ставило `Dead` до записи кода, поток
/// на другом ЦП-ядре иногда был виден мёртвым с прежним кодом (0): несколько на 400 при 2–4
/// ЦП-ядрах. Однодневки идут по одной на стеке `STACKS[0]` (рабочих в этом режиме нет).
/// Итог — в `N_EXIT_CHECKED`/`N_EXIT_MISMATCH`; проверенных меньше `EXIT_PROBES` (отказ
/// запуска, поток не умер за 2 с) — нарушение (`odd`), а не тихий холостой зонд.
fn exit_code_probe(self_proc: u64, clock: u64) {
    let top = STACKS[0].0.get() as u64 + WORKER_STACK as u64;
    let (mut checked, mut mismatches) = (0, 0);
    for i in 0..EXIT_PROBES {
        // Код — ненулевой и разный: 0 (значение после выделения слота) не спутать с успехом.
        let code = 1000 + i;
        let h = aid_sys::new_handle(syscall(
            sys::THREAD_CREATE,
            [self_proc, exiter as *const () as u64, top, code],
        ));
        if h == 0 {
            continue;
        }
        if !aid_sys::ok(call1(sys::THREAD_START, h)) {
            call1(sys::HANDLE_CLOSE, h);
            continue;
        }
        let t0 = call1(sys::CLOCK_READ, clock)[1];
        let dead = loop {
            let info = call1(sys::THREAD_INFO, h);
            if info[1] == aid_abi::thread_state::DEAD {
                checked += 1;
                if info[2] != code {
                    mismatches += 1;
                }
                break true;
            }
            if call1(sys::CLOCK_READ, clock)[1].saturating_sub(t0) > 2_000_000_000 {
                break false;
            }
            call1(sys::THREAD_YIELD, 0);
        };
        call1(sys::HANDLE_CLOSE, h);
        // Не дождались смерти — стек `STACKS[0]` мог остаться занятым: дальше не запускать.
        if !dead {
            break;
        }
    }
    N_EXIT_CHECKED.store(checked, Ordering::Relaxed);
    N_EXIT_MISMATCH.store(mismatches, Ordering::Relaxed);
    if checked != EXIT_PROBES {
        bump(&N_ODD);
    }
    for _ in 0..mismatches {
        bump(&N_BUG);
    }
}

// ───────────────────────── точка входа ─────────────────────────

/// Capability на свой процесс (его передал init, `HANDLE_GIVE`): перебрать дескрипторы
/// свежих слотов CSpace — у них поколение 0, дескриптор равен номеру слота (1..=255; слот
/// процесса фаззера переиспользует CSpace прежней программы, поэтому номера не с единицы).
/// Единственная capability типа PROCESS — та самая. Ждать, пока передача дойдёт; не нашли за
/// срок — работать без отображений и потоков.
fn find_self_proc(clock: u64) -> u64 {
    let t0 = call1(sys::CLOCK_READ, clock)[1];
    loop {
        // По `HANDLE_LIST` (ADR 061): перебор номеров 1..255 не находил дескриптор в слоте
        // процесса, занятом не впервые, — у слотов CSpace поколение растёт.
        if let Some(h) = aid_sys::find_handle(obj::PROCESS, rights::MANAGE) {
            return h;
        }
        if call1(sys::CLOCK_READ, clock)[1].saturating_sub(t0) > 1_000_000_000 {
            return 0;
        }
        call1(sys::THREAD_YIELD, 0);
    }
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
    let (Some(log), Some(clock)) = (info.find(obj::LOG), info.find(obj::CLOCK)) else {
        exit(91)
    };
    let (log, clock) = (u64::from(log), u64::from(clock));
    let own_pool = u64::from(info.find(obj::POOL).unwrap_or(0));
    POOL_RAW.store(own_pool, Ordering::Relaxed);
    let now = || {
        let r = call1(sys::CLOCK_READ, clock);
        (r[0] == 0).then_some(r[1])
    };
    let Some(t0) = now() else { exit(92) };
    let seed = fixed_seed().unwrap_or(t0) | 1;
    SEED.store(seed, Ordering::Relaxed);
    let budget = budget_ns();
    // Для повтора нужны исходные параметры даже при прерывании до
    // итоговой строки. Пространство имён отделено от итогового @fuzz.
    let (mut a, mut b, mut c, mut d) = ([0; 20], [0; 20], [0; 20], [0; 20]);
    write_parts(log, &[
        "@fuzz-start seed=", decimal(seed, &mut a),
        " iters=", decimal(max_calls(), &mut b),
        " budget_ms=", decimal(budget / 1_000_000, &mut c),
        " workers=", decimal(want_threads() as u64, &mut d),
    ]);
    LOG_RAW.store(log, Ordering::Relaxed);
    CLOCK_H.store(clock, Ordering::Relaxed);
    CLOCK_RAW.store(clock, Ordering::Relaxed);
    DEADLINE.store(t0.saturating_add(budget), Ordering::Relaxed);
    let mut rng = Rng(seed);

    // init передаёт фаззеру capability на него самого — с ней доступны отображения, кольца с
    // заявками, потоки и процессы. Без неё (старый init) фаззер работает в один поток без них.
    let self_proc = find_self_proc(clock);
    SELF_RAW.store(self_proc, Ordering::Relaxed);

    // Пул сразу с объектами каждого вида: иначе первые вызовы почти все — о пустые слоты.
    let create = |n: u64, a0: u64, a1: u64| syscall8(n, [a0, a1, 0, 0, 0, 0, 0, 0]);
    let [_, c0, c1, _] = create(sys::CHANNEL_CREATE, 0, 0);
    let [_, nh, _, _] = create(sys::NOTIFY_CREATE, 0, 0);
    let [_, mo, _, _] = syscall8(sys::MEMOBJ_CREATE, [own_pool, 64 << 10, 0, 0, 0, 0, 0, 0]);
    let pool_dup = aid_sys::new_handle(syscall(
        sys::HANDLE_DUP,
        [own_pool, u64::from(rights::SAME), 0, 0],
    ));
    let [_, tm, _, _] = create(sys::TIMER_CREATE, nh, 1);
    let [_, rh, _, _] = create(sys::RING_CREATE, mo, 16);
    let [_, ep, _, _] = create(sys::ENDPOINT_CREATE, 0, 0);
    let [_, rv, _, _] = create(sys::REVOKER_CREATE, 0, 0);
    let [_, sc, _, _] = create(sys::SCHEDCTX_CREATE, 0, 0);
    let [_, pt, _, _] = create(sys::PORT_CREATE, 0, 0);
    let clock_dup = aid_sys::new_handle(syscall(
        sys::HANDLE_DUP,
        [clock, u64::from(rights::READ), 0, 0],
    ));
    for (h, k) in [
        (c0, obj::CHANNEL),
        (c1, obj::CHANNEL),
        (nh, obj::NOTIFICATION),
        (mo, obj::MEMOBJ),
        (tm, obj::TIMER),
        (rh, obj::RING),
        (ep, obj::ENDPOINT),
        (rv, obj::REVOKER),
        (sc, obj::SCHED_CTX),
        (pt, obj::PORT),
        (clock_dup, obj::CLOCK),
        (pool_dup, obj::POOL),
    ] {
        put(&mut rng, h, k);
    }
    // Два не запущенных процесса (с TERMINATE): цели `PROCESS_TERMINATE` и прочих вызовов над
    // процессом — свои фаззер создаёт редко (квота процессов его пула быстро кончается).
    let mut seeded = [0u64; 2];
    for (st, name) in seeded.iter_mut().zip([&b"fz0"[..], b"fz1"]) {
        let pc = syscall8(
            sys::PROCESS_CREATE,
            [own_pool, name.as_ptr() as u64, name.len() as u64, 0, 0, 0, 0, 0],
        );
        *st = pc[0].wrapping_neg();
        put(&mut rng, aid_sys::new_handle(pc), obj::PROCESS);
    }
    let mut d = [[0u8; 20]; 2];
    let [d0, d1] = &mut d;
    write_parts(log, &["@fuzz-seed process_create=", decimal(seeded[0], d0), ",", decimal(seeded[1], d1)]);
    // Диагностика (ADR 060) — если init её дал: снимок по своему и чужим процессам.
    if let Some(d) = info.find(obj::DIAG) {
        DIAG_RAW.store(u64::from(d), Ordering::Relaxed);
        put(&mut rng, u64::from(d), obj::DIAG);
    }
    // Вторая capability журнала (с READ, ADR 060) — в пул: `LOG_READ` по журналу ядра.
    for c in &info.caps[..info.count] {
        if c.kind == obj::LOG && u64::from(c.handle) != log {
            KLOG_RAW.store(u64::from(c.handle), Ordering::Relaxed);
            put(&mut rng, u64::from(c.handle), obj::LOG);
        }
    }

    // Выделенное кольцо с настоящей подачей и дескриптор процесса в пуле — только если есть
    // capability на свой процесс.
    let mut ring_mem = 0u64;
    let mut ring = None;
    if self_proc != 0 {
        // Копия своего процесса в пул — цель для PROCESS_INFO/THREAD_CREATE/HANDLE_GIVE.
        let pd = aid_sys::new_handle(syscall(
            sys::HANDLE_DUP,
            [self_proc, u64::from(rights::MANAGE | rights::INSPECT), 0, 0],
        ));
        put(&mut rng, pd, obj::PROCESS);
        let size = (ring::bytes(RING_ENTRIES) as u64).next_multiple_of(vm::ALIGN);
        ring_mem = aid_sys::new_handle(syscall8(
            sys::MEMOBJ_CREATE,
            [own_pool, size, 0, 0, 0, 0, 0, 0],
        ));
        let rw = vm::PROT_READ | vm::PROT_WRITE;
        if ring_mem != 0
            && aid_sys::ok(syscall8(
                sys::ASPACE_MAP,
                [self_proc, ring_mem, RING_VA, 0, size, rw, 0, 0],
            ))
        {
            let rr = create(sys::RING_CREATE, ring_mem, u64::from(RING_ENTRIES));
            if aid_sys::ok(rr) {
                // SAFETY: RING_VA отображён на объект кольца (чтение и запись), обёртка одна.
                ring = Some(unsafe { Ring::new(rr[1], RING_VA as *mut u8, RING_ENTRIES) });
            }
        }
    }

    // Параллельные потоки (opt-in): гонки «закрытие против использования», «отзыв против IPC».
    // Без строгого режима (оракулы, опирающиеся на стабильность пула, в гонке не держатся).
    let threads = if self_proc != 0 { want_threads() } else { 0 };
    let strict = threads == 0;
    let mut workers = [0u64; WORKERS_MAX];
    let started = if threads > 0 {
        spawn_workers(self_proc, &mut workers[..threads])
    } else {
        0
    };
    // Зонд кода выхода — в один поток (его однодневкам нужен стек рабочего).
    let probed = self_proc != 0 && started == 0;
    if probed {
        exit_code_probe(self_proc, clock);
    }
    // Бюджет — на сами вызовы, с этой точки: зонд (400 потоков) на медленном хосте съедал его
    // целиком, и фаззер выходил, не сделав ни одного вызова (`calls=0` при зелёном прогоне, Э2).
    // При зонде рабочих нет — их срок не сдвигается.
    let t0 = if probed { now().unwrap_or(t0) } else { t0 };
    DEADLINE.store(t0.saturating_add(budget), Ordering::Relaxed);

    let limit = max_calls();
    let mut iters = 0u64;
    while iters < limit {
        // Срок проверяем часто: одна итерация (проход кольца) — десятки вызовов, под нагрузкой
        // 8 ЦП-ядер редкая сверка перебрала бы бюджет надолго.
        if iters.is_multiple_of(64) && now().is_none_or(|t| t.saturating_sub(t0) >= budget) {
            break;
        }
        iters += 1;
        match rng.below(16) {
            0 if ring.is_some() => ring_round(&mut rng, buf_base(0), ring.as_mut().unwrap()),
            1 | 2 if self_proc != 0 => aspace_round(&mut rng, self_proc),
            3 if strict => scenario(&mut rng, buf_base(0)),
            _ => one_call(&mut rng, buf_base(0), strict),
        }
    }

    // Остановить рабочих и дождаться их завершения: главный поток уходит последним, чтобы
    // процесс сразу разобрался, а init увидел чистые счётчики. Рабочий кончился, когда его
    // дескриптор показал `DEAD` ИЛИ стал недействительным: вышедший рабочий освобождает слот
    // потока, и его может занять `THREAD_CREATE` ещё работающего рабочего — тогда
    // `THREAD_INFO` по прежнему дескриптору вернёт ошибку (чужое поколение), а не `DEAD`.
    STOP.store(true, Ordering::Release);
    for &w in &workers[..started] {
        loop {
            let r = call1(sys::THREAD_INFO, w);
            if r[0] != 0 || r[1] == aid_abi::thread_state::DEAD {
                break;
            }
            call1(sys::THREAD_YIELD, 0);
        }
        call1(sys::HANDLE_CLOSE, w);
    }

    // Снять кольцо и его отображение, закрыть пул (остальное разберёт выход процесса).
    if let Some(r) = &ring {
        call1(sys::HANDLE_CLOSE, r.handle);
    }
    if self_proc != 0 && ring_mem != 0 {
        let size = (ring::bytes(RING_ENTRIES) as u64).next_multiple_of(vm::ALIGN);
        syscall(sys::ASPACE_UNMAP, [self_proc, RING_VA, size, 0]);
        call1(sys::HANDLE_CLOSE, ring_mem);
    }
    for s in &SLOTS {
        call1(sys::HANDLE_CLOSE, s.load(Ordering::Relaxed) & 0xffff_ffff);
    }

    let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
    let mut d = [[0u8; 20]; 8];
    let [d0, d1, d2, d3, d4, d5, d6, d7] = &mut d;
    write_parts(
        log,
        &[
            "@fuzz seed=",
            decimal(seed, d0),
            " calls=",
            decimal(n(&N_CALLS), d1),
            " ok=",
            decimal(n(&N_OK), d2),
            " made=",
            decimal(n(&N_MADE), d3),
            " self=",
            decimal(u64::from(self_proc != 0), d4),
            " threads=",
            decimal(started as u64, d5),
            " odd=",
            decimal(n(&N_ODD), d6),
            " bug=",
            decimal(n(&N_BUG), d7),
        ],
    );
    report_ops(log);
    if probed {
        let mut d0 = [0u8; 20];
        let mut d1 = [0u8; 20];
        write_parts(
            log,
            &[
                "@fuzz-race kind=exit-code probes=",
                decimal(N_EXIT_CHECKED.load(Ordering::Relaxed), &mut d0),
                " mismatches=",
                decimal(N_EXIT_MISMATCH.load(Ordering::Relaxed), &mut d1),
            ],
        );
    }
    // Ни одного вызова при ненулевом пределе — фаззер ничего не проверил: провал, а не успех.
    let idle = limit > 0 && n(&N_CALLS) == 0;
    exit(if n(&N_ODD) == 0 && n(&N_BUG) == 0 && !idle {
        0
    } else {
        1
    })
}

/// Строка журнала до 240 байт: части и десятичные числа без `core::fmt`.
struct Line {
    buf: [u8; 240],
    len: usize,
}

impl Line {
    fn push(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
    }

    fn num(&mut self, v: u64) {
        let mut d = [0u8; 20];
        self.push(decimal(v, &mut d));
    }

    fn flush(&mut self, log: u64) {
        if let Ok(text) = core::str::from_utf8(&self.buf[..self.len]) {
            aid_sys::write(log, text);
        }
        self.len = 0;
    }
}

/// Счёт по вызовам: строки `@fuzz-ops n=номер:всего/успешных …` (номер 79 — вне таблицы).
fn report_ops(log: u64) {
    let mut line = Line {
        buf: [0; 240],
        len: 0,
    };
    for (nr, (c, k)) in PER_CALLS.iter().zip(&PER_OK).enumerate() {
        let calls = c.load(Ordering::Relaxed);
        if calls == 0 {
            continue;
        }
        if line.len == 0 {
            line.push("@fuzz-ops");
        }
        line.push(" n");
        line.num(nr as u64);
        line.push("=");
        line.num(calls);
        line.push("/");
        line.num(k.load(Ordering::Relaxed));
        if line.len > 200 {
            line.flush(log);
        }
    }
    if line.len != 0 {
        line.flush(log);
    }
}

/// Запустить рабочих в своём процессе (`self_proc` с MANAGE); сколько удалось.
fn spawn_workers(self_proc: u64, workers: &mut [u64]) -> usize {
    let mut started = 0;
    for (i, w) in workers.iter_mut().enumerate() {
        let top = STACKS[i].0.get() as u64 + WORKER_STACK as u64;
        let h = aid_sys::new_handle(syscall(
            sys::THREAD_CREATE,
            [self_proc, worker as *const () as u64, top, i as u64 + 1],
        ));
        if h == 0 || !aid_sys::ok(call1(sys::THREAD_START, h)) {
            if h != 0 {
                call1(sys::HANDLE_CLOSE, h);
            }
            break;
        }
        *w = h;
        started += 1;
    }
    started
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
