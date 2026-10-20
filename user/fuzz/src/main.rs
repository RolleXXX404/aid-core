//! fuzz — случайные системные вызовы над собственными объектами (раздел 21.4): ядро не
//! должно ни паниковать, ни терять объекты, ни отвечать статусом вне `Error`. Берутся только
//! вызовы без ожидания; через `BUDGET_NS` программа закрывает свои дескрипторы и выходит, а
//! init сверяет счётчики объектов ядра. Зерно генератора — в строке `@fuzz` журнала.
#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::panic::PanicInfo;

use aid_abi::ipc::MsgInfo;
use aid_abi::{Error, obj, ring, sys};
use aid_sys::{call1, decimal, exit, start_info, syscall8, write_parts};

/// Длительность прогона и предел вызовов (на случай, если программа закроет себе часы).
const BUDGET_NS: u64 = 2_000_000_000;
const MAX_CALLS: u64 = 300_000;
/// Дескрипторов в пуле аргументов.
const POOL: usize = 64;
const BUF_LEN: usize = 16 << 10;

/// Вызовы без ожидания. Ждущие (IPC с ожиданием, `NOTIFY_WAIT`, `WAIT_ADDR`, `CLOCK_SLEEP`)
/// не берутся, а у `CHANNEL_READ` и `RING_ENTER` ожидание снимается в аргументах.
const CALLS: [u64; 47] = [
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
    sys::MEMOBJ_CREATE,
    sys::MEMOBJ_INFO,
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
    sys::PCI_HOST_INFO,
    sys::PCI_ATTACH,
    sys::MMIO_REGION,
    sys::PORT_CREATE,
    sys::PORT_BIND,
    sys::PORT_QUEUE,
];

/// Буфер для аргументов-адресов: в него ядро пишет и из него читает.
#[repr(align(16))]
struct Buf(UnsafeCell<[u8; BUF_LEN]>);

// SAFETY: программа однопоточная; содержимое буфера трогают ядро (по адресам из аргументов
// вызовов) и `keep` — между вызовами, не одновременно.
unsafe impl Sync for Buf {}

static BUF: Buf = Buf(UnsafeCell::new([0; BUF_LEN]));

/// Зерно, заданное при сборке (`AID_FUZZ_SEED=… cargo aidctl run`), — повторить прогон из
/// строки `@fuzz`; без него зерно берётся из часов.
fn fixed_seed() -> Option<u64> {
    let text = option_env!("AID_FUZZ_SEED")?;
    text.bytes().try_fold(0u64, |v, b| {
        b.is_ascii_digit()
            .then(|| v.wrapping_mul(10).wrapping_add(u64::from(b - b'0')))
    })
}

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

    /// Случайный аргумент: дескриптор из пула, малое число, граничное значение, адрес в
    /// буфере или вне памяти программы, длина, `FIXED | слот`.
    fn arg(&mut self, pool: &[u64; POOL], buf: u64) -> u64 {
        let len = BUF_LEN as u64;
        match self.below(12) {
            0..=2 => pool[self.below(POOL as u64) as usize],
            3 | 4 => self.below(8),
            5 => [0, 1, u64::from(u32::MAX), u64::MAX, 1 << 63][self.below(5) as usize],
            6 => self.next(),
            7 | 8 => buf + self.below(len),
            9 => self.below(len),
            10 => [
                0x10,
                0xffff_8000_0000_0000 | (self.next() & 0xffff_fff8),
                buf + len,
            ][self.below(3) as usize],
            _ => ring::FIXED | self.below(ring::FIXED_MAX + 2),
        }
    }
}

/// Аргументы вызова `n`: первый — чаще дескриптор; ожидание снято.
fn args(r: &mut Rng, pool: &[u64; POOL], buf: u64, n: u64) -> [u64; 8] {
    let mut a = [0; 8];
    for x in a.iter_mut() {
        *x = r.arg(pool, buf);
    }
    if r.below(4) != 0 {
        a[0] = pool[r.below(POOL as u64) as usize];
    }
    match n {
        sys::CHANNEL_READ => a[5] = 0,
        sys::RING_ENTER => {
            a[2] = 0;
            a[3] = 0;
        }
        // Чаще — настоящие дескрипторы в сообщении: передача, вложения, циклы.
        sys::CHANNEL_WRITE if r.below(2) == 0 => {
            let k = 1 + r.below(3) as usize;
            for i in 0..k {
                let h = pool[r.below(POOL as u64) as usize] as u32;
                // SAFETY: первые 12 байт буфера; между вызовами его никто больше не трогает.
                unsafe { (buf as *mut u32).add(i).write(h) };
            }
            a[3] = buf;
            a[4] = k as u64;
        }
        _ => {}
    }
    a
}

/// Метка IPC в x8 вызова `n`: у `IPC_TRY_SEND` и `IPC_REPLY` — через раз случайная, с
/// дескрипторами пула в словах за данными (ADR 036), в том числе с неверными сочетаниями
/// (capabilities больше `CAPS_MAX`, вместе со словами — больше семи).
fn ipc_info(r: &mut Rng, pool: &[u64; POOL], n: u64, a: &mut [u64; 8]) -> u64 {
    if !matches!(n, sys::IPC_TRY_SEND | sys::IPC_REPLY) || r.below(2) == 0 {
        return 0;
    }
    let words = r.below(8) as u8;
    let caps = r.below(8) as u8;
    for k in 0..usize::from(caps) {
        if let Some(x) = a.get_mut(1 + usize::from(words) + k) {
            *x = pool[r.below(POOL as u64) as usize];
        }
    }
    MsgInfo {
        label: r.next() as u32,
        words,
        caps,
    }
    .encode()
}

/// Новые дескрипторы из ответа — в пул; вытесненные закроет разбор процесса. Сколько взято.
fn keep(r: &mut Rng, pool: &mut [u64; POOL], n: u64, a: &[u64; 8], ret: [u64; 4], buf: u64) -> u64 {
    let mut put = |h: u64| pool[r.below(POOL as u64) as usize] = h;
    match n {
        sys::CHANNEL_CREATE => {
            put(ret[1]);
            put(ret[2]);
            2
        }
        sys::HANDLE_DUP
        | sys::HANDLE_MINT
        | sys::REVOKER_CREATE
        | sys::SCHEDCTX_CREATE
        | sys::ENDPOINT_CREATE
        | sys::NOTIFY_CREATE
        | sys::MEMOBJ_CREATE
        | sys::TIMER_CREATE
        | sys::RING_CREATE
        | sys::PORT_CREATE => {
            put(ret[1]);
            1
        }
        sys::CHANNEL_READ => {
            let end = buf + BUF_LEN as u64;
            let mut got = 0;
            for i in 0..ret[2].min(8) {
                let p = a[3].wrapping_add(4 * i);
                if p < buf || p + 4 > end {
                    break;
                }
                // SAFETY: адрес внутри буфера (проверено выше), чтение без выравнивания.
                put(u64::from(unsafe { (p as *const u32).read_unaligned() }));
                got += 1;
            }
            got
        }
        _ => 0,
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
    let now = || {
        let r = call1(sys::CLOCK_READ, clock);
        (r[0] == 0).then_some(r[1])
    };
    let Some(t0) = now() else { exit(92) };
    let seed = fixed_seed().unwrap_or(t0) | 1;
    let mut rng = Rng(seed);
    let buf = BUF.0.get() as u64;
    // Пул сразу с объектами каждого вида: иначе первые вызовы почти все — о пустые слоты.
    let create = |n: u64, a0: u64, a1: u64| syscall8(n, [a0, a1, 0, 0, 0, 0, 0, 0]);
    let [_, c0, c1, _] = create(sys::CHANNEL_CREATE, 0, 0);
    let [_, nh, _, _] = create(sys::NOTIFY_CREATE, 0, 0);
    let [_, mo, _, _] = create(sys::MEMOBJ_CREATE, 64 << 10, 0);
    let [_, tm, _, _] = create(sys::TIMER_CREATE, nh, 1);
    let [_, rh, _, _] = create(sys::RING_CREATE, mo, 16);
    let [_, ep, _, _] = create(sys::ENDPOINT_CREATE, 0, 0);
    let [_, rv, _, _] = create(sys::REVOKER_CREATE, 0, 0);
    let [_, sc, _, _] = create(sys::SCHEDCTX_CREATE, 0, 0);
    let [_, pt, _, _] = create(sys::PORT_CREATE, 0, 0);
    let mut pool = [0u64; POOL];
    pool[..10].copy_from_slice(&[c0, c1, nh, mo, tm, rh, ep, rv, sc, pt]);
    let (mut calls, mut oks, mut made, mut odd) = (0u64, 0u64, 0u64, 0u64);
    while calls < MAX_CALLS {
        if calls % 256 == 0 && now().is_none_or(|t| t.saturating_sub(t0) >= BUDGET_NS) {
            break;
        }
        // Изредка — номер вне таблицы вызовов.
        let i = rng.below(CALLS.len() as u64 + 1) as usize;
        let n = CALLS
            .get(i)
            .copied()
            .unwrap_or(sys::PORT_QUEUE + 1 + rng.below(64));
        let mut a = args(&mut rng, &pool, buf, n);
        let info = ipc_info(&mut rng, &pool, n, &mut a);
        let ret = syscall8(n | info, a);
        calls += 1;
        if ret[0] == 0 {
            oks += 1;
            made += keep(&mut rng, &mut pool, n, &a, ret, buf);
        } else if Error::from_status(ret[0] as i64).is_none() {
            odd += 1;
        }
    }
    for &h in &pool {
        call1(sys::HANDLE_CLOSE, h);
    }
    let mut d = [[0u8; 20]; 5];
    let [d0, d1, d2, d3, d4] = &mut d;
    write_parts(
        log,
        &[
            "@fuzz seed=",
            decimal(seed, d0),
            " calls=",
            decimal(calls, d1),
            " ok=",
            decimal(oks, d2),
            " made=",
            decimal(made, d3),
            " odd=",
            decimal(odd, d4),
        ],
    );
    exit(if odd == 0 { 0 } else { 1 })
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
