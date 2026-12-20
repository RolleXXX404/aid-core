// SPDX-License-Identifier: Apache-2.0
//! Представления команд монитора (`mon`, концепт 7.1 и 9.4): разделы снимка — по-русски, таблицей
//! или строками, шириной до `WIDTH` столбцов (UART). Выборка столбцов — на команду; полные записи
//! (все поля) — `text::table` и машинные строки. Те же представления показывает `aidctl diag`.
//!
//! Ячейка — функция записи и общих сведений снимка (`Ctx`: время работы — для доли простоя, имена
//! процессов — для владельцев устройств). Таблица меряет ширину столбцов первым проходом и
//! печатает вторым — без кучи.

use core::fmt::{self, Write};

use aid_abi::diag;

use crate::field::{Record, View};
use crate::section::{cpu, dev, irq, mem, obj, pool, proc, sys, thread};
use crate::snap::{SectionView, Snapshot};
use crate::text::Human;

/// Ширина вывода для UART.
pub const WIDTH: usize = 80;

/// Физический счётчик может идти задолго до запуска гостя (например, под KVM).
/// В снимке сохраняем обе абсолютные отметки, в мониторе считаем время AID.
fn kernel_ns(r: &impl Record) -> u64 {
    r.get(&sys::UPTIME_NS).saturating_sub(r.get(&sys::ENTRY_NS))
}

/// Сведения со всего снимка для ячеек.
pub struct Ctx<'a> {
    /// Время работы, нс (раздел SYS; 0 — нет).
    pub uptime_ns: u64,
    pub snap: &'a Snapshot<'a>,
}

impl<'a> Ctx<'a> {
    pub fn new(snap: &'a Snapshot<'a>) -> Ctx<'a> {
        let uptime_ns = snap
            .section(diag::SYS)
            .and_then(|s| s.records().next())
            .map_or(0, |r| kernel_ns(&r));
        Ctx { uptime_ns, snap }
    }

    /// Имя процесса `pid` поколения `generation` (раздел PROC).
    fn name(&self, pid: u64, generation: u64) -> Option<View<'a>> {
        self.snap.section(diag::PROC)?.records().find(|p| {
            p.get(&proc::PID) == pid && p.get(&proc::GENERATION) == generation
        })
    }
}

/// Ячейка таблицы.
pub type Cell = fn(&mut dyn Write, &View<'_>, &Ctx<'_>) -> fmt::Result;

/// Столбец: заголовок, ячейка, выравнивание вправо (числа).
pub struct Col {
    pub title: &'static str,
    pub cell: Cell,
    pub right: bool,
}

/// Число знаков, которое пишет `f`.
fn measure(f: impl FnOnce(&mut dyn Write) -> fmt::Result) -> usize {
    struct Count(usize);
    impl Write for Count {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.0 += s.chars().count();
            Ok(())
        }
    }
    let mut c = Count(0);
    let _ = f(&mut c);
    c.0
}

fn pad(w: &mut dyn Write, n: usize) -> fmt::Result {
    for _ in 0..n {
        w.write_char(' ')?;
    }
    Ok(())
}

/// Наибольшее число столбцов.
const MAX_COLS: usize = 16;

/// Таблица: строка заголовков, по строке на запись; столбцы через пробел, числа — вправо.
pub fn table<'a, I>(w: &mut dyn Write, cols: &[Col], rows: I, ctx: &Ctx<'_>) -> fmt::Result
where
    I: Iterator<Item = View<'a>> + Clone,
{
    let cols = &cols[..cols.len().min(MAX_COLS)];
    let mut widths = [0usize; MAX_COLS];
    for (i, c) in cols.iter().enumerate() {
        widths[i] = c.title.chars().count();
    }
    for r in rows.clone() {
        for (i, c) in cols.iter().enumerate() {
            widths[i] = widths[i].max(measure(|w| (c.cell)(w, &r, ctx)));
        }
    }
    let last = cols.len().saturating_sub(1);
    for (i, c) in cols.iter().enumerate() {
        let gap = widths[i] - c.title.chars().count();
        if c.right {
            pad(w, gap)?;
        }
        w.write_str(c.title)?;
        if !c.right && i != last {
            pad(w, gap)?;
        }
        if i != last {
            w.write_char(' ')?;
        }
    }
    w.write_char('\n')?;
    for r in rows {
        for (i, c) in cols.iter().enumerate() {
            let gap = widths[i] - measure(|w| (c.cell)(w, &r, ctx));
            if c.right {
                pad(w, gap)?;
            }
            (c.cell)(w, &r, ctx)?;
            if !c.right && i != last {
                pad(w, gap)?;
            }
            if i != last {
                w.write_char(' ')?;
            }
        }
        w.write_char('\n')?;
    }
    Ok(())
}

/// Отметка у раздела, чьи данные неполны (`BUSY`, `TRUNCATED`).
fn note(w: &mut dyn Write, s: &SectionView<'_>) -> fmt::Result {
    if s.busy() {
        w.write_str("  (данные неполны: блокировка была занята)\n")?;
    }
    if s.truncated() {
        writeln!(w, "  (показано {} из {})", s.entry.count, s.entry.total)?;
    }
    Ok(())
}

/// Раздел нет в снимке (нет права INSPECT или не просили).
fn missing(w: &mut dyn Write, what: &str) -> fmt::Result {
    writeln!(w, "{what}: нет в снимке (нужно право INSPECT у Diag)")
}

/// «12,5 мс» — время для человека.
struct Ns(u64);

impl fmt::Display for Ns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut r = crate::field::Rec::new();
        r.set(&sys::UPTIME_NS, self.0);
        write!(f, "{}", Human(&r, &sys::UPTIME_NS))
    }
}

/// «1,5 МиБ» — байты для человека.
struct Bytes(u64);

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut r = crate::field::Rec::new();
        r.set(&mem::RAM, self.0);
        write!(f, "{}", Human(&r, &mem::RAM))
    }
}

/// «-», если значение — «нет» (все единицы), иначе число.
fn opt(w: &mut dyn Write, v: u64, none: u64) -> fmt::Result {
    if v == none { w.write_char('-') } else { write!(w, "{v}") }
}

const NONE16: u64 = u16::MAX as u64;
const NONE32: u64 = u32::MAX as u64;

/// Состояние ЦП-ядра по-русски.
fn cpu_state(v: u64) -> &'static str {
    match v {
        cpu::ABSENT => "нет",
        cpu::ONLINE => "в сети",
        cpu::LATE => "опоздало",
        cpu::FAILED => "сбой",
        cpu::STOPPED => "стоп",
        cpu::RUNNING => "висит",
        cpu::PROBED => "опрошено",
        _ => "?",
    }
}

/// `uptime`: время работы, вход в ядро, этапы загрузки, версия, режим.
pub fn uptime(w: &mut dyn Write, s: &Snapshot<'_>) -> fmt::Result {
    let Some(r) = s.section(diag::SYS).and_then(|x| x.records().next()) else {
        return missing(w, "Система");
    };
    writeln!(w, "время работы: {} мс", kernel_ns(&r) / 1_000_000)?;
    let version = core::str::from_utf8(r.text(&sys::VERSION)).unwrap_or("?");
    let mode = if r.get(&sys::MODE) == sys::SERVICE { "служба" } else { "проверки" };
    writeln!(w, "ядро {version}, ABI {}, режим: {mode}", r.get(&sys::ABI))?;
    writeln!(
        w,
        "ЦП-ядер в сети {} из {}; процессов {}, потоков {}",
        r.get(&sys::ONLINE),
        r.get(&sys::CORES),
        r.get(&sys::PROCS),
        r.get(&sys::THREADS)
    )?;
    let init = r.get(&sys::INIT_NS);
    write!(w, "счётчик при входе в ядро — {}", Ns(r.get(&sys::ENTRY_NS)))?;
    if init != 0 {
        write!(w, "\ninit — через {} после входа", Ns(init))?;
    }
    w.write_char('\n')?;
    const STAGES: &str = "этапы загрузки, мс от входа в ядро:";
    w.write_str(STAGES)?;
    let mut col = STAGES.chars().count();
    for (i, name) in sys::STAGES.iter().enumerate() {
        let us = r.item(&sys::STAGES_US, i);
        if us == 0 {
            continue;
        }
        let ms = us / 1000;
        let piece = measure(|w| write!(w, " {name} {ms}"));
        if col + piece > WIDTH {
            w.write_str("\n ")?;
            col = 1;
        }
        write!(w, " {name} {ms}")?;
        col += piece;
    }
    w.write_char('\n')?;
    writeln!(
        w,
        "журнал ядра: записей {}, вытеснено {}; отказов DEBUG_WRITE {}",
        r.get(&sys::KLOG_NEXT),
        r.get(&sys::KLOG_LOST),
        r.get(&sys::LOG_REFUSED)
    )
}

/// `cpu`: ЦП-ядра — состояние, класс, частота, доля простоя, переключения, прерывания, поток.
pub fn cpus(w: &mut dyn Write, s: &Snapshot<'_>) -> fmt::Result {
    let Some(sec) = s.section(diag::CPU) else {
        return missing(w, "ЦП-ядра");
    };
    let ctx = Ctx::new(s);
    let online = sec.records().filter(|r| r.get(&cpu::STATE) == cpu::ONLINE).count();
    writeln!(w, "ЦП-ядра: в сети {online} из {}", sec.entry.count)?;
    let cols = [
        Col { title: "№", cell: |w, r, _| write!(w, "{}", r.get(&cpu::N)), right: true },
        Col { title: "сост.", cell: |w, r, _| w.write_str(cpu_state(r.get(&cpu::STATE))), right: false },
        Col {
            title: "класс",
            cell: |w, r, _| {
                write!(w, "{}", r.get(&cpu::CLASS))?;
                let m = r.get(&cpu::MCLASS);
                if m != u64::from(u8::MAX) && m != r.get(&cpu::CLASS) {
                    write!(w, "/{m}")?;
                }
                Ok(())
            },
            right: true,
        },
        Col { title: "кл.", cell: |w, r, _| write!(w, "{}", r.get(&cpu::CLUSTER)), right: true },
        Col { title: "МГц", cell: |w, r, _| opt(w, r.get(&cpu::MHZ), 0), right: true },
        Col {
            title: "простой",
            cell: |w, r, ctx| match (u128::from(r.get(&cpu::IDLE_NS)) * 100)
                .checked_div(u128::from(ctx.uptime_ns))
            {
                Some(p) => write!(w, "{}%", p.min(100)),
                None => w.write_char('-'),
            },
            right: true,
        },
        Col { title: "перекл.", cell: |w, r, _| write!(w, "{}", r.get(&cpu::SWITCHES)), right: true },
        Col { title: "таймер", cell: |w, r, _| write!(w, "{}", r.get(&cpu::TIMER_IRQS)), right: true },
        Col { title: "звонки", cell: |w, r, _| write!(w, "{}", r.get(&cpu::IPIS)), right: true },
        Col {
            title: "IPC",
            cell: |w, r, _| write!(w, "{}", r.get(&cpu::IPC_FAST).saturating_add(r.get(&cpu::IPC_SLOW))),
            right: true,
        },
        Col { title: "поток", cell: |w, r, _| opt(w, r.get(&cpu::CURRENT), NONE32), right: true },
    ];
    table(w, &cols, sec.records(), &ctx)?;
    note(w, &sec)
}

/// `mem`: память — ОЗУ, запас ядра, пул программ, корневой пул, объекты памяти.
pub fn memory(w: &mut dyn Write, s: &Snapshot<'_>) -> fmt::Result {
    let Some(sec) = s.section(diag::MEM) else {
        return missing(w, "Память");
    };
    let Some(r) = sec.records().next() else {
        return w.write_str("Память: аллокатор ещё не запущен\n");
    };
    writeln!(w, "Память: ОЗУ {}, кадр {}", Bytes(r.get(&mem::RAM)), Bytes(r.get(&mem::FRAME_BYTES)))?;
    writeln!(
        w,
        "  запас ядра: {}, свободно {}, выдано ядру {}",
        Bytes(r.get(&mem::KERNEL)),
        Bytes(r.get(&mem::KERNEL_FREE)),
        Bytes(r.get(&mem::KERNEL_USED))
    )?;
    writeln!(
        w,
        "  пул программ: {}, свободно {}",
        Bytes(r.get(&mem::USER)),
        Bytes(r.get(&mem::USER_FREE))
    )?;
    writeln!(
        w,
        "  корневой пул: лимит {}, занято {}",
        Bytes(r.get(&mem::ROOT_LIMIT)),
        Bytes(r.get(&mem::ROOT_USED))
    )?;
    writeln!(
        w,
        "  объектов памяти: {}, закреплено ядром {}",
        r.get(&mem::MEMOBJS),
        r.get(&mem::WIRED)
    )?;
    note(w, &sec)
}

/// Имена видов таблиц объектов (раздел OBJ) по-русски.
const OBJ_NAMES: [&str; 16] = [
    "процессы",
    "потоки",
    "объекты памяти",
    "точки входа",
    "уведомления",
    "каналы",
    "таймеры",
    "кольца",
    "порты",
    "контексты план.",
    "отзыватели",
    "пулы",
    "устройства (взяты)",
    "домены DMA",
    "линии SPI драйверов",
    "LPI драйверов",
];

/// `objs`: занятость таблиц объектов ядра.
pub fn objects(w: &mut dyn Write, s: &Snapshot<'_>) -> fmt::Result {
    let Some(sec) = s.section(diag::OBJ) else {
        return missing(w, "Таблицы объектов");
    };
    let ctx = Ctx::new(s);
    w.write_str("Таблицы объектов ядра:\n")?;
    let cols = [
        Col {
            title: "таблица",
            cell: |w, r, _| match OBJ_NAMES.get(r.get(&obj::KIND) as usize) {
                Some(n) => w.write_str(n),
                None => write!(w, "вид {}", r.get(&obj::KIND)),
            },
            right: false,
        },
        Col { title: "живых", cell: |w, r, _| opt(w, r.get(&obj::LIVE), NONE32), right: true },
        Col { title: "ёмкость", cell: |w, r, _| write!(w, "{}", r.get(&obj::CAPACITY)), right: true },
        Col {
            title: "доля",
            cell: |w, r, _| match (r.get(&obj::LIVE), r.get(&obj::CAPACITY)) {
                (NONE32, _) | (_, 0) => w.write_char('-'),
                (l, c) => write!(w, "{}%", l * 100 / c),
            },
            right: true,
        },
    ];
    table(w, &cols, sec.records(), &ctx)?;
    note(w, &sec)
}

/// Состояние процесса по-русски.
fn proc_state(v: u64) -> &'static str {
    match v {
        1 => "жив",
        2 => "уходит",
        3 => "мёртв",
        _ => "?",
    }
}

/// Состояние потока по-русски.
fn thread_state(v: u64) -> &'static str {
    match v {
        1 => "новый",
        2 => "готов",
        3 => "мёртв",
        4 => "ждёт",
        _ => "?",
    }
}

/// Имя из текстового поля (неверный UTF-8 — «?»).
fn name(w: &mut dyn Write, bytes: &[u8]) -> fmt::Result {
    match core::str::from_utf8(bytes) {
        Ok(s) if !s.is_empty() => w.write_str(s),
        _ => w.write_char('?'),
    }
}

/// `proc`: процессы и их потоки.
pub fn processes(w: &mut dyn Write, s: &Snapshot<'_>) -> fmt::Result {
    let Some(sec) = s.section(diag::PROC) else {
        return missing(w, "Процессы");
    };
    let ctx = Ctx::new(s);
    writeln!(w, "Процессы: {}", sec.entry.count)?;
    let cols = [
        Col { title: "PID", cell: |w, r, _| write!(w, "{}", r.get(&proc::PID)), right: true },
        Col { title: "имя", cell: |w, r, _| name(w, r.text(&proc::NAME)), right: false },
        Col { title: "сост.", cell: |w, r, _| w.write_str(proc_state(r.get(&proc::STATE))), right: false },
        Col { title: "потоков", cell: |w, r, _| write!(w, "{}", r.get(&proc::THREADS)), right: true },
        Col { title: "кадров", cell: |w, r, _| write!(w, "{}", r.get(&proc::PAGES)), right: true },
        Col { title: "время ЦП", cell: |w, r, _| write!(w, "{}", Ns(r.get(&proc::CPU_NS))), right: true },
        Col { title: "пул", cell: |w, r, _| opt(w, r.get(&proc::POOL), NONE16), right: true },
        Col { title: "дескр.", cell: |w, r, _| opt(w, r.get(&proc::HANDLES), NONE16), right: true },
        Col {
            title: "код",
            cell: |w, r, _| match r.get(&proc::STATE) {
                // У живого процесса кода ещё нет (в поле — код последнего ушедшего потока).
                1 => w.write_char('-'),
                _ => write!(w, "{}", r.signed(&proc::EXIT_CODE)),
            },
            right: true,
        },
    ];
    table(w, &cols, sec.records(), &ctx)?;
    note(w, &sec)?;
    let Some(th) = s.section(diag::THREAD) else {
        return Ok(());
    };
    writeln!(w, "Потоки: {}", th.entry.count)?;
    let cols = [
        Col { title: "TID", cell: |w, r, _| write!(w, "{}", r.get(&thread::TID)), right: true },
        Col { title: "PID", cell: |w, r, _| write!(w, "{}", r.get(&thread::PID)), right: true },
        Col { title: "сост.", cell: |w, r, _| w.write_str(thread_state(r.get(&thread::STATE))), right: false },
        Col {
            title: "ждёт",
            cell: |w, r, _| match r.get(&thread::WAIT) {
                0 => w.write_char('-'),
                k => match thread::WAITS.get(k as usize) {
                    Some(n) => w.write_str(n),
                    None => write!(w, "{k}"),
                },
            },
            right: false,
        },
        Col { title: "объект", cell: |w, r, _| opt(w, r.get(&thread::BLOCKED_ON), NONE32), right: true },
        Col { title: "ядро", cell: |w, r, _| opt(w, r.get(&thread::HOME), NONE16), right: true },
        Col { title: "время ЦП", cell: |w, r, _| write!(w, "{}", Ns(r.get(&thread::CPU_NS))), right: true },
    ];
    table(w, &cols, th.records(), &ctx)?;
    note(w, &th)
}

/// Вид устройства по-русски.
fn dev_kind(v: u64) -> &'static str {
    match v {
        aid_abi::device::VIRTIO_MMIO => "virtio",
        aid_abi::device::PCI => "PCIe",
        aid_abi::device::PCI_HOST => "мост PCIe",
        aid_abi::device::UART_PL011 => "UART",
        _ => "?",
    }
}

/// `dev`: устройства — вид, регистры, линия, кем взяты.
pub fn devices(w: &mut dyn Write, s: &Snapshot<'_>) -> fmt::Result {
    let Some(sec) = s.section(diag::DEV) else {
        return missing(w, "Устройства");
    };
    let ctx = Ctx::new(s);
    let claimed = sec.records().filter(|r| r.get(&dev::FLAGS) & dev::CLAIMED != 0).count();
    writeln!(w, "Устройства: {}, взято {claimed}", sec.entry.count)?;
    let cols = [
        Col { title: "№", cell: |w, r, _| write!(w, "{}", r.get(&dev::N)), right: true },
        Col { title: "вид", cell: |w, r, _| w.write_str(dev_kind(r.get(&dev::KIND))), right: false },
        Col { title: "адрес", cell: |w, r, _| write!(w, "{:#x}", r.get(&dev::BASE)), right: false },
        Col { title: "размер", cell: |w, r, _| write!(w, "{}", Bytes(r.get(&dev::SIZE))), right: true },
        Col { title: "INTID", cell: |w, r, _| opt(w, r.get(&dev::INTID), 0), right: true },
        Col {
            title: "DMA",
            cell: |w, r, _| w.write_str(if r.get(&dev::FLAGS) & dev::COHERENT != 0 { "когер." } else { "-" }),
            right: false,
        },
        Col {
            title: "взял",
            cell: |w, r, ctx| {
                if r.get(&dev::FLAGS) & dev::CLAIMED == 0 {
                    return w.write_char('-');
                }
                let (pid, generation) = (r.get(&dev::OWNER), r.get(&dev::OWNER_GEN));
                if pid == NONE32 {
                    return w.write_char('?');
                }
                write!(w, "{pid}")?;
                match ctx.name(pid, generation) {
                    Some(p) => {
                        w.write_char(' ')?;
                        name(w, p.text(&proc::NAME))
                    }
                    None => Ok(()),
                }
            },
            right: false,
        },
    ];
    table(w, &cols, sec.records(), &ctx)?;
    note(w, &sec)
}

/// `irq`: линии прерываний — вид, владелец, устройство, срабатывания.
pub fn interrupts(w: &mut dyn Write, s: &Snapshot<'_>) -> fmt::Result {
    let Some(sec) = s.section(diag::IRQ) else {
        return missing(w, "Прерывания");
    };
    let ctx = Ctx::new(s);
    writeln!(w, "Линии прерываний: {}", sec.entry.count)?;
    let cols = [
        Col { title: "INTID", cell: |w, r, _| write!(w, "{}", r.get(&irq::INTID)), right: true },
        Col {
            title: "вид",
            cell: |w, r, _| w.write_str(irq::KINDS.get(r.get(&irq::KIND) as usize).copied().unwrap_or("?")),
            right: false,
        },
        Col {
            title: "владелец",
            cell: |w, r, _| {
                w.write_str(match r.get(&irq::OWNER) {
                    irq::TIMER => "таймер ядра",
                    irq::IPI => "звонки ЦП-ядер",
                    irq::STOP => "стоп (паника)",
                    irq::KERNEL => "ядро",
                    irq::DEVICE_OWNED => "устройство",
                    _ => "?",
                })
            },
            right: false,
        },
        Col { title: "устр.", cell: |w, r, _| opt(w, r.get(&irq::DEVICE), NONE32), right: true },
        Col { title: "срабатываний", cell: |w, r, _| write!(w, "{}", r.get(&irq::FIRED)), right: true },
    ];
    table(w, &cols, sec.records(), &ctx)?;
    note(w, &sec)
}

/// `pool`: пулы памяти — дерево, лимиты, занятое, пик.
pub fn pools(w: &mut dyn Write, s: &Snapshot<'_>) -> fmt::Result {
    let Some(sec) = s.section(diag::POOL) else {
        return missing(w, "Пулы");
    };
    let ctx = Ctx::new(s);
    writeln!(w, "Пулы памяти: {}", sec.entry.count)?;
    let cols = [
        Col { title: "№", cell: |w, r, _| write!(w, "{}", r.get(&pool::ID)), right: true },
        Col { title: "родитель", cell: |w, r, _| opt(w, r.get(&pool::PARENT), NONE16), right: true },
        Col { title: "лимит", cell: |w, r, _| write!(w, "{}", Bytes(r.get(&pool::LIMIT))), right: true },
        Col { title: "занято", cell: |w, r, _| write!(w, "{}", Bytes(r.get(&pool::USED))), right: true },
        Col { title: "пик", cell: |w, r, _| write!(w, "{}", Bytes(r.get(&pool::PEAK))), right: true },
        Col {
            title: "мягкий",
            cell: |w, r, _| match r.get(&pool::SOFT) {
                0 => w.write_char('-'),
                v => write!(w, "{}", Bytes(v)),
            },
            right: true,
        },
        Col {
            title: "проц.",
            cell: |w, r, _| {
                let k = aid_abi::pool::PROCESS;
                write!(w, "{}/{}", r.item(&pool::OBJS, k), r.item(&pool::QUOTA, k))
            },
            right: true,
        },
        Col { title: "ссылок", cell: |w, r, _| write!(w, "{}", r.get(&pool::REFS)), right: true },
    ];
    table(w, &cols, sec.records(), &ctx)?;
    note(w, &sec)
}

/// Виды объектов по номерам `aid_abi::obj` — имена ABI.
pub const KIND_NAMES: [&str; 27] = [
    "?",
    "Log",
    "Clock",
    "Topology",
    "Revoker",
    "Thread",
    "Process",
    "SchedCtx",
    "SchedControl",
    "Endpoint",
    "Notification",
    "BootPackage",
    "MemObj",
    "Channel",
    "Timer",
    "Devices",
    "Mmio",
    "Interrupt",
    "Dma",
    "Ring",
    "DmaDomain",
    "Port",
    "Power",
    "Trace",
    "Pool",
    "Diag",
    "Framebuffer",
];

/// Права по битам `aid_abi::rights` — имена ABI.
pub const RIGHT_NAMES: [&str; 11] = [
    "READ",
    "WRITE",
    "EXECUTE",
    "MAP",
    "DUPLICATE",
    "TRANSFER",
    "SIGNAL",
    "WAIT",
    "MANAGE",
    "INSPECT",
    "TERMINATE",
];

/// `caps`: свои capabilities по записям `HANDLE_LIST` (`aid_abi::handle_list::RECORD` байт:
/// дескриптор u32, вид u16, резерв, права u32, резерв) — дескриптор, вид, права; в заголовке —
/// сколько из них можно передать дальше (TRANSFER: запечатанные — нельзя, ADR 061). Права, не
/// влезшие в строку, переносятся под свой столбец. Хвост короче записи не читается.
pub fn caps(w: &mut dyn Write, list: &[u8]) -> fmt::Result {
    use aid_abi::handle_list::RECORD;
    use aid_abi::rights;
    let (recs, _) = list.as_chunks::<RECORD>();
    let word = |r: &[u8; RECORD], at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
    let movable = recs.iter().filter(|r| word(r, 8) & rights::TRANSFER != 0).count();
    writeln!(w, "Capabilities: {}, передаваемых (TRANSFER) — {movable}", recs.len())?;
    // Столбцы общие для всех строк: дескриптор — по самому длинному, права — за самым длинным
    // именем вида.
    let hw = recs.iter().map(|r| measure(|w| write!(w, "{}", word(r, 0)))).max().unwrap_or(0).max(8);
    let head = hw + 1 + 12;
    writeln!(w, "{:>hw$} {:<12} права", "дескр.", "вид")?;
    for r in recs {
        let (h, kind, bits) = (word(r, 0), u16::from_le_bytes([r[4], r[5]]), word(r, 8));
        let name = KIND_NAMES.get(usize::from(kind)).copied().unwrap_or("?");
        write!(w, "{h:>hw$} {name}")?;
        let mut col = hw + 1 + name.chars().count();
        let unknown = bits & !rights::ALL;
        let mut put = |w: &mut dyn Write, piece: &dyn fmt::Display| -> fmt::Result {
            let n = measure(|w| write!(w, " {piece}"));
            if col > head && col + n > WIDTH {
                w.write_char('\n')?;
                col = 0;
            }
            pad(w, head.saturating_sub(col))?;
            col = col.max(head) + n;
            write!(w, " {piece}")
        };
        for (bit, right) in RIGHT_NAMES.iter().enumerate() {
            if bits >> bit & 1 != 0 {
                put(w, right)?;
            }
        }
        if unknown != 0 {
            put(w, &format_args!("{unknown:#x}"))?;
        }
        if bits == 0 {
            put(w, &"—")?;
        }
        w.write_char('\n')?;
    }
    Ok(())
}

/// Представление команды.
pub type Render = fn(&mut dyn Write, &Snapshot<'_>) -> fmt::Result;

/// Команды монитора, которые показывают снимок: имя, разделы-источники, представление.
pub const COMMANDS: [(&str, &[u16], Render); 8] = [
    ("uptime", &[diag::SYS], uptime),
    ("cpu", &[diag::SYS, diag::CPU], cpus),
    ("mem", &[diag::MEM], memory),
    ("objs", &[diag::OBJ], objects),
    ("proc", &[diag::PROC, diag::THREAD], processes),
    ("dev", &[diag::DEV, diag::PROC], devices),
    ("irq", &[diag::IRQ], interrupts),
    ("pool", &[diag::POOL], pools),
];

/// Представление команды `name` и маска разделов, которые ему нужны.
pub fn command(name: &str) -> Option<(u64, Render)> {
    COMMANDS.iter().find(|c| c.0 == name).map(|c| {
        let mask = c.1.iter().fold(0, |m, &k| m | diag::bit(k));
        (mask, c.2)
    })
}
