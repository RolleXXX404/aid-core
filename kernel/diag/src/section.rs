// SPDX-License-Identifier: Apache-2.0
//! Разделы снимка (концепт 7.1–7.3, ADR 060): шаг записи и поля. Раскладка — контракт ABI:
//! поля не переставляются и не удаляются, новые — только в конец записи (шаг растёт). Таблицы
//! имён (`Kind::Name`, `Kind::Flags`) только пополняются.

use aid_abi::diag;

use crate::field::{Field, Kind};

/// Раздел снимка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    /// Код (`aid_abi::diag`): бит маски — `1 << kind`.
    pub kind: u16,
    /// Версия записей раздела (несовместимая смена — новая версия).
    pub version: u16,
    /// Имя в машинной строке (`section=cpu`).
    pub name: &'static str,
    /// Заголовок для человека.
    pub title: &'static str,
    /// Шаг записи, байт (кратен 8, не больше `field::MAX_STRIDE`).
    pub stride: u32,
    pub fields: &'static [Field],
}

impl Section {
    /// Поле по имени машинной строки.
    pub fn field(&self, name: &str) -> Option<&'static Field> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// Система.
pub mod sys {
    use super::*;
    /// Показание физического счётчика в нс. Для времени в ядре вычесть ENTRY_NS.
    pub const UPTIME_NS: Field = Field::new("uptime_ns", 0, Kind::Ns);
    /// Счётчик при входе в ядро. Начало отсчёта у ВМ может предшествовать запуску прошивки.
    pub const ENTRY_NS: Field = Field::new("entry_ns", 8, Kind::Ns);
    /// От входа в ядро до запуска init (0 — init ещё не запущен).
    pub const INIT_NS: Field = Field::new("init_ns", 16, Kind::Ns);
    /// Биты возможностей (`SYSTEM_INFO`).
    pub const FEATURES: Field = Field::new("features", 24, Kind::Hex64);
    pub const ABI: Field = Field::new("abi", 32, Kind::U32);
    /// ЦП-ядер в описании и в сети.
    pub const CORES: Field = Field::new("cores", 36, Kind::U16);
    pub const ONLINE: Field = Field::new("online", 38, Kind::U16);
    pub const CLASSES: Field = Field::new("classes", 40, Kind::U16);
    pub const MODE: Field = Field::new("mode", 42, Kind::Name(&MODES));
    pub const PROCS: Field = Field::new("procs", 44, Kind::U32);
    pub const THREADS: Field = Field::new("threads", 48, Kind::U32);
    /// Отказов `DEBUG_WRITE` по бюджету журнала (ADR 059).
    pub const LOG_REFUSED: Field = Field::new("log_refused", 52, Kind::U32);
    /// Номер следующей записи журнала ядра и вытесненных из кольца.
    pub const KLOG_NEXT: Field = Field::new("klog_next", 56, Kind::U64);
    pub const KLOG_LOST: Field = Field::new("klog_lost", 64, Kind::U64);
    pub const VERSION: Field = Field::new("version", 72, Kind::Text(16));
    /// Этапы загрузки (`STAGES`) от входа в ядро, мкс; 0 — не пройден.
    pub const STAGES_US: Field = Field::new("stages_us", 88, Kind::List32(10));

    pub const MODES: [&str; 2] = ["checks", "service"];
    pub const CHECKS: u64 = 0;
    pub const SERVICE: u64 = 1;
    /// Этапы загрузки — имена строк `@aid:stage`; `init-start` — запуск init.
    pub const STAGES: [&str; 10] = [
        "probe",
        "early-mmu",
        "summary",
        "mmu",
        "irq",
        "smp",
        "calib",
        "selftests",
        "init-start",
        "init",
    ];

    pub const FIELDS: &[Field] = &[
        UPTIME_NS,
        ENTRY_NS,
        INIT_NS,
        FEATURES,
        ABI,
        CORES,
        ONLINE,
        CLASSES,
        MODE,
        PROCS,
        THREADS,
        LOG_REFUSED,
        KLOG_NEXT,
        KLOG_LOST,
        VERSION,
        STAGES_US,
    ];
}

/// ЦП-ядро.
pub mod cpu {
    use super::*;
    pub const N: Field = Field::new("n", 0, Kind::U16);
    pub const CLUSTER: Field = Field::new("cluster", 2, Kind::U16);
    /// Класс по декларации (модель MIDR и L2) и по замерам (`-` — не измерен).
    pub const CLASS: Field = Field::new("class", 4, Kind::U8);
    pub const STATE: Field = Field::new("state", 5, Kind::Name(&STATES));
    pub const MCLASS: Field = Field::new("mclass", 6, Kind::Opt8);
    pub const MPIDR: Field = Field::new("mpidr", 8, Kind::Hex64);
    pub const MIDR: Field = Field::new("midr", 16, Kind::Hex32);
    /// Текущий поток (только с INSPECT; `-` — простой или скрыт).
    pub const CURRENT: Field = Field::new("current", 20, Kind::Opt32);
    pub const SWITCHES: Field = Field::new("switches", 24, Kind::U64);
    pub const PREEMPTIONS: Field = Field::new("preemptions", 32, Kind::U64);
    pub const WAKEUPS: Field = Field::new("wakeups", 40, Kind::U64);
    pub const IDLE_NS: Field = Field::new("idle_ns", 48, Kind::Ns);
    /// Прерываний таймера и принятых звонков ЦП-ядер (прерывания устройств — в разделе IRQ).
    pub const TIMER_IRQS: Field = Field::new("timer_irqs", 56, Kind::U64);
    pub const IPIS: Field = Field::new("ipis", 64, Kind::U64);
    pub const IPC_FAST: Field = Field::new("ipc_fast", 72, Kind::U64);
    pub const IPC_SLOW: Field = Field::new("ipc_slow", 80, Kind::U64);
    pub const FP_SWITCHES: Field = Field::new("fp_switches", 88, Kind::U64);
    pub const THROTTLES: Field = Field::new("throttles", 96, Kind::U64);
    /// Готовых потоков с этим домашним ЦП-ядром.
    pub const LOAD: Field = Field::new("load", 104, Kind::U32);
    /// Частота по замеру калибровки, МГц (0 — нет).
    pub const MHZ: Field = Field::new("mhz", 108, Kind::U32);
    /// Наибольшая замеренная глубина стека ядра, байт.
    pub const STACK_PEAK: Field = Field::new("stack_peak", 112, Kind::U32);

    pub const STATES: [&str; 7] = [
        "absent", "online", "late", "failed", "stopped", "running", "probed",
    ];
    /// Не опрошено (нет метода запуска, PSCI, …).
    pub const ABSENT: u64 = 0;
    /// В планировщике.
    pub const ONLINE: u64 = 1;
    /// Вошло позже срока и запарковано (AUD2-03).
    pub const LATE: u64 = 2;
    /// `CPU_ON` отказал или срок опроса вышел.
    pub const FAILED: u64 = 3;
    /// Аварийная сводка: остановлено сигналом «стоп».
    pub const STOPPED: u64 = 4;
    /// Аварийная сводка: на «стоп» не ответило (IRQ замаскированы — висит в ядре).
    pub const RUNNING: u64 = 5;
    /// Опрошено, но в планировщик не вошло.
    pub const PROBED: u64 = 6;

    pub const FIELDS: &[Field] = &[
        N,
        CLUSTER,
        CLASS,
        STATE,
        MCLASS,
        MPIDR,
        MIDR,
        CURRENT,
        SWITCHES,
        PREEMPTIONS,
        WAKEUPS,
        IDLE_NS,
        TIMER_IRQS,
        IPIS,
        IPC_FAST,
        IPC_SLOW,
        FP_SWITCHES,
        THROTTLES,
        LOAD,
        MHZ,
        STACK_PEAK,
    ];
}

/// Память — итоги.
pub mod mem {
    use super::*;
    pub const FRAME_BYTES: Field = Field::new("frame_bytes", 0, Kind::U32);
    pub const RAM: Field = Field::new("ram", 8, Kind::Bytes);
    /// Запас ядра: всего, свободно, выдано ядру.
    pub const KERNEL: Field = Field::new("kernel", 16, Kind::Bytes);
    pub const KERNEL_FREE: Field = Field::new("kernel_free", 24, Kind::Bytes);
    pub const KERNEL_USED: Field = Field::new("kernel_used", 32, Kind::Bytes);
    /// Пул программ: всего и свободно.
    pub const USER: Field = Field::new("user", 40, Kind::Bytes);
    pub const USER_FREE: Field = Field::new("user_free", 48, Kind::Bytes);
    /// Корневой пул: лимит и занято (свои списания и лимиты дочерних).
    pub const ROOT_LIMIT: Field = Field::new("root_limit", 56, Kind::Bytes);
    pub const ROOT_USED: Field = Field::new("root_used", 64, Kind::Bytes);
    /// Объектов памяти и из них закреплённых ядром.
    pub const MEMOBJS: Field = Field::new("memobjs", 72, Kind::U32);
    pub const WIRED: Field = Field::new("wired", 76, Kind::U32);

    pub const FIELDS: &[Field] = &[
        FRAME_BYTES,
        RAM,
        KERNEL,
        KERNEL_FREE,
        KERNEL_USED,
        USER,
        USER_FREE,
        ROOT_LIMIT,
        ROOT_USED,
        MEMOBJS,
        WIRED,
    ];
}

/// Занятость таблицы объектов ядра.
pub mod obj {
    use super::*;
    pub const KIND: Field = Field::new("kind", 0, Kind::Name(&KINDS));
    /// Живых (`-` — таблица занята на аварийном пути).
    pub const LIVE: Field = Field::new("live", 4, Kind::Opt32);
    pub const CAPACITY: Field = Field::new("capacity", 8, Kind::U32);

    /// Виды 0–11 — `aid_abi::pool` (объекты с квотой), дальше — таблицы без квот.
    pub const KINDS: [&str; 16] = [
        "process",
        "thread",
        "memobj",
        "endpoint",
        "notification",
        "channel",
        "timer",
        "ring",
        "port",
        "schedctx",
        "revoker",
        "pool",
        "device",
        "dma_domain",
        "spi",
        "lpi",
    ];
    pub const DEVICE: u64 = 12;
    pub const DMA_DOMAIN: u64 = 13;
    pub const SPI: u64 = 14;
    pub const LPI: u64 = 15;

    pub const FIELDS: &[Field] = &[KIND, LIVE, CAPACITY];
}

/// Процесс.
pub mod proc {
    use super::*;
    pub const PID: Field = Field::new("pid", 0, Kind::U32);
    /// Поколение слота: растёт со смертью процесса в нём.
    pub const GENERATION: Field = Field::new("generation", 4, Kind::U32);
    pub const STATE: Field = Field::new("state", 8, Kind::Name(&STATES));
    pub const THREADS: Field = Field::new("threads", 12, Kind::U32);
    pub const EXIT_CODE: Field = Field::new("exit_code", 16, Kind::I64);
    /// Кадров под адресным пространством.
    pub const PAGES: Field = Field::new("pages", 24, Kind::U64);
    /// Время ЦП: ушедших потоков и живых.
    pub const CPU_NS: Field = Field::new("cpu_ns", 32, Kind::Ns);
    pub const POOL: Field = Field::new("pool", 40, Kind::Opt16);
    /// Занятых дескрипторов (`-` — CSpace занята на аварийном пути).
    pub const HANDLES: Field = Field::new("handles", 42, Kind::Opt16);
    pub const NAME: Field = Field::new("name", 48, Kind::Text(16));

    /// Коды — `aid_abi::process_state`; 0 — слот свободен.
    pub const STATES: [&str; 4] = ["free", "alive", "exiting", "dead"];

    pub const FIELDS: &[Field] = &[
        PID, GENERATION, STATE, THREADS, EXIT_CODE, PAGES, CPU_NS, POOL, HANDLES, NAME,
    ];
}

/// Поток.
pub mod thread {
    use super::*;
    pub const TID: Field = Field::new("tid", 0, Kind::U32);
    pub const PID: Field = Field::new("pid", 4, Kind::U32);
    pub const STATE: Field = Field::new("state", 8, Kind::Name(&STATES));
    pub const WAIT: Field = Field::new("wait", 9, Kind::Name(&WAITS));
    pub const HOME: Field = Field::new("home", 10, Kind::Opt16);
    pub const SC: Field = Field::new("sc", 12, Kind::Opt32);
    pub const CPU_NS: Field = Field::new("cpu_ns", 16, Kind::Ns);
    /// Номер объекта ожидания (точка входа получателя, уведомление, канал, кольцо, порт);
    /// `-` — нет или ключ не номер объекта (бэдж отправителя, адрес).
    pub const BLOCKED_ON: Field = Field::new("blocked_on", 24, Kind::Opt32);
    pub const FLAGS: Field = Field::new("flags", 28, Kind::Flags(&FLAG_NAMES));
    pub const EXIT_CODE: Field = Field::new("exit_code", 32, Kind::I64);

    /// Коды — `aid_abi::thread_state`; 0 — слот свободен.
    pub const STATES: [&str; 5] = ["free", "new", "runnable", "dead", "blocked"];
    /// Виды ожидания ядра (`wait::SEND…PORT`), 11 — забран для разбуждения.
    pub const WAITS: [&str; 12] = [
        "none", "send", "call", "recv", "reply", "notify", "addr", "channel", "ring", "sleep", "port",
        "claimed",
    ];
    pub const CLAIMED: u64 = 11;
    pub const FLAG_NAMES: [&str; 2] = ["throttled", "exception"];
    pub const THROTTLED: u64 = 1 << 0;
    pub const IN_EXCEPTION: u64 = 1 << 1;

    pub const FIELDS: &[Field] = &[
        TID, PID, STATE, WAIT, HOME, SC, CPU_NS, BLOCKED_ON, FLAGS, EXIT_CODE,
    ];
}

/// Пул памяти.
pub mod pool {
    use super::*;
    pub const ID: Field = Field::new("id", 0, Kind::U16);
    /// Родитель (`-` — корень).
    pub const PARENT: Field = Field::new("parent", 2, Kind::Opt16);
    pub const REFS: Field = Field::new("refs", 4, Kind::U32);
    pub const LIMIT: Field = Field::new("limit", 8, Kind::Bytes);
    pub const SOFT: Field = Field::new("soft", 16, Kind::Bytes);
    pub const USED: Field = Field::new("used", 24, Kind::Bytes);
    pub const PEAK: Field = Field::new("peak", 32, Kind::Bytes);
    /// Занятое выше мягкого лимита — сообщено.
    pub const PRESSURE: Field = Field::new("pressure", 40, Kind::U8);
    /// Квоты и занятые квоты по видам `aid_abi::pool`.
    pub const QUOTA: Field = Field::new("quota", 48, Kind::List16(12));
    pub const OBJS: Field = Field::new("objs", 72, Kind::List16(12));

    pub const FIELDS: &[Field] = &[ID, PARENT, REFS, LIMIT, SOFT, USED, PEAK, PRESSURE, QUOTA, OBJS];
}

/// Линия прерывания.
pub mod irq {
    use super::*;
    pub const INTID: Field = Field::new("intid", 0, Kind::U32);
    pub const KIND: Field = Field::new("kind", 4, Kind::Name(&KINDS));
    pub const OWNER: Field = Field::new("owner", 5, Kind::Name(&OWNERS));
    /// Устройство-владелец (`-` — у ядра или вектор MSI).
    pub const DEVICE: Field = Field::new("device", 8, Kind::Opt32);
    /// Срабатываний с загрузки (у линий ядра — сумма по ЦП-ядрам).
    pub const FIRED: Field = Field::new("fired", 16, Kind::U64);

    pub const KINDS: [&str; 4] = ["sgi", "ppi", "spi", "lpi"];
    pub const SGI: u64 = 0;
    pub const PPI: u64 = 1;
    pub const SPI: u64 = 2;
    pub const LPI: u64 = 3;
    pub const OWNERS: [&str; 5] = ["timer", "ipi", "stop", "kernel", "device"];
    pub const TIMER: u64 = 0;
    pub const IPI: u64 = 1;
    pub const STOP: u64 = 2;
    pub const KERNEL: u64 = 3;
    pub const DEVICE_OWNED: u64 = 4;

    pub const FIELDS: &[Field] = &[INTID, KIND, OWNER, DEVICE, FIRED];
}

/// Устройство.
pub mod dev {
    use super::*;
    pub const N: Field = Field::new("n", 0, Kind::U32);
    /// Вид (`aid_abi::device`).
    pub const KIND: Field = Field::new("kind", 4, Kind::U32);
    /// Первая область регистров: физический адрес и размер (как `DEVICE_INFO`).
    pub const BASE: Field = Field::new("base", 8, Kind::Hex64);
    pub const SIZE: Field = Field::new("size", 16, Kind::Hex64);
    pub const INTID: Field = Field::new("intid", 24, Kind::U32);
    /// Функция PCIe: `vendor | device << 16`.
    pub const IDS: Field = Field::new("ids", 28, Kind::Hex32);
    pub const FLAGS: Field = Field::new("flags", 32, Kind::Flags(&FLAG_NAMES));
    /// Кто взял (`DEVICE_CLAIM`): процесс и поколение его слота; `-` — свободно.
    pub const OWNER: Field = Field::new("owner", 36, Kind::Opt32);
    pub const OWNER_GEN: Field = Field::new("owner_gen", 40, Kind::U32);

    pub const FLAG_NAMES: [&str; 4] = ["claimed", "coherent", "pci", "bridge"];
    pub const CLAIMED: u64 = 1 << 0;
    pub const COHERENT: u64 = 1 << 1;
    pub const PCI: u64 = 1 << 2;
    pub const BRIDGE: u64 = 1 << 3;

    pub const FIELDS: &[Field] = &[N, KIND, BASE, SIZE, INTID, IDS, FLAGS, OWNER, OWNER_GEN];
}

pub const SYS: Section = Section {
    kind: diag::SYS,
    version: 1,
    name: "sys",
    title: "Система",
    stride: 128,
    fields: sys::FIELDS,
};
pub const CPU: Section = Section {
    kind: diag::CPU,
    version: 1,
    name: "cpu",
    title: "ЦП-ядра",
    stride: 120,
    fields: cpu::FIELDS,
};
pub const MEM: Section = Section {
    kind: diag::MEM,
    version: 1,
    name: "mem",
    title: "Память",
    stride: 80,
    fields: mem::FIELDS,
};
pub const OBJ: Section = Section {
    kind: diag::OBJ,
    version: 1,
    name: "obj",
    title: "Таблицы объектов",
    stride: 16,
    fields: obj::FIELDS,
};
pub const PROC: Section = Section {
    kind: diag::PROC,
    version: 1,
    name: "proc",
    title: "Процессы",
    stride: 64,
    fields: proc::FIELDS,
};
pub const THREAD: Section = Section {
    kind: diag::THREAD,
    version: 1,
    name: "thread",
    title: "Потоки",
    stride: 40,
    fields: thread::FIELDS,
};
pub const POOL: Section = Section {
    kind: diag::POOL,
    version: 1,
    name: "pool",
    title: "Пулы",
    stride: 96,
    fields: pool::FIELDS,
};
pub const IRQ: Section = Section {
    kind: diag::IRQ,
    version: 1,
    name: "irq",
    title: "Прерывания",
    stride: 24,
    fields: irq::FIELDS,
};
pub const DEV: Section = Section {
    kind: diag::DEV,
    version: 1,
    name: "dev",
    title: "Устройства",
    stride: 48,
    fields: dev::FIELDS,
};

/// Все разделы — по возрастанию кода (так они и идут в снимке).
pub const ALL: [&Section; diag::SECTIONS as usize] =
    [&SYS, &CPU, &MEM, &OBJ, &PROC, &THREAD, &POOL, &IRQ, &DEV];

/// Раздел по коду.
pub fn by_kind(kind: u16) -> Option<&'static Section> {
    ALL.get(usize::from(kind)).copied()
}

/// Раздел по имени машинной строки.
pub fn by_name(name: &str) -> Option<&'static Section> {
    ALL.iter().copied().find(|s| s.name == name)
}
