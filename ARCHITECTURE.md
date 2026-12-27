# Архитектура AID Core — диаграммы

[English](ARCHITECTURE.en.md) · [На главную](README.ru.md) · [Документация](docs/README.md) · [Проект ядра и ABI](AID-Kernel-Design.md)

Диаграммы показывают механизмы M0–M3 с изменениями [M3-R](AID%20Labs/M3-R-итоги.md) и отдельно помеченные проектные
расширения. Полный нормативный контракт и статус реализации — в
[проекте ядра](AID-Kernel-Design.md#22-дорожная-карта).

## Общая схема слоёв

```mermaid
graph TB
    subgraph EL0["EL0 — Пользовательское пространство"]
        APP["Приложения, load, опциональный хост WASI"]
        SVCS["Системные сервисы\n(init, supervisor, devmgr, tty, shell, mon, pcid, block, fs)"]
        DRV["Драйверы\n(virtio, PL011, xHCI)"]
    end

    TRUST["────────────────── Граница доверия ──────────────────"]

    subgraph KERNEL["EL2/EL1 — Ядро AID (Nucleus)"]
        CAP["Capabilities\n(CSpace, отзыватели, бэджи)"]
        IPC["IPC и кольца\n(быстрый путь, LINK/UNDO/DRAIN)"]
        MEM["Память\n(пулы, квоты, W^X, возврат таблиц)"]
        SCHED["Планировщик\n(EEVDF на ЦП-ядро, SchedCtx)"]
        HWG["HwGraph\n(топология, классы ЦП, эрраты)"]
        IRQ["Прерывания\n(GICv2/v3, ITS, таймеры, IPI)"]
        SMMU["SMMUv3 / DMA\n(домены, MSI, PCIe)"]
        TRACE["Трассировка\n(perfetto-совместимая)"]
        DIAG["Диагностика\n(снимок, клог, QR-журнал)"]
        ARCH["Архитектурный слой AArch64\n(включение MMU, векторы, PSCI)"]
        PLAT["Платформа\n(ACPI/DT → FDT, GIC, PSCI)"]
    end

    EL0 --> TRUST
    TRUST --> KERNEL

    style EL0 fill:#e8f5e9,stroke:#2e7d32
    style KERNEL fill:#fff3e0,stroke:#ef6c00
    style TRUST fill:#fce4ec,stroke:#c2185b
```

## Поток данных: быстрый путь IPC

```mermaid
sequenceDiagram
    participant Client as Клиент (EL0)
    participant Kernel as Ядро (EL1 или EL2)
    participant Server as Сервер (EL0)
    
    Client->>Kernel: SVC IPC_CALL (cap endpoint)
    Note over Kernel: Поиск endpoint в CSpace клиента
    Kernel->>Kernel: Проверка прав + clamp индекса
    alt Быстрый путь
        Kernel->>Server: Переключение на поток сервера\n(контекст планирования клиента, то же ЦП-ядро)
        Server->>Server: Обработка запроса
        Server->>Kernel: SVC IPC_REPLY_RECV
        Kernel->>Client: Возврат результата в регистры
    else Обычный путь
        Kernel->>Kernel: Постановка в очередь приёмника\n(на его ЦП-ядре)
        Kernel->>Client: Блокировка / возврат в EL0
        Note over Server: Позже: пробуждение, обработка, ответ
    end
```

При [прямой передаче](kernel/nucleus/src/ipc/fast.rs) сервер ждёт
на том же ЦП, сообщение помещается в регистры и не содержит
capabilities. При вложенном вызове A → B → C последний сервер
отвечает B и при двух локальных передачах исполняется за счёт A.
Время в EL0 записывается фактически исполнявшемуся потоку.
Проверки привязки и границы списания — в [ADR 123](docs/adr/123-scheduling-account.md).

## Модель памяти и пулы

```mermaid
graph TD
    ROOT["Корневой пул\n(вся физическая память)"]
    KPOOL["Пул ядра\n(фиксированная квота)"]
    UPOOL["Пул пользователя\n(дочерний от root)"]
    
    ROOT --> KPOOL
    ROOT --> UPOOL
    
    UPOOL --> INIT["init\n(квота на старт)"]
    INIT --> SUP["supervisor"]
    INIT --> DEVMGR["devmgr"]
    DEVMGR -->|Права на устройство| SUP
    SUP --> TTY["tty server\n(порт, каналы)"]
    SUP --> SHELL["shell\n(порт, каналы)"]
    SUP --> DRIVERS["Драйверы\n(отдельные квоты)"]
    
    subgraph OBJ["Объекты памяти (MemObj)"]
        direction TB
        MO1["MemObj: страницы + committed + limit"]
        MO2["PIN: страницы отданы устройству/SMMU"]
        MO3["TABlES: таблицы страниц процесса"]
    end
    
    UPOOL -.->|оплата при создании| MO1
    MO1 -.->|PIN_RIGHTS| MO2
    MO1 -.->|учёт таблиц| MO3
    
    style ROOT fill:#e3f2fd,stroke:#1565c0
    style KPOOL fill:#fff3e0,stroke:#ef6c00
    style UPOOL fill:#e8f5e9,stroke:#2e7d32
    style OBJ fill:#f3e5f5,stroke:#7b1fa2
```

## HwGraph — граф железа

```mermaid
graph TD
    HWG["HwGraph\n(единая модель железа)"]
    
    HWG --> CPU["CPU Cores\n(MIDR, MPIDR, класс, емкость)"]
    HWG --> CLUSTER["Clusters\n(DSU, L3, домен частоты)"]
    HWG --> CACHE["Caches\n(L1/L2/L3, геометрия)"]
    HWG --> MEM["Memory\n(ряды, ярусы, NUMA)"]
    HWG --> IOMMU["IOMMU\n(SMMUv3, StreamID, домены)"]
    HWG --> IRQ["Interrupts\n(GIC, ITS, PPI/SPI/LPI)"]
    HWG --> TIMER["Timers\n(Generic Timer, PMU)"]
    HWG --> ERRATA["Errata\n(по MIDR, варианты векторов)"]
    HWG --> FEAT["Features\n(FEAT_*, ID_REGs)"]
    
    CPU --> CLASS["Классы ЦП\n(по замеряемой емкости,\nне по маркетингу)"]
    CLASS -.->|M4: планируемая политика| SCHED["Гетерогенное размещение / QoS"]
    
    ERRATA --> VECTORS["Варианты векторов\n_bhb, _clr, _fws, _su"]
    
    style HWG fill:#fff3e0,stroke:#ef6c00
    style CLASS fill:#e8f5e9,stroke:#2e7d32
    style VECTORS fill:#ffebee,stroke:#c62828
```

При `aid.sched=baseline` [ядро](kernel/nucleus/src/sched.rs) передаёт
в [политику размещения](kernel/sched/src/placement.rs) доступные
ЦП, режим опроса колец и число привязанных потоков, включая спящие.
Доступное ЦП, заданное через `SchedCtx`, имеет приоритет. Выбранное
ЦП остаётся владельцем потока, очередь на нём использует EEVDF.
Миграция, использование измеренных классов для размещения, все
полосы QoS и энергомодель относятся к M4.

Фактическая занятость измеряется отдельно. `runtime` показывает
время EL0, ядра, IRQ, опроса и WFI. `latency` содержит сведения
об очереди и задержках. При завершении [сборщик](kernel/nucleus/src/sched/metrics/report.rs)
читает все ЦП до печати. У `runtime-window` и гистограмм разные
границы наблюдения ([ADR 125](docs/adr/125-measurements.md), [135](docs/adr/135-runtime-window.md)).

## Нагрузки и прерывания

[Программа `load`](user/load/) позволяет совместить работу двух
терминалов, RAM-ФС, расчёт, обход памяти и простой. В
`service-uart-rearm` и `kvm-uart-rearm` ответы на чтение файла
проверяют повторную доставку уровневой SPI PL011. На GICv3
принявший ЦП завершает [SPI драйвера](kernel/nucleus/src/irq/spi.rs)
при подтверждённой маске. Разрешение возвращает `IRQ_ACK` владельца
([ADR 136](docs/adr/136-level-spi.md)).

Дополнительный [хост WASI Preview 1](docs/adr/127-wasm-host.md)
работает в отдельном процессе EL0 с собственным пулом. Wasmi
интерпретирует модуль, полученный по каналу. Файловые клиенты
обращаются к сервису `fs` с правами на выданный подкаталог.

## Загрузка (UEFI путь)

```mermaid
graph LR
    UEFI["UEFI Firmware\n(EDK2)"]
    BOOT["aid-boot.efi\n(UEFI приложение)"]
    KERNEL["AID Kernel\n(aid-a0.elf → aid-a0.img)"]
    PKG["boot.pkg\n(программы EL0)"]
    DTB["DTB / ACPI→DT\n(HwGraph источник)"]
    
    UEFI -->|LoadImage/StartImage| BOOT
    BOOT -->|ExitBootServices| KERNEL
    BOOT -->|Read FS| PKG
    BOOT -->|ACPI/DT| DTB
    BOOT -->|Handoff: BootInfo| KERNEL
    DTB -->|Платформа| KERNEL
    
    KERNEL --> INIT["init (EL0)\nпервая программа"]
    INIT --> SELFT["Самопроверки и проверка ABI"]
    INIT --> SERVICE["Режим службы\n(supervisor, devmgr, tty, shell, mon)"]
    
    style UEFI fill:#f3e5f5,stroke:#7b1fa2
    style BOOT fill:#fff3e0,stroke:#ef6c00
    style KERNEL fill:#e3f2fd,stroke:#1565c0
    style PKG fill:#e8f5e9,stroke:#2e7d32
    style DTB fill:#fce4ec,stroke:#c2185b
```

## Capability-модель

```mermaid
graph TD
    CSP["CSpace процесса\n(слоты с поколениями)"]
    CAP["Capability\n(handle = (generation << index_bits) | index)"]
    OBJ["Kernel Object\n(Process, Thread, Port, Ring,\nMemObj, Endpoint, IRQ, DMA…)"]
    REV["Revoker\n(цепочка делегирования)"]
    BADGE["Badge\n(идентификатор отправителя)"]
    
    CSP -->|содержит| CAP
    CAP -->|указывает на| OBJ
    CAP -->|права| RIGHTS["R/W/MAP/INSPECT/\nTRANSFER/DUPLICATE/MANAGE"]
    CAP -->|цепочка отзыва| REV
    REV -->|цепочка| REV
    CAP -->|при IPC| BADGE
    
    style CSP fill:#e3f2fd,stroke:#1565c0
    style CAP fill:#fff3e0,stroke:#ef6c00
    style OBJ fill:#e8f5e9,stroke:#2e7d32
    style REV fill:#fce4ec,stroke:#c2185b
    style BADGE fill:#f3e5f5,stroke:#7b1fa2
```

## Кольца (Ring) — асинхронный интерфейс

```mermaid
graph LR
    SUBMIT["Submit Queue (SQ)\n(заявки от клиента)"] --> POLL["Ядро: RING_ENTER или RING_POLL\n(ЦП-ядро входа или выбранное ЦП-ядро опроса)"]
    POLL --> COMPLETE["Complete Queue (CQ)\n(завершения к клиенту)"]
    COMPLETE --> CLIENT["Клиент\n(чтение CQ)"]
    
    subgraph FEATURES["Особенности"]
        LINK["LINK — цепочка заявок"]
        UNDO["UNDO — откат цепочки"]
        DRAIN["DRAIN — дождать все"]
        MULTI["MULTISHOT — повторяющаяся"]
        FIXED["FIXED — закреплённые буферы"]
        POLLM["POLL — режим опроса"]
    end
    
    POLL -.-> FEATURES
    
    style SUBMIT fill:#e3f2fd,stroke:#1565c0
    style POLL fill:#fff3e0,stroke:#ef6c00
    style COMPLETE fill:#e8f5e9,stroke:#2e7d32
    style CLIENT fill:#f3e5f5,stroke:#7b1fa2
```

---

## Файловые сервисы

Клиент начинает со ссылки на каталог. [Порт Rust std](docs/adr/083-aid-std.md)
передаёт операции `std::fs` через `aidfs-client`. Сервис `fs` проверяет права,
а `block` ограничивает ввод-вывод границами выданного раздела.
[Для записи FAT32 и exFAT](docs/adr/082-writable-fat.md) нужен раздел
с поддержкой `FLUSH`. [ADR 118](docs/adr/118-file-views.md) разрешает `View`
на RAM-ФС, FAT32 и exFAT, в том числе на изменяемых томах: клиентское окно
остаётся только для чтения, а `fs` перед записью сбрасывает затронутые чистые
страницы (`MEMOBJ_EVICT`). Следующий доступ после завершения операции получает
актуальные данные. Записываемые отображения и CoW в протокол не входят.
По `aid.ramfs=uart` супервизор выдаёт только оболочке UART
[каталог сеанса в памяти](docs/adr/084-session-files.md).

```mermaid
flowchart LR
    Supervisor["supervisor"] -->|ссылка на каталог сеанса| Shell["shell"]
    Shell --> Client["aidfs-client"]
    App["std::fs"] --> Client
    Client -->|ссылка и канал| FS["fs"]
    FS --> RAM["RAM-ФС"]
    FS --> Disk["FAT32 или exFAT"]
    Disk -->|канал раздела| Block["block"]
    Block --> Driver["vblk"]
```

> **Рендеринг:** GitHub нативно отображает Mermaid-диаграммы в `.md` файлах. Эти диаграммы можно скопировать в README или документацию.
