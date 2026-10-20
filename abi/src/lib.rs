//! ABI ядра AID (раздел 19): общий источник истины для ядра и пространства
//! пользователя. Вызов: `svc #0`, номер в младших 16 битах x8, аргументы в x0–x7;
//! результат — статус в x0 (0 — успех, отрицательное — ошибка), значения в x1–x7.
//! Старшие биты x8 несут метку сообщения IPC (`ipc::MsgInfo`) и у прочих вызовов
//! должны быть нулями.
#![no_std]
#![forbid(unsafe_code)]

/// Мажорная версия ABI: номера вызовов никогда не переиспользуются (раздел 19.5).
pub const ABI_VERSION: u32 = 1;

/// Номера системных вызовов. Дескриптор (handle) — 32 бита в младшей части регистра;
/// всякий вызов, действующий на объект, требует capability с нужными правами (раздел 10).
pub mod sys {
    /// Отладочный вывод строки: x0 — `Log` (WRITE), x1 — адрес, x2 — длина (до 4 КиБ).
    pub const DEBUG_WRITE: u64 = 1;
    /// Завершить вызывающий поток: x0 — код. С последним потоком завершается процесс,
    /// и его код — код этого потока.
    pub const THREAD_EXIT: u64 = 2;
    /// Сведения о ядре, без capability: x1 — версия ABI, x2 — биты `features`, x3 — гранула.
    pub const SYSTEM_INFO: u64 = 3;
    /// Монотонное время: x0 — `Clock` (READ); x1 — наносекунды.
    pub const CLOCK_READ: u64 = 4;
    /// Закрыть дескриптор: x0.
    pub const HANDLE_CLOSE: u64 = 5;
    /// Копия с сужением прав: x0 — дескриптор (DUPLICATE), x1 — маска прав или
    /// `rights::SAME`; x1 ← новый дескриптор.
    pub const HANDLE_DUP: u64 = 6;
    /// Копия с бэджем и/или через отзыватель: x0 — дескриптор (DUPLICATE), x1 — маска,
    /// x2 — бэдж (0 — не ставить), x3 — `Revoker` (MANAGE) или 0; x1 ← новый дескриптор.
    pub const HANDLE_MINT: u64 = 7;
    /// Что за capability: x0 — дескриптор; x1 — тип объекта (`obj`), x2 — права.
    pub const HANDLE_INSPECT: u64 = 8;
    /// Новый отзыватель (10.4): x1 ← дескриптор.
    pub const REVOKER_CREATE: u64 = 9;
    /// Отозвать всё, выданное через отзыватель: x0 — `Revoker` (MANAGE).
    pub const REVOKE: u64 = 10;
    /// Топология: x0 — `Topology` (READ); x1 — ЦП-ядер в сети, x2 — всего найдено.
    pub const TOPOLOGY_INFO: u64 = 11;
    /// Новый поток в процессе: x0 — `Process` (MANAGE), x1 — точка входа, x2 — стек
    /// (выровнен на 16), x3 — аргумент (придёт в x0); x1 ← дескриптор `Thread`. Поток
    /// не исполняется до `THREAD_START`.
    pub const THREAD_CREATE: u64 = 12;
    /// Запустить поток: x0 — `Thread` (MANAGE). Ядро само выбирает ЦП-ядро.
    pub const THREAD_START: u64 = 13;
    /// Уступить ЦП-ядро: остаток среза отдаётся другим готовым потокам.
    pub const THREAD_YIELD: u64 = 14;
    /// Сведения о потоке: x0 — `Thread` (INSPECT); x1 — состояние (`thread_state`),
    /// x2 — код завершения, x3 — процессорное время, нс, x4 — домашнее ЦП-ядро
    /// (`u64::MAX` — не запущен).
    pub const THREAD_INFO: u64 = 15;
    /// Новый контекст планирования (9.4) с параметрами по умолчанию: вес 1024, срез
    /// 3 мс, бюджет без ограничения, любое ЦП-ядро; x1 ← дескриптор `SchedCtx`.
    pub const SCHEDCTX_CREATE: u64 = 16;
    /// Параметры контекста: x0 — `SchedControl` (MANAGE), x1 — `SchedCtx` (MANAGE),
    /// x2 — вес, x3 — срез, нс, x4 — бюджет за период, нс (0 — без ограничения),
    /// x5 — период, нс, x6 — ЦП-ядро (`u64::MAX` — любое). Процессорное время —
    /// capability: менять его может только держатель `SchedControl`.
    pub const SCHEDCTX_CONFIGURE: u64 = 17;
    /// Привязать контекст к потоку: x0 — `SchedCtx` (MANAGE), x1 — `Thread` (MANAGE).
    /// Контекст исполняет один поток; прежний контекст потока отвязывается.
    pub const SCHEDCTX_BIND: u64 = 18;
    /// Сведения о контексте: x0 — `SchedCtx` (INSPECT); x1 — израсходовано всего, нс,
    /// x2 — сколько раз бюджет исчерпан.
    pub const SCHEDCTX_INFO: u64 = 19;
    /// Новая точка входа синхронного IPC (11.1): x1 ← дескриптор `Endpoint`.
    pub const ENDPOINT_CREATE: u64 = 20;
    /// Вызов: x0 — `Endpoint` (WRITE), x1–x7 — данные, x8 — номер и `MsgInfo`. Ждёт
    /// ответа; на выходе x1–x7 и метка в x8 — ответ сервера. Сервер исполняется на
    /// контексте планирования клиента. Capabilities (до `ipc::CAPS_MAX`, право TRANSFER,
    /// без повторов) — номерами в словах сразу за данными (`MsgInfo::caps`); они
    /// *перемещаются*: получатель видит на тех же местах свои номера, у отправителя они
    /// пропадают. Проверяются при посылке, забираются при доставке — до неё они у
    /// отправителя. Закрыты к доставке или не помещаются у получателя — сообщение уходит без
    /// них (`caps` = 0), и они остаются у отправителя (ADR 036). Так же — у ответа и у всех
    /// вызовов IPC, в кольце — в словах сообщения. В кольце: x1 — адрес сообщения
    /// (`ring::MSG_BYTES`), x2 — группа буферов под ответ (буфер берётся при подаче: нет
    /// свободного — `NO_RESOURCES`); завершение — ответ в буфере (`ring::MSG_BUF_BYTES`).
    /// Контекст заявка не одалживает.
    pub const IPC_CALL: u64 = 21;
    /// Ответить последнему клиенту и ждать следующее сообщение: x0 — `Endpoint` (READ),
    /// x1–x7 и метка — ответ. На выходе x1–x7 — данные, x8 — метка, x9 — бэдж
    /// capability отправителя. В кольце: x1 — группа буферов, x2 — право ответа (0 — без
    /// ответа), x3 — адрес сообщения ответа.
    pub const IPC_REPLY_RECV: u64 = 22;
    /// Послать без ответа: как `IPC_CALL`, но ждёт только получателя. В кольце: x1 — адрес
    /// сообщения; завершение — когда сообщение взял получатель.
    pub const IPC_SEND: u64 = 23;
    /// Ждать сообщение: x0 — `Endpoint` (READ); выход — как у `IPC_REPLY_RECV`. В кольце:
    /// x1 — группа буферов, сообщение — в буфере (`ring::MSG_BUF_BYTES`: метка, бэдж, право
    /// ответа на `call`, слова); `MULTISHOT` — завершение на каждое сообщение.
    pub const IPC_RECV: u64 = 24;
    /// Послать, только если получатель уже ждёт; иначе `WOULD_BLOCK`. В кольце: x1 — адрес
    /// сообщения.
    pub const IPC_TRY_SEND: u64 = 25;
    /// Ответить последнему клиенту, не ожидая следующего сообщения. В кольце право ответа
    /// называется явно: x0 — метка права из принятого сообщения, x1 — адрес сообщения;
    /// использованная или чужая метка — `BAD_STATE`.
    pub const IPC_REPLY: u64 = 26;
    /// Новое уведомление (11.3): x1 ← дескриптор `Notification`.
    pub const NOTIFY_CREATE: u64 = 27;
    /// Выставить биты: x0 — `Notification` (SIGNAL), x1 — биты (OR).
    pub const NOTIFY_SIGNAL: u64 = 28;
    /// Забрать биты, а если их нет — ждать: x0 — `Notification` (WAIT); x1 ← биты.
    pub const NOTIFY_WAIT: u64 = 29;
    /// Ждать на адресе (как futex): x0 — адрес u32 (выровнен на 4), x1 — ожидаемое
    /// значение, x2 — таймаут, нс (0 — без таймаута). Значение другое — `WOULD_BLOCK`,
    /// таймаут — `TIMED_OUT`. В кольце — ждущая заявка в той же очереди, что потоки:
    /// завершение 0 от `WAKE_ADDR`, таймаут — срок заявки.
    pub const WAIT_ADDR: u64 = 30;
    /// Разбудить ждущих на адресе: x0 — адрес, x1 — сколько (не больше); x1 ← разбужено.
    pub const WAKE_ADDR: u64 = 31;
    /// Новый процесс из программы загрузочного пакета: x0 — `BootPackage` (READ),
    /// x1–x2 — имя программы (адрес, длина), x3–x4 — массив дескрипторов u32 (адрес,
    /// число, не больше 8) — они *перемещаются* в процесс (нужно право TRANSFER) и
    /// приходят ему в стартовом сообщении; x5 — `SchedCtx` главного потока (MANAGE) или 0;
    /// x6 — 0 (отладочное ядро: отказ на шаге `spawn_fault`). Ничего другого процесс не
    /// получает. x1 ← `Process`, x2 ← главный `Thread`. Вызов целиком или никак (19.3): при
    /// любом отказе capabilities остаются у родителя на тех же номерах, а контекст
    /// свободен; родителю нужны два свободных слота.
    pub const PROCESS_SPAWN: u64 = 32;
    /// Обработчик исключений (раздел 8.4): x0 — `Thread` или `Process` (MANAGE), x1 —
    /// `Endpoint` (WRITE) или 0 — снять. Исключение потока приостанавливает его и
    /// приходит обработчику сообщением (`exception`): сначала обработчику потока, иначе —
    /// процесса; без обработчиков процесс завершается.
    pub const EXCEPTION_SET: u64 = 33;
    /// Сведения о процессе: x0 — `Process` (INSPECT); x1 — состояние (`process_state`),
    /// x2 — код завершения, x3 — живых потоков.
    pub const PROCESS_INFO: u64 = 34;
    /// Анонимный объект памяти (7.3): x0 — размер, байт (округляется до `vm::ALIGN`);
    /// страницы появляются при первом обращении. x1 ← дескриптор `MemObj`.
    pub const MEMOBJ_CREATE: u64 = 35;
    /// Сведения: x0 — `MemObj` (INSPECT); x1 — размер, x2 — занято памяти, байт.
    pub const MEMOBJ_INFO: u64 = 36;
    /// Отобразить объект в адресное пространство процесса (7.4): x0 — `Process`
    /// (MANAGE), x1 — `MemObj` (MAP, READ и WRITE/EXECUTE по правам отображения), x2 —
    /// адрес, x3 — смещение в объекте, x4 — длина (всё кратно `vm::ALIGN`), x5 — права
    /// `vm::PROT_*` и флаги. W и X вместе нельзя. Адрес — в окне `vm::MAP_BASE..MAP_END`.
    pub const ASPACE_MAP: u64 = 37;
    /// Снять регион целиком: x0 — `Process` (MANAGE), x1 — адрес, x2 — длина.
    pub const ASPACE_UNMAP: u64 = 38;
    /// Сменить права региона (не шире данных при отображении): x0 — `Process` (MANAGE),
    /// x1 — адрес, x2 — длина, x3 — права.
    pub const ASPACE_PROTECT: u64 = 39;
    /// Пустой процесс (8.2): адресное пространство без отображений, CSpace без
    /// capabilities, ни одного потока. x0 — `Process` создателя (MANAGE: пока вместо
    /// пула домена), x1–x2 — имя для журнала (до 16 байт). x1 ← `Process` нового.
    pub const PROCESS_CREATE: u64 = 40;
    /// Переместить capability в процесс: x0 — `Process` (MANAGE), x1 — дескриптор
    /// (TRANSFER). x1 ← дескриптор в CSpace того процесса. Процессу, которому ещё не
    /// запускали поток, capability на не запущенный процесс (в том числе на него самого) и
    /// на поток такого процесса не отдаётся — `BAD_STATE`: его CSpace держат ссылки, и цикл
    /// через неё не разобрался бы (ADR 026).
    pub const HANDLE_GIVE: u64 = 41;
    /// Прочитать запись загрузочного пакета: x0 — `BootPackage` (READ), x1–x2 — имя,
    /// x3 — смещение, x4 — куда, x5 — сколько. x1 ← прочитано, x2 ← размер записи.
    pub const BOOTPKG_READ: u64 = 42;
    /// Канал (11.2) — пара концов: x1 ← один конец, x2 ← другой.
    pub const CHANNEL_CREATE: u64 = 43;
    /// Записать сообщение: x0 — конец (WRITE), x1–x2 — данные (до `channel::DATA_MAX`),
    /// x3–x4 — дескрипторы u32 (до `channel::CAPS_MAX`; *перемещаются*, нужно TRANSFER).
    /// Очередь полна — `WOULD_BLOCK`, другой конец закрыт — `PEER_CLOSED`. Цикл не
    /// допускается (ADR 026): конец этого же канала и контейнер (конец канала, кольцо), из
    /// которого достижим другой конец, — `INVALID_ARGS`; capability не запущенного процесса
    /// или его потока — `BAD_STATE`.
    pub const CHANNEL_WRITE: u64 = 44;
    /// Прочитать сообщение: x0 — конец (READ), x1–x2 — буфер данных, x3–x4 — буфер
    /// дескрипторов, x5 — флаги (`channel::WAIT` — ждать). x1 ← длина, x2 ← число
    /// дескрипторов. Буфер мал — `BUFFER_TOO_SMALL` (x1, x2 — сколько нужно, сообщение
    /// остаётся); очередь пуста — `WOULD_BLOCK` или ожидание; другой конец закрыт и
    /// сообщений нет — `PEER_CLOSED`. В кольце с `WAIT` — ждущая заявка: сообщение в её
    /// буфер кладёт писатель, завершение — как x0–x2 вызова.
    pub const CHANNEL_READ: u64 = 45;
    /// Привязать конец канала к уведомлению: x0 — конец (READ), x1 — `Notification`
    /// (SIGNAL) или 0 — отвязать, x2 — биты. Биты выставляются, когда в конце появилось
    /// сообщение и когда другой конец закрыт.
    pub const CHANNEL_BIND: u64 = 46;
    /// Таймер (13.2), привязанный к уведомлению: x0 — `Notification` (SIGNAL), x1 —
    /// биты; x0 = 0 — таймер без цели (её даст `PORT_BIND`). x1 ← дескриптор `Timer`.
    pub const TIMER_CREATE: u64 = 47;
    /// Взвести таймер: x0 — `Timer` (MANAGE), x1 — через сколько, нс (0 — снять),
    /// x2 — период, нс (0 — однократный; иначе не меньше `timer::PERIOD_MIN_NS`, короче —
    /// `INVALID_ARGS`), x3 — допуск, нс (объединение срабатываний).
    pub const TIMER_SET: u64 = 48;
    /// Устройство из HwGraph (12.7): x0 — `Devices` (INSPECT), x1 — номер. x1 ← вид
    /// (`device::*`), x2 — база регистров, x3 — размер, x4 — INTID (младшие 32 бита; у
    /// `device::PCI` в старших — производитель и устройство: `vendor | device << 16`). Нет
    /// такого — `NOT_FOUND`.
    pub const DEVICE_INFO: u64 = 49;
    /// Взять устройство: x0 — `Devices` (MANAGE), x1 — номер, x2 — `Dma` (MANAGE) или 0.
    /// x1 ← `Mmio` (регистры ровно этого устройства), x2 ← `Interrupt`, x3 ← `DmaDomain`,
    /// если устройство за SMMU (его DMA идёт только через домен, 12.5), иначе 0. DMA функции
    /// PCIe мимо SMMU (и её MSI) разрешается только с правом доверенного DMA в x2 — без него
    /// функции разрешена одна память. Функция за SMMU, которую ядро не ведёт (не запустилась,
    /// выключена), — `NOT_SUPPORTED`. Уже взято — `BUSY`.
    pub const DEVICE_CLAIM: u64 = 50;
    /// Прочитать регистр: x0 — `Mmio` (READ), x1 — смещение (в старших битах — номер
    /// области, `device::REGION_SHIFT`: у функции PCIe — номер BAR), x2 — ширина (1, 2, 4,
    /// 8). x1 ← значение.
    pub const MMIO_READ: u64 = 51;
    /// Записать регистр: x0 — `Mmio` (WRITE), x1 — смещение (с номером области), x2 —
    /// ширина, x3 — значение. У моста PCIe (`device::PCI_HOST`) это запись конфигурации:
    /// функцию, зарегистрированную `PCI_ATTACH`, и биты «память» и «DMA» команды (их
    /// включает ядро при взятии) пишущий не трогает — `ACCESS_DENIED`.
    pub const MMIO_WRITE: u64 = 52;
    /// Привязать прерывание к уведомлению: x0 — `Interrupt` (MANAGE), x1 — `Notification`
    /// (SIGNAL), x2 — биты. Ядро только сбрасывает приоритет; следующее прерывание придёт
    /// после `IRQ_ACK` (12.1). У функции PCIe это MSI через ITS (вектор 0): первая привязка
    /// включает MSI функции; активного состояния нет — `IRQ_ACK` ничего не делает, гасить
    /// причину — в регистрах устройства. Нет ITS или MSI у функции — `NOT_SUPPORTED`.
    pub const IRQ_BIND: u64 = 53;
    /// Устройство обслужено — деактивировать прерывание: x0 — `Interrupt` (MANAGE).
    pub const IRQ_ACK: u64 = 54;
    /// Адрес для устройства: x0 — `Dma` (MANAGE), x1 — `MemObj` (MAP), x2 — смещение.
    /// Страница выделяется и закрепляется. x1 ← адрес. Пока без SMMU это физический адрес,
    /// и драйвер с `Dma` входит в TCB («доверенный DMA», 12.5).
    pub const DMA_ADDR: u64 = 55;
    /// Кольцо (11.4) в объекте памяти: x0 — `MemObj` (READ, WRITE), x1 — число заявок
    /// (степень двойки, до `ring::ENTRIES_MAX`). Страницы кольца выделяются и
    /// закрепляются сразу. x1 ← дескриптор `Ring`.
    pub const RING_CREATE: u64 = 56;
    /// Войти в кольцо: x0 — `Ring` (WRITE), x1 — сколько заявок взять, x2 — сколько
    /// завершений ждать, x3 — таймаут ожидания, нс (0 — без таймаута). x1 ← взято заявок,
    /// x2 ← завершений в очереди.
    pub const RING_ENTER: u64 = 57;
    /// Отменить ждущие заявки кольца с меткой: x0 — `Ring` (WRITE), x1 — метка программы.
    /// Каждая отменённая получает последнее завершение `CANCELLED`. x1 ← отменено.
    pub const RING_CANCEL: u64 = 58;
    /// Группа буферов кольца для многократного чтения канала: x0 — `Ring` (WRITE), x1 —
    /// номер группы (до `ring::GROUPS`), x2 — адрес первого буфера в памяти вызывающего,
    /// x3 — размер буфера, x4 — сколько буферов (до `ring::GROUP_SLOTS`; 0 — снять группу).
    /// Все буферы группы свободны; заменить группу, пока буфер у программы, — `BUSY`.
    pub const RING_BUFFERS: u64 = 59;
    /// Вернуть буферы группы кольцу: x0 — `Ring` (WRITE), x1 — номер группы, x2 — маска
    /// номеров буферов.
    pub const RING_BUF_RETURN: u64 = 60;
    /// Подождать срок: x0 — `Clock` (READ), x1 — срок, нс, от текущего момента (0 — сразу),
    /// x2 — флаги (пока нули). В кольце — ждущая заявка (таймаут как операция): по сроку —
    /// завершение 0, при `RING_CANCEL` — `CANCELLED`; `MULTISHOT` — `INVALID_ARGS`, с `LINK`
    /// — держит цепочку до срока.
    pub const CLOCK_SLEEP: u64 = 61;
    /// Зарегистрировать дескриптор в кольце: x0 — `Ring` (WRITE), x1 — номер слота (до
    /// `ring::FIXED_MAX`), x2 — дескриптор (право `DUPLICATE`; 0 — очистить слот). В слот
    /// ложится копия capability со своими правами, бэджем и цепочкой отзыва: закрытие
    /// исходного дескриптора её не трогает, отзыв — действует. В операциях кольца этого же
    /// процесса значение `ring::FIXED | слот` вместо дескриптора берёт копию из слота: тип и
    /// права сверяются, поиска в CSpace нет. Пока идёт подача — `BUSY`; в самом кольце —
    /// `NOT_SUPPORTED`; capability кольца в слот не кладётся (`INVALID_ARGS`): копия держит
    /// объект, и кольцо, державшее себя, не освободилось бы. По той же причине — конец
    /// канала, из очереди которого достижимо само кольцо (`INVALID_ARGS`), и capability не
    /// запущенного процесса или его потока (`BAD_STATE`; ADR 026).
    pub const RING_REGISTER: u64 = 62;
    /// Режим опроса (11.4): x0 — `Ring` (WRITE), x1 — `SchedControl` (MANAGE), x2 — ЦП-ядро
    /// (`ANY_CORE` — выйти из режима), x3 — сколько, нс, опрашивать без заявок, прежде чем
    /// уснуть (0 — `ring::POLL_IDLE_NS`; не больше `ring::POLL_IDLE_MAX_NS`). Это ЦП-ядро в
    /// простое само берёт заявки из SQ от имени вызывающего процесса, новых потоков на него
    /// не размещают. Уснув, ядро ставит `ring::NEED_WAKEUP` в слове `ring::SQ_FLAGS`: тогда
    /// программа будит его `RING_ENTER`. В режиме опроса `RING_ENTER` заявок не подаёт (x1 ←
    /// 0), только будит и ждёт завершений. После выхода из режима заявки снова подаёт только
    /// вход (подача опроса к возврату кончена). ЦП-ядро не в сети — `INVALID_ARGS`; в самом
    /// кольце — `NOT_SUPPORTED`.
    pub const RING_POLL: u64 = 63;
    /// Отобразить объект памяти в домен DMA (12.5): x0 — `DmaDomain` (MAP), x1 — `MemObj`
    /// (MAP и READ, для записи устройством — ещё WRITE), x2 — IOVA, x3 — смещение в объекте,
    /// x4 — длина (всё кратно `vm::ALIGN`), x5 — `vm::PROT_READ`/`PROT_WRITE`, x6 —
    /// заказанный отказ (`dma_fault`, 0 — нет). Страницы выделяются сразу; объект живёт,
    /// пока отображён. IOVA — ниже 2^`dma::IOVA_BITS`; пересечение с отображённым —
    /// `ALREADY_EXISTS`. Сбой, после которого SMMU не подтвердила снятие частичного
    /// отображения: объект остаётся за доменом до его разбора, новые отображения — `BAD_STATE`.
    pub const DMA_MAP: u64 = 64;
    /// Снять отображение из домена целиком: x0 — `DmaDomain` (MAP), x1 — IOVA, x2 — длина.
    /// После возврата устройство страниц не видит (TLB SMMU сброшен).
    pub const DMA_UNMAP: u64 = 65;
    /// Сведения о домене: x0 — `DmaDomain` (INSPECT); x1 — отказов трансляции, x2 — IOVA
    /// последнего, x3 — отображений.
    pub const DMA_INFO: u64 = 66;
    /// Отказы домена — в уведомление: x0 — `DmaDomain` (MANAGE), x1 — `Notification`
    /// (SIGNAL) или 0 — снять, x2 — биты. Отказ трансляции устройства выставляет биты (из
    /// прерывания очереди событий SMMU); подробности — `DMA_INFO`.
    pub const DMA_BIND: u64 = 67;
    /// Окна моста PCIe (12.6): x0 — `Mmio` моста (`device::PCI_HOST`, READ), x1 — что:
    /// `pci::WINDOW32` или `pci::WINDOW64` — x1 ← база окна (адрес на шине PCI), x2 ← размер
    /// (0 — окна нет); `pci::BUSES` — x1 ← первая шина, x2 ← последняя.
    pub const PCI_HOST_INFO: u64 = 68;
    /// Зарегистрировать функцию PCIe как устройство: x0 — `Mmio` моста (MANAGE), x1 — RID
    /// (шина << 8 | устройство << 3 | функция). Ядро само меряет BAR функции (адреса
    /// назначает сервис шины): области памяти обязаны лежать в 32-битном окне моста и не
    /// пересекаться с областями других функций (`OUT_OF_RANGE`, `BUSY`); декодирование, DMA и
    /// MSI функции ядро выключает до взятия. x1 ← номер устройства (`DEVICE_*`). Функции нет —
    /// `NOT_FOUND`, уже зарегистрирована — `ALREADY_EXISTS`, не конечная (мост) — `BAD_STATE`.
    pub const PCI_ATTACH: u64 = 69;
    /// Область регистров устройства: x0 — `Mmio` (INSPECT), x1 — номер области. x1 ← база
    /// (физический адрес), x2 ← размер (0 — области нет).
    pub const MMIO_REGION: u64 = 70;
    /// Новый порт (11.3, ADR 038): x1 ← дескриптор `Port`.
    pub const PORT_CREATE: u64 = 71;
    /// Привязать события объекта к порту: x0 — `Port` (MANAGE) или 0 (снять привязку), x1 —
    /// объект, x2 — ключ (его вернёт каждый пакет). Объекты и их сигналы (`port::*`): конец
    /// канала (READ) — `READABLE`, `PEER_CLOSED`; таймер (MANAGE) — `TIMER`; прерывание
    /// (MANAGE) — `IRQ`; домен DMA (MANAGE) — `DMA_FAULT`; поток и процесс (INSPECT) —
    /// `TERMINATED` (значение — код завершения). У объекта одна цель событий: привязка к
    /// порту заменяет прежнюю (и уведомление). Уже случившееся (сообщения в очереди,
    /// закрытый другой конец, завершение) приходит пакетом сразу. Наблюдателей в порту нет —
    /// `NO_RESOURCES`.
    pub const PORT_BIND: u64 = 72;
    /// Взять пакет порта, а если его нет — ждать: x0 — `Port` (WAIT), x1 — срок, нс (0 — без
    /// срока; истёк — `TIMED_OUT`). x1 ← ключ, x2 ← слово пакета (`port::info`). В кольце —
    /// ждущая заявка (`MULTISHOT` — пакет на завершение), значения завершения — те же.
    pub const PORT_WAIT: u64 = 73;
    /// Пакет программы: x0 — `Port` (SIGNAL), x1 — ключ, x2 — значение (32 бита, сигнал
    /// `port::USER`). Свободного наблюдателя нет — `NO_RESOURCES`.
    pub const PORT_QUEUE: u64 = 74;
}

/// Порты (11.3, ADR 038): сигналы пакетов и слово пакета.
pub mod port {
    /// Наблюдателей (привязок и невыданных пакетов программы) в одном порту.
    pub const OBSERVERS: usize = 32;
    /// Конец канала: пришли сообщения (счётчик — сколько).
    pub const READABLE: u16 = 1 << 0;
    /// Конец канала: другой конец закрыт.
    pub const PEER_CLOSED: u16 = 1 << 1;
    /// Таймер сработал (счётчик — сколько раз).
    pub const TIMER: u16 = 1 << 2;
    /// Прерывание устройства.
    pub const IRQ: u16 = 1 << 3;
    /// Отказ трансляции в домене DMA (значение — младшие 32 бита IOVA).
    pub const DMA_FAULT: u16 = 1 << 4;
    /// Поток или процесс завершился (значение — младшие 32 бита кода).
    pub const TERMINATED: u16 = 1 << 5;
    /// Пакет программы (`PORT_QUEUE`).
    pub const USER: u16 = 1 << 6;

    /// Слово пакета: `[значение : 32 | счётчик : 16 | сигналы : 16]`. Пока пакет ждёт
    /// выдачи, события источника сливаются в него: сигналы — по OR, счётчик — до 0xffff,
    /// значение — последнее.
    pub const fn info(signals: u16, count: u16, value: u32) -> u64 {
        ((value as u64) << 32) | ((count as u64) << 16) | signals as u64
    }

    pub const fn signals(info: u64) -> u16 {
        info as u16
    }

    pub const fn count(info: u64) -> u16 {
        (info >> 16) as u16
    }

    pub const fn value(info: u64) -> u32 {
        (info >> 32) as u32
    }
}

/// Виды устройств в `DEVICE_INFO`.
/// Объекты `Timer` (13.2).
pub mod timer {
    /// Наименьший период: срабатывания таймера программы обрабатывает ядро, и период в
    /// наносекунды занял бы ЦП-ядро прерываниями целиком.
    pub const PERIOD_MIN_NS: u64 = 1_000_000;
}

pub mod device {
    /// virtio поверх MMIO (`virtio,mmio`).
    pub const VIRTIO_MMIO: u64 = 1;
    /// Функция PCIe (ADR 035): области — её BAR (номер области = номер BAR); регистрирует
    /// сервис шины (`PCI_ATTACH`).
    pub const PCI: u64 = 2;
    /// Мост PCIe: регистры — конфигурация (окно ECAM, 1 МиБ на шину); у сервиса шины.
    pub const PCI_HOST: u64 = 3;
    /// Номер области в смещении `MMIO_READ`/`MMIO_WRITE`: биты [63:56].
    pub const REGION_SHIFT: u32 = 56;
    /// Областей у устройства (у функции PCIe — по числу BAR).
    pub const REGIONS: u64 = 6;
}

/// Сервис шины PCI (раздел 12.6, ADR 035): `PCI_HOST_INFO`.
pub mod pci {
    /// 32-битное окно памяти моста: сюда сервис шины кладёт BAR функций.
    pub const WINDOW32: u64 = 0;
    /// 64-битное окно памяти моста (BAR в нём ядро пока не принимает).
    pub const WINDOW64: u64 = 1;
    /// Номера шин моста.
    pub const BUSES: u64 = 2;
    /// BAR у конечной функции (заголовок типа 0).
    pub const BARS: usize = 6;

    /// BAR памяти функции по замеру: размер (0 — BAR нет, ввода-вывода или вторая половина
    /// 64-битного) и 64-битный ли он.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Bar {
        pub size: u64,
        pub wide: bool,
    }

    /// Разместить BAR функции в окне `[next, end)` по порядку, каждый — выровненным на свой
    /// размер. Ответ — адреса BAR (0 у пустых) и новое начало свободного места; `None` —
    /// не помещаются, размер не степень двойки или переполнение. Только расчёт: применять
    /// его вызывающий может целиком или никак.
    pub fn place_bars(bars: &[Bar; BARS], next: u64, end: u64) -> Option<([u64; BARS], u64)> {
        let mut at = [0u64; BARS];
        let mut cur = next;
        for (i, b) in bars.iter().enumerate() {
            if b.size == 0 {
                continue;
            }
            if !b.size.is_power_of_two() || b.wide && i + 1 >= BARS {
                return None;
            }
            let addr = cur.checked_next_multiple_of(b.size)?;
            let top = addr.checked_add(b.size).filter(|&top| top <= end)?;
            at[i] = addr;
            cur = top;
        }
        Some((at, cur))
    }
}

/// Домены DMA (раздел 12.5).
pub mod dma {
    /// Разрядность IOVA домена.
    pub const IOVA_BITS: u32 = 39;
    /// Окно MSI: здесь ядро отображает звонок ITS для устройства за SMMU; `DMA_MAP` в это
    /// окно — `ALREADY_EXISTS`.
    pub const MSI_IOVA: u64 = 0x0800_0000;
    pub const MSI_SIZE: u64 = 0x10_0000;
}

/// Каналы (раздел 11.2).
pub mod channel {
    pub const DATA_MAX: usize = 4096;
    pub const CAPS_MAX: usize = 8;
    /// Сообщений в очереди одного направления.
    pub const QUEUE: usize = 16;
    /// Флаг `CHANNEL_READ`: ждать сообщения.
    pub const WAIT: u64 = 1;
}

/// Протокол блочного устройства `aid.block.Device` (20.3) — соглашение пространства
/// пользователя, ядро его не знает. До AID IDL (11.7) — запросы и ответы фиксированной
/// раскладки в сообщениях клиентского канала драйвера. Данные лежат в окне клиента — объекте
/// памяти, отданном драйверу `ATTACH`: устройство читает и пишет его само (DMA), без копий.
pub mod blk {
    /// Сектор протокола — 512 байт (как у virtio-blk), независимо от блока устройства.
    pub const SECTOR: u64 = 512;
    /// Наибольший запрос, байт.
    pub const MAX_BYTES: u64 = 64 << 10;
    /// Запросов без ответа у клиента — не больше: тогда ни запросы, ни ответы не упираются
    /// в очередь канала. Больше — ответы могут теряться (вредит это только самому клиенту).
    pub const MAX_INFLIGHT: usize = 16;
    const _: () = assert!(MAX_INFLIGHT <= super::channel::QUEUE);

    /// Окно: capability объекта памяти (MAP, READ, WRITE — права адреса DMA; INSPECT) — в
    /// сообщении, `offset` — размер окна. Барьер: окно меняется, когда завершены все прежние запросы (устройство
    /// больше не трогает старое), и запросы после `ATTACH` идут уже в новое.
    pub const ATTACH: u32 = 1;
    /// Сведения: `a` — ёмкость в секторах, `b` — блок устройства | флаги `F_*` << 32.
    pub const INFO: u32 = 2;
    /// Прочитать `count` секторов с `sector` в окно со смещения `offset`.
    pub const READ: u32 = 3;
    /// Записать `count` секторов из окна.
    pub const WRITE: u32 = 4;
    /// Сброс кэша устройства: ответ — когда всё записанное до него долговечно.
    pub const FLUSH: u32 = 5;

    /// Устройство только для чтения.
    pub const F_RO: u64 = 1;
    /// Устройство умеет сброс кэша (`FLUSH`); без него долговечность записи не гарантирована.
    pub const F_FLUSH: u64 = 2;

    /// Запрос (32 байта, little-endian): операция, метка, сектор, секторов, смещение в окне.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Request {
        pub op: u32,
        pub tag: u32,
        pub sector: u64,
        pub count: u32,
        pub offset: u64,
    }

    impl Request {
        pub const BYTES: usize = 32;

        pub fn to_bytes(&self) -> [u8; Self::BYTES] {
            let mut b = [0u8; Self::BYTES];
            b[0..4].copy_from_slice(&self.op.to_le_bytes());
            b[4..8].copy_from_slice(&self.tag.to_le_bytes());
            b[8..16].copy_from_slice(&self.sector.to_le_bytes());
            b[16..20].copy_from_slice(&self.count.to_le_bytes());
            b[24..32].copy_from_slice(&self.offset.to_le_bytes());
            b
        }

        /// Ровно `BYTES` байт, резерв — нули; иначе `None`.
        pub fn from_bytes(b: &[u8]) -> Option<Request> {
            if b.len() != Self::BYTES || b[20..24] != [0; 4] {
                return None;
            }
            let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
            let u64_at = |i: usize| {
                let mut w = [0u8; 8];
                w.copy_from_slice(&b[i..i + 8]);
                u64::from_le_bytes(w)
            };
            Some(Request {
                op: u32_at(0),
                tag: u32_at(4),
                sector: u64_at(8),
                count: u32_at(16),
                offset: u64_at(24),
            })
        }
    }

    /// Ответ (24 байта): метка запроса, статус (как x0: 0 или код `Error`), два значения.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Reply {
        pub tag: u32,
        pub status: i32,
        pub a: u64,
        pub b: u64,
    }

    impl Reply {
        pub const BYTES: usize = 24;

        pub fn to_bytes(&self) -> [u8; Self::BYTES] {
            let mut b = [0u8; Self::BYTES];
            b[0..4].copy_from_slice(&self.tag.to_le_bytes());
            b[4..8].copy_from_slice(&self.status.to_le_bytes());
            b[8..16].copy_from_slice(&self.a.to_le_bytes());
            b[16..24].copy_from_slice(&self.b.to_le_bytes());
            b
        }

        pub fn from_bytes(b: &[u8]) -> Option<Reply> {
            if b.len() != Self::BYTES {
                return None;
            }
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[8..16]);
            let a = u64::from_le_bytes(w);
            w.copy_from_slice(&b[16..24]);
            Some(Reply {
                tag: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                status: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
                a,
                b: u64::from_le_bytes(w),
            })
        }
    }

    /// Проверочный диск (`aidctl` создаёт образ, init читает и пишет, `aidctl` сверяет):
    /// размер, сектор с узором `PROBE_SEED` от aidctl и место записи init с узором
    /// `WRITE_SEED`.
    pub const TEST_SECTORS: u64 = 2048;
    pub const PROBE_SECTOR: u64 = 0;
    pub const PROBE_SEED: u8 = 0x5a;
    pub const WRITE_SECTOR: u64 = 64;
    pub const WRITE_COUNT: u32 = 8;
    pub const WRITE_SEED: u8 = 0xc3;

    /// Байт `i` узора с зерном `seed` (не повторяется в пределах 256 байт и сектора).
    pub const fn pattern(seed: u8, i: usize) -> u8 {
        (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 8) as u8
    }
}

/// Объекты памяти и адресные пространства (разделы 7.3, 7.4).
pub mod vm {
    /// Единица адресов, смещений и длин: ABI не зависит от гранулы (7.5).
    pub const ALIGN: u64 = 64 << 10;
    pub const PROT_READ: u64 = 1;
    pub const PROT_WRITE: u64 = 2;
    pub const PROT_EXEC: u64 = 4;
    /// Сразу выделить и отобразить все страницы (для задач реального времени).
    pub const POPULATE: u64 = 1 << 8;
    /// Окно отображений: ниже — образ программы, выше — стек.
    pub const MAP_BASE: u64 = 1 << 32;
    pub const MAP_END: u64 = 1 << 46;
}

/// Отказ на шаге `PROCESS_SPAWN` (x6) — проверка отката. Только отладочная сборка ядра;
/// release-ядро на ненулевой x6 отвечает `NOT_SUPPORTED`.
pub mod spawn_fault {
    /// Запись стартового сообщения потомку.
    pub const START_INFO: u64 = 1;
    /// Запуск главного потока.
    pub const START: u64 = 2;
}

/// Заказанный отказ `DMA_MAP` (x6) — проверка отката. Только отладочная сборка ядра;
/// release-ядро на ненулевой x6 отвечает `NOT_SUPPORTED`.
pub mod dma_fault {
    /// Вторая страница не отображается, и снятие уже отображённых SMMU не подтверждает:
    /// объект памяти остаётся за доменом, домен больше не отображает (`BAD_STATE`).
    pub const ROLLBACK: u64 = 1;
}

/// Состояния процесса в `PROCESS_INFO`.
pub mod process_state {
    pub const ALIVE: u64 = 1;
    /// Завершается: потоки снимаются.
    pub const EXITING: u64 = 2;
    pub const DEAD: u64 = 3;
}

/// Исключения как сообщения (раздел 8.4).
pub mod exception {
    /// Метка сообщения об исключении: старшие 16 бит — признак, младшие — класс (ESR.EC).
    /// Слова: x1 — ESR, x2 — ELR (адрес сбоя), x3 — FAR, x4 — SP потока, x5 — номер
    /// процесса (только для журнала: прав он не даёт). Бэдж — тот, что у capability
    /// точки входа, данной в `EXCEPTION_SET`.
    pub const LABEL: u32 = 0xe5c0_0000;
    pub const LABEL_MASK: u32 = 0xffff_0000;

    pub const fn is_exception(label: u32) -> bool {
        label & LABEL_MASK == LABEL
    }

    /// Класс исключения из метки.
    pub const fn class(label: u32) -> u32 {
        label & 0xffff
    }

    /// Ответ обработчика: продолжить поток. x1 — новый адрес (0 — повторить ту же
    /// инструкцию), x2 — новый SP (0 — прежний).
    pub const RESUME: u32 = 0;
    /// Ответ обработчика: завершить процесс потока; x1 — код.
    pub const TERMINATE: u32 = 1;
}

/// Сообщения синхронного IPC (раздел 11.1).
pub mod ipc {
    /// Слов данных в регистрах x1–x7.
    pub const WORDS_MAX: u8 = 7;
    /// Capabilities в сообщении (номера — в словах за данными; слов и capabilities вместе —
    /// не больше `WORDS_MAX`).
    pub const CAPS_MAX: u8 = 4;

    /// Метка (операция), число слов данных и capabilities сообщения — старшие биты x8:
    /// `[метка : 32 | 0 : 9 | caps : 3 | слова : 4 | номер вызова : 16]`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct MsgInfo {
        pub label: u32,
        pub words: u8,
        pub caps: u8,
    }

    impl MsgInfo {
        pub const fn new(label: u32, words: u8) -> MsgInfo {
            MsgInfo {
                label,
                words,
                caps: 0,
            }
        }

        /// Старшие биты x8 (номер вызова прибавляется отдельно).
        pub const fn encode(self) -> u64 {
            ((self.label as u64) << 32) | ((self.caps as u64) << 20) | ((self.words as u64) << 16)
        }

        /// Из x8; `None` — заняты резервные биты или слов больше семи.
        pub const fn decode(x8: u64) -> Option<MsgInfo> {
            let words = ((x8 >> 16) & 0xf) as u8;
            let caps = ((x8 >> 20) & 0x7) as u8;
            if (x8 >> 23) & 0x1ff != 0 || words > WORDS_MAX {
                return None;
            }
            Some(MsgInfo {
                label: (x8 >> 32) as u32,
                words,
                caps,
            })
        }
    }

    /// Номер вызова — младшие 16 бит x8.
    pub const fn syscall_nr(x8: u64) -> u64 {
        x8 & 0xffff
    }
}

/// Типы объектов ядра (раздел 10.6).
pub mod obj {
    /// Отладочный журнал ядра.
    pub const LOG: u16 = 1;
    pub const CLOCK: u16 = 2;
    /// Снимок HwGraph (4.7).
    pub const TOPOLOGY: u16 = 3;
    pub const REVOKER: u16 = 4;
    pub const THREAD: u16 = 5;
    pub const PROCESS: u16 = 6;
    /// Контекст планирования: вес, срез, бюджет, период, ЦП-ядро (9.4).
    pub const SCHED_CTX: u16 = 7;
    /// Право распоряжаться процессорным временем: настраивать контексты планирования.
    pub const SCHED_CONTROL: u16 = 8;
    /// Точка входа синхронного IPC (11.1).
    pub const ENDPOINT: u16 = 9;
    /// 64-битное слово сигналов (11.3).
    pub const NOTIFICATION: u16 = 10;
    /// Право запускать программы загрузочного пакета (5.4).
    pub const BOOT_PACKAGE: u16 = 11;
    /// Объект памяти (7.3).
    pub const MEMOBJ: u16 = 12;
    /// Конец канала (11.2).
    pub const CHANNEL: u16 = 13;
    /// Таймер (13.2).
    pub const TIMER: u16 = 14;
    /// Список устройств HwGraph — право брать устройства (корневая привилегия).
    pub const DEVICES: u16 = 15;
    /// Регистры одного устройства.
    pub const MMIO: u16 = 16;
    /// Прерывание одного устройства.
    pub const INTERRUPT: u16 = 17;
    /// Право давать устройствам адреса памяти (DMA).
    pub const DMA: u16 = 18;
    /// Кольцо заявок и завершений (11.4).
    pub const RING: u16 = 19;
    /// Домен DMA устройства за SMMU: его пространство IOVA (12.5).
    pub const DMA_DOMAIN: u16 = 20;
    /// Порт: мультиплексор ожидания с пакетами (11.3).
    pub const PORT: u16 = 21;
}

/// Состояния потока в `THREAD_INFO`.
pub mod thread_state {
    /// Создан, не запущен.
    pub const NEW: u64 = 1;
    /// Готов к исполнению или исполняется.
    pub const RUNNABLE: u64 = 2;
    /// Завершён.
    pub const DEAD: u64 = 3;
    /// Ждёт (канал, уведомление, IPC, кольцо, срок): синхронизироваться с ним можно по
    /// состоянию, а не по времени.
    pub const BLOCKED: u64 = 4;
}

/// Права capability (раздел 10.2).
pub mod rights {
    pub const READ: u32 = 1 << 0;
    pub const WRITE: u32 = 1 << 1;
    pub const EXECUTE: u32 = 1 << 2;
    pub const MAP: u32 = 1 << 3;
    pub const DUPLICATE: u32 = 1 << 4;
    pub const TRANSFER: u32 = 1 << 5;
    pub const SIGNAL: u32 = 1 << 6;
    pub const WAIT: u32 = 1 << 7;
    pub const MANAGE: u32 = 1 << 8;
    pub const INSPECT: u32 = 1 << 9;
    pub const TERMINATE: u32 = 1 << 10;
    /// Все права этой версии ABI.
    pub const ALL: u32 = (1 << 11) - 1;
    /// Маска «права источника без изменений»: старая программа, передающая её, не
    /// теряет права, добавленные в новых версиях ядра.
    pub const SAME: u32 = 1 << 31;
}

/// Биты возможностей ядра в `SYSTEM_INFO` (раздел 19.5: возможности — набором битов).
pub mod features {
    /// Дескрипторы и capabilities: `HANDLE_*`, `REVOKER_CREATE`, `REVOKE`.
    pub const HANDLES: u64 = 1 << 0;
    /// Потоки и планировщик: `THREAD_CREATE`, `THREAD_START`, `THREAD_YIELD`, `THREAD_INFO`.
    pub const THREADS: u64 = 1 << 1;
    /// Контексты планирования: `SCHEDCTX_*`, бюджеты с периодом.
    pub const SCHEDCTX: u64 = 1 << 2;
    /// Синхронный IPC и уведомления: `ENDPOINT_CREATE`, `IPC_*`, `NOTIFY_*`.
    pub const IPC: u64 = 1 << 3;
    /// Ожидание на адресе: `WAIT_ADDR`, `WAKE_ADDR`.
    pub const WAIT_ADDR: u64 = 1 << 4;
    /// Процессы из загрузочного пакета: `PROCESS_SPAWN`.
    pub const SPAWN: u64 = 1 << 5;
    /// Исключения как сообщения: `EXCEPTION_SET`.
    pub const EXCEPTIONS: u64 = 1 << 6;
    /// Объекты памяти и регионы: `MEMOBJ_*`, `ASPACE_*`.
    pub const VM: u64 = 1 << 7;
    /// Сборка процессов в EL0: `PROCESS_CREATE`, `HANDLE_GIVE`, `BOOTPKG_READ`.
    pub const LAUNCH: u64 = 1 << 8;
    /// Каналы: `CHANNEL_*`.
    pub const CHANNELS: u64 = 1 << 9;
    /// Привязка событий к уведомлениям и таймеры: `CHANNEL_BIND`, `TIMER_*`.
    pub const EVENTS: u64 = 1 << 10;
    /// Устройства для драйверов EL0: `DEVICE_*`, `MMIO_*`, `IRQ_*`, `DMA_ADDR`.
    pub const DEVICES: u64 = 1 << 11;
    /// Кольца: `RING_CREATE`, `RING_ENTER`.
    pub const RINGS: u64 = 1 << 12;
    /// Многократные заявки колец, их отмена и группы буферов: `MULTISHOT`, `RING_CANCEL`,
    /// `RING_BUFFERS`, `RING_BUF_RETURN`.
    pub const RING_MULTISHOT: u64 = 1 << 13;
    /// Сон по часам: `CLOCK_SLEEP` — вызовом и ждущей заявкой кольца.
    pub const SLEEP: u64 = 1 << 14;
    /// Барьер в кольце: флаг заявки `DRAIN`.
    pub const RING_DRAIN: u64 = 1 << 15;
    /// Зарегистрированные дескрипторы колец: `RING_REGISTER`, `ring::FIXED`.
    pub const RING_FIXED: u64 = 1 << 16;
    /// Срок ждущей заявки кольца: `ring::Sqe::deadline_us`.
    pub const RING_DEADLINE: u64 = 1 << 17;
    /// Режим опроса колец: `RING_POLL`, `ring::NEED_WAKEUP`.
    pub const RING_POLL: u64 = 1 << 18;
    /// Ждущие вызовы в кольце: IPC (сообщения — `ring::MSG_BYTES`, приём и ответы — в буферы
    /// групп), `WAIT_ADDR`, ждущее однократное `CHANNEL_READ`; `LINK` у ждущего звена.
    pub const RING_WAITING: u64 = 1 << 19;
    /// Цепочки колец с передачей результатов (`ring::RESULT`) и откатом (`ring::UNDO`).
    pub const RING_CHAIN: u64 = 1 << 20;
    /// Домены DMA за SMMU: `DMA_MAP`, `DMA_UNMAP`, `DMA_INFO`, `DMA_BIND`, x3 у
    /// `DEVICE_CLAIM`.
    pub const DMA_DOMAIN: u64 = 1 << 21;
    /// MSI функций PCIe через ITS: `IRQ_BIND` на `Interrupt` функции.
    pub const MSI: u64 = 1 << 22;
    /// Сервис шины PCI в EL0: мост как устройство `PCI_HOST`, `PCI_HOST_INFO`, `PCI_ATTACH`,
    /// области устройства (`MMIO_REGION`, номер области в смещении MMIO).
    pub const PCI_BUS: u64 = 1 << 23;
    /// Передача capabilities через IPC: `MsgInfo::caps` у вызовов и операций кольца.
    pub const IPC_CAPS: u64 = 1 << 24;
    /// Порты: `PORT_CREATE`, `PORT_BIND`, `PORT_WAIT` (и в кольце), `PORT_QUEUE`.
    pub const PORTS: u64 = 1 << 25;
}

/// Кольца AID (раздел 11.4): заявки (SQ) и завершения (CQ) в объекте памяти, общем для
/// программы и ядра. Любой системный вызов — операция кольца с тем же кодом проверки, кроме
/// `THREAD_EXIT` (у операции нет своего потока), `RING_ENTER`, `RING_REGISTER` и `RING_POLL`
/// (подача не входит сама в себя и не меняет свои слоты). Ждущая операция не держит потока:
/// она ждёт в объекте, и завершение кладёт тот, кто её разбудил, — сигнал, писатель,
/// отправитель, сервер с ответом, таймер. Где у вызова результат в регистрах больше двух
/// значений (IPC), в кольце он ложится в буфер группы.
///
/// Раскладка: заголовок 64 байта (`sq_head` — пишет ядро, `sq_tail` — программа,
/// `cq_head` — программа, `cq_tail` — ядро, `entries`, `overflow`), затем `entries` заявок по
/// 64 байта, затем `2 · entries` завершений по 32 байта.
pub mod ring {
    pub const ENTRIES_MAX: u32 = 256;
    pub const HEADER: usize = 64;
    pub const SQE_BYTES: usize = 64;
    pub const CQE_BYTES: usize = 32;
    pub const SQE_WORDS: usize = SQE_BYTES / 8;
    pub const CQE_WORDS: usize = CQE_BYTES / 8;
    pub const SQ_HEAD: usize = 0;
    pub const SQ_TAIL: usize = 4;
    pub const CQ_HEAD: usize = 8;
    pub const CQ_TAIL: usize = 12;
    pub const ENTRIES: usize = 16;
    /// Завершений, не уместившихся в CQ.
    pub const OVERFLOW: usize = 20;
    /// Флаги SQ для программы (пишет ядро).
    pub const SQ_FLAGS: usize = 24;
    /// Флаг: опрашивающее ЦП-ядро уснуло — после подачи войти в кольцо (`RING_ENTER`),
    /// чтобы его разбудить. Читать после записи хвоста SQ через полный барьер (`SeqCst`).
    pub const NEED_WAKEUP: u32 = 1;
    /// Опрашивать без заявок до сна: по умолчанию и наибольшее (`RING_POLL`).
    pub const POLL_IDLE_NS: u64 = 1_000_000;
    pub const POLL_IDLE_MAX_NS: u64 = 1_000_000_000;
    /// Флаг заявки: следующая выполняется, только если эта удалась (иначе — `CANCELLED`).
    /// Звено, вставшее ждать (однократная ждущая операция), держит цепочку: следующее звено
    /// берётся из SQ после его завершения — следующим входом или опросом, как за барьером
    /// `DRAIN`. С `MULTISHOT` — `INVALID_ARGS`: такая заявка не кончается сама.
    pub const LINK: u16 = 1;
    /// Флаг заявки: многократная — одна заявка, поток завершений (`NOTIFY_WAIT`: по
    /// завершению на сигнал; `CHANNEL_READ`: по завершению на сообщение, x1 — номер группы
    /// буферов, x2–x5 — нули). Заявка ждёт, пока её не отменят (`RING_CANCEL`) или пока она
    /// не кончится сама: последнее завершение — без флага `MORE`.
    pub const MULTISHOT: u16 = 2;
    /// Флаг заявки: барьер. Заявка берётся из SQ, только когда в кольце нет ждущих
    /// однократных заявок, поданных раньше (многократные не считаются: они не кончаются
    /// сами); иначе подача останавливается перед ней — заявка остаётся в SQ, `RING_ENTER`
    /// возвращает число взятых. Пока ждущая заявка с `DRAIN` не завершилась, следующие тоже
    /// не берутся. С `MULTISHOT` — `INVALID_ARGS`.
    pub const DRAIN: u16 = 4;
    /// Флаг заявки: откат. Если цепочка не дойдёт до конца (звено не удалось или подача
    /// кончилась посреди цепочки), действие звена отменяется, и его завершение — `CANCELLED`.
    /// Завершения цепочки, начиная с первого звена с `UNDO`, ядро держит у себя и кладёт в
    /// CQ все разом, когда исход известен; откат — в той же подаче. Звено с `UNDO` несёт и
    /// `LINK`. Откатываются только действия, которые до конца цепочки видит одна программа:
    /// новые capabilities в её CSpace (`*_CREATE`, `HANDLE_DUP`, `HANDLE_MINT`),
    /// `HANDLE_CLOSE`, `ASPACE_MAP` в себя или в ещё не запущенный процесс, `HANDLE_GIVE` в
    /// ещё не запущенный процесс; прочие с `UNDO` и ждущие операции после него —
    /// `INVALID_ARGS`. Звеньев от первого `UNDO` до конца цепочки — не больше `CHAIN_MAX`.
    pub const UNDO: u16 = 8;
    /// Известные флаги; прочие — `INVALID_ARGS` (19.4).
    pub const FLAGS: u16 = LINK | MULTISHOT | DRAIN | UNDO;
    /// Результат звена цепочки вместо дескриптора (`result`): дескриптор, который вернуло
    /// звено этой же цепочки, — `values[0]` или `values[1]` его завершения. Звенья
    /// считаются с 0 от начала цепочки; помнятся результаты первых `CHAIN_MAX`. Звено, ещё
    /// не исполненное, и такое значение вне подачи — `INVALID_HANDLE`.
    pub const RESULT: u64 = 1 << 33;
    /// Звеньев цепочки с запомненными результатами; звеньев от первого `UNDO` до конца.
    pub const CHAIN_MAX: u32 = 16;
    /// Зарегистрированный дескриптор в операции кольца: `FIXED | слот` вместо дескриптора
    /// CSpace — копия capability из слота кольца (`RING_REGISTER` этим же процессом). В
    /// системном вызове такое значение — `INVALID_HANDLE`: дескриптор CSpace — 32 бита.
    pub const FIXED: u64 = 1 << 32;
    /// Слотов зарегистрированных дескрипторов в кольце.
    pub const FIXED_MAX: u64 = 64;
    /// Флаг завершения: у многократной заявки будут ещё завершения.
    pub const MORE: u32 = 1;
    /// Флаг завершения: данные — в буфере группы (номер — в `values[1]`), буфер у программы,
    /// пока она его не вернёт (`RING_BUF_RETURN`).
    pub const BUFFER: u32 = 2;
    /// Групп буферов в кольце и буферов в группе не больше.
    pub const GROUPS: u64 = 4;
    pub const GROUP_SLOTS: u64 = 64;
    /// Буфер многократного чтения канала: дескрипторы capabilities (по 4 байта, до
    /// `channel::CAPS_MAX`), затем с этого смещения — данные. Завершение: `values[0]` —
    /// длина данных | число дескрипторов << 32, `values[1]` — номер буфера.
    pub const BUF_DATA: u64 = 32;

    /// Сообщение IPC в операции кольца (`IPC_SEND`, `IPC_TRY_SEND`, `IPC_CALL`, `IPC_REPLY`,
    /// `IPC_REPLY_RECV`): 64 байта в памяти программы, копия — при подаче. Слово 0 — метка,
    /// число слов и capabilities, как старшие биты x8 у вызова (`ipc::MsgInfo::encode`);
    /// слова 1–7 — данные, за ними — номера capabilities (их CSpace — процесса, подавшего
    /// заявку; проверяются при подаче, забираются при доставке, ADR 036).
    pub const MSG_BYTES: u64 = 64;
    /// Сообщение IPC в буфере группы — принятое (`IPC_RECV`) или ответ (`IPC_CALL`): слово 0
    /// — метка, число слов и capabilities, 1 — бэдж capability отправителя, 2 — право ответа
    /// для `IPC_REPLY` в кольце (0 — ответа не ждут), 3 — 0; с `BUF_DATA` — семь слов: данные,
    /// за ними номера capabilities (уже в CSpace процесса группы). Завершение: флаг `BUFFER`,
    /// `values[0]` — метка, число слов и capabilities, `values[1]` — номер буфера. Буфер
    /// меньше — `BUFFER_TOO_SMALL`.
    pub const MSG_BUF_BYTES: u64 = BUF_DATA + 56;

    /// Дескриптор из результата звена `link` (0 — первое звено цепочки): `value` — 0 или 1
    /// (`values[0]` или `values[1]` его завершения).
    pub const fn result(link: u32, value: u32) -> u64 {
        RESULT | ((link as u64) << 1) | (value & 1) as u64
    }

    /// Байт кольца на `entries` заявок.
    pub const fn bytes(entries: u32) -> usize {
        HEADER + entries as usize * (SQE_BYTES + 2 * CQE_BYTES)
    }

    pub const fn sq_offset(index: u32) -> usize {
        HEADER + index as usize * SQE_BYTES
    }

    pub const fn cq_offset(entries: u32, index: u32) -> usize {
        HEADER + entries as usize * SQE_BYTES + index as usize * CQE_BYTES
    }

    /// Заявка — 64 байта (строка кэша), восемь слов u64: слово 0 — номер вызова (биты
    /// 0–15; IPC с меткой кольцо не принимает), флаги (16–31) и срок (32–63); слово 1 —
    /// метка программы; слова 2–7 — аргументы x0–x5.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sqe {
        pub op: u16,
        pub flags: u16,
        /// Срок ждущей заявки, мкс от постановки (0 — без срока): не завершившаяся за него
        /// заявка кончается `TIMED_OUT`, многократная — последним завершением. Заявку,
        /// которая не ждёт, срок не трогает.
        pub deadline_us: u32,
        pub user_data: u64,
        pub args: [u64; 6],
    }

    impl Sqe {
        pub fn to_words(&self) -> [u64; SQE_WORDS] {
            let a = &self.args;
            [
                u64::from(self.op)
                    | u64::from(self.flags) << 16
                    | u64::from(self.deadline_us) << 32,
                self.user_data,
                a[0],
                a[1],
                a[2],
                a[3],
                a[4],
                a[5],
            ]
        }

        /// Разбор: значимы все биты слова 0 (неизвестные флаги отвергает подача — 19.4:
        /// неизвестное не игнорируется).
        pub fn from_words(w: &[u64; SQE_WORDS]) -> Option<Sqe> {
            Some(Sqe {
                op: w[0] as u16,
                flags: (w[0] >> 16) as u16,
                deadline_us: (w[0] >> 32) as u32,
                user_data: w[1],
                args: [w[2], w[3], w[4], w[5], w[6], w[7]],
            })
        }

        pub fn to_bytes(&self) -> [u8; SQE_BYTES] {
            let mut b = [0u8; SQE_BYTES];
            for (w, chunk) in self.to_words().iter().zip(b.as_chunks_mut::<8>().0) {
                *chunk = w.to_le_bytes();
            }
            b
        }

        pub fn from_bytes(b: &[u8; SQE_BYTES]) -> Option<Sqe> {
            let mut w = [0u64; SQE_WORDS];
            for (w, chunk) in w.iter_mut().zip(b.as_chunks::<8>().0) {
                *w = u64::from_le_bytes(*chunk);
            }
            Sqe::from_words(&w)
        }
    }

    /// Завершение — четыре слова: метка заявки; статус (как x0, i32) и флаги (`MORE`,
    /// `BUFFER`) — во втором слове; два значения (как x1, x2).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Cqe {
        pub user_data: u64,
        pub status: i32,
        pub flags: u32,
        pub values: [u64; 2],
    }

    impl Cqe {
        pub fn to_words(&self) -> [u64; CQE_WORDS] {
            [
                self.user_data,
                u64::from(self.status as u32) | (u64::from(self.flags) << 32),
                self.values[0],
                self.values[1],
            ]
        }

        pub fn from_words(w: &[u64; CQE_WORDS]) -> Cqe {
            Cqe {
                user_data: w[0],
                status: w[1] as u32 as i32,
                flags: (w[1] >> 32) as u32,
                values: [w[2], w[3]],
            }
        }

        /// У заявки будут ещё завершения.
        pub fn more(&self) -> bool {
            self.flags & MORE != 0
        }

        pub fn to_bytes(&self) -> [u8; CQE_BYTES] {
            let mut b = [0u8; CQE_BYTES];
            for (w, chunk) in self.to_words().iter().zip(b.as_chunks_mut::<8>().0) {
                *chunk = w.to_le_bytes();
            }
            b
        }

        pub fn from_bytes(b: &[u8; CQE_BYTES]) -> Cqe {
            let mut w = [0u64; CQE_WORDS];
            for (w, chunk) in w.iter_mut().zip(b.as_chunks::<8>().0) {
                *w = u64::from_le_bytes(*chunk);
            }
            Cqe::from_words(&w)
        }
    }
}

/// Дескрипторов, перемещаемых в новый процесс, не больше.
pub const SPAWN_CAPS_MAX: usize = 8;

/// `x6` у `SCHEDCTX_CONFIGURE`: ЦП-ядро не задано.
pub const ANY_CORE: u64 = u64::MAX;

/// Коды ошибок (раздел 19.3): возвращаются отрицательными в x0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum Error {
    InvalidHandle = 1,
    WrongType = 2,
    AccessDenied = 3,
    InvalidArgs = 4,
    OutOfRange = 5,
    NoMemory = 6,
    NoResources = 7,
    WouldBlock = 8,
    WouldFault = 9,
    TimedOut = 10,
    Cancelled = 11,
    PeerClosed = 12,
    BadState = 13,
    NotSupported = 14,
    BufferTooSmall = 15,
    AlreadyExists = 16,
    NotFound = 17,
    Busy = 18,
    Internal = 19,
}

impl Error {
    /// Значение для x0.
    pub const fn status(self) -> i64 {
        -(self as i64)
    }

    pub const fn from_status(status: i64) -> Option<Error> {
        Some(match -status {
            1 => Error::InvalidHandle,
            2 => Error::WrongType,
            3 => Error::AccessDenied,
            4 => Error::InvalidArgs,
            5 => Error::OutOfRange,
            6 => Error::NoMemory,
            7 => Error::NoResources,
            8 => Error::WouldBlock,
            9 => Error::WouldFault,
            10 => Error::TimedOut,
            11 => Error::Cancelled,
            12 => Error::PeerClosed,
            13 => Error::BadState,
            14 => Error::NotSupported,
            15 => Error::BufferTooSmall,
            16 => Error::AlreadyExists,
            17 => Error::NotFound,
            18 => Error::Busy,
            19 => Error::Internal,
            _ => return None,
        })
    }

    pub const fn name(self) -> &'static str {
        match self {
            Error::InvalidHandle => "INVALID_HANDLE",
            Error::WrongType => "WRONG_TYPE",
            Error::AccessDenied => "ACCESS_DENIED",
            Error::InvalidArgs => "INVALID_ARGS",
            Error::OutOfRange => "OUT_OF_RANGE",
            Error::NoMemory => "NO_MEMORY",
            Error::NoResources => "NO_RESOURCES",
            Error::WouldBlock => "WOULD_BLOCK",
            Error::WouldFault => "WOULD_FAULT",
            Error::TimedOut => "TIMED_OUT",
            Error::Cancelled => "CANCELLED",
            Error::PeerClosed => "PEER_CLOSED",
            Error::BadState => "BAD_STATE",
            Error::NotSupported => "NOT_SUPPORTED",
            Error::BufferTooSmall => "BUFFER_TOO_SMALL",
            Error::AlreadyExists => "ALREADY_EXISTS",
            Error::NotFound => "NOT_FOUND",
            Error::Busy => "BUSY",
            Error::Internal => "INTERNAL",
        }
    }
}

/// Предел строки `DEBUG_WRITE`.
pub const DEBUG_WRITE_MAX: usize = 4096;

pub const START_INFO_VERSION: u16 = 1;
/// Записей capability в стартовом сообщении.
pub const START_CAPS_MAX: usize = 12;

/// Capability из стартового сообщения: тип объекта и дескриптор.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartCap {
    pub kind: u16,
    pub handle: u32,
}

/// Стартовое сообщение процесса (раздел 8.2): ядро кладёт его в стек и передаёт адрес
/// в x0. Формат (little-endian): `size: u32`, `version: u16`, `count: u16`, затем
/// `START_CAPS_MAX` записей `{ kind: u16, reserved: u16 = 0, handle: u32 }`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartInfo {
    pub count: usize,
    pub caps: [StartCap; START_CAPS_MAX],
}

impl StartInfo {
    pub const BYTES: usize = 8 + START_CAPS_MAX * 8;

    /// Добавить запись; `false` — места нет.
    pub fn push(&mut self, kind: u16, handle: u32) -> bool {
        match self.caps.get_mut(self.count) {
            Some(slot) => {
                *slot = StartCap { kind, handle };
                self.count += 1;
                true
            }
            None => false,
        }
    }

    /// Дескриптор первой capability данного типа.
    pub fn find(&self, kind: u16) -> Option<u32> {
        self.caps[..self.count]
            .iter()
            .find(|c| c.kind == kind)
            .map(|c| c.handle)
    }

    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut b = [0u8; Self::BYTES];
        b[0..4].copy_from_slice(&(Self::BYTES as u32).to_le_bytes());
        b[4..6].copy_from_slice(&START_INFO_VERSION.to_le_bytes());
        b[6..8].copy_from_slice(&(self.count as u16).to_le_bytes());
        for (cap, rec) in self.caps.iter().zip(b[8..].as_chunks_mut::<8>().0) {
            rec[0..2].copy_from_slice(&cap.kind.to_le_bytes());
            rec[4..8].copy_from_slice(&cap.handle.to_le_bytes());
        }
        b
    }

    /// Разбор с проверками 19.4: короткая структура, чужая версия, лишние записи и
    /// ненулевые резервные поля отвергаются.
    pub fn from_bytes(b: &[u8]) -> Option<StartInfo> {
        let b = b.get(..Self::BYTES)?;
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let size = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
        let count = usize::from(u16_at(6));
        if size != Self::BYTES || u16_at(4) != START_INFO_VERSION || count > START_CAPS_MAX {
            return None;
        }
        let mut info = StartInfo::default();
        for (i, rec) in b[8..].as_chunks::<8>().0.iter().enumerate() {
            let kind = u16::from_le_bytes([rec[0], rec[1]]);
            let reserved = u16::from_le_bytes([rec[2], rec[3]]);
            let handle = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
            if reserved != 0 || (i >= count && (kind != 0 || handle != 0)) {
                return None;
            }
            if i < count {
                info.push(kind, handle);
            }
        }
        Some(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrip() {
        for code in 1..=19 {
            let e = Error::from_status(-code).unwrap();
            assert_eq!(e.status(), -code);
            assert!(!e.name().is_empty());
        }
        assert_eq!(Error::from_status(0), None);
        assert_eq!(Error::from_status(-20), None);
    }

    #[test]
    fn start_info_roundtrip() {
        let mut info = StartInfo::default();
        assert!(info.push(obj::LOG, 0x101));
        assert!(info.push(obj::CLOCK, 0x201));
        let bytes = info.to_bytes();
        let back = StartInfo::from_bytes(&bytes).unwrap();
        assert_eq!(back, info);
        assert_eq!(back.find(obj::CLOCK), Some(0x201));
        assert_eq!(back.find(obj::REVOKER), None);
        assert_eq!(
            StartInfo::from_bytes(&bytes[..StartInfo::BYTES - 1]),
            None,
            "короткая"
        );
        let mut bad = bytes;
        bad[4] = 9;
        assert_eq!(StartInfo::from_bytes(&bad), None, "чужая версия");
        let mut bad = bytes;
        bad[8 + 2] = 1;
        assert_eq!(StartInfo::from_bytes(&bad), None, "резервное поле");
        let mut bad = bytes;
        bad[8 + 7 * 8] = 3;
        assert_eq!(StartInfo::from_bytes(&bad), None, "запись за count");
        let mut full = StartInfo::default();
        for i in 0..START_CAPS_MAX {
            assert!(full.push(obj::LOG, i as u32));
        }
        assert!(!full.push(obj::LOG, 99));
    }

    #[test]
    fn msginfo_roundtrip() {
        let m = ipc::MsgInfo::new(0xdead_beef, 7);
        let x8 = m.encode() | sys::IPC_CALL;
        assert_eq!(ipc::syscall_nr(x8), sys::IPC_CALL);
        assert_eq!(ipc::MsgInfo::decode(x8), Some(m));
        assert_eq!(ipc::MsgInfo::decode(8 << 16), None, "восемь слов");
        assert_eq!(ipc::MsgInfo::decode(1 << 25), None, "резервный бит");
        assert_eq!(ipc::MsgInfo::decode(0), Some(ipc::MsgInfo::default()));
    }

    #[test]
    fn exception_label() {
        let label = exception::LABEL | 0x24;
        assert!(exception::is_exception(label));
        assert_eq!(exception::class(label), 0x24);
        assert!(!exception::is_exception(41));
    }

    #[test]
    fn ring_layout_and_entries() {
        assert_eq!(ring::bytes(64), 64 + 64 * (64 + 64));
        assert_eq!(ring::sq_offset(1), 128);
        assert_eq!(ring::cq_offset(64, 0), 64 + 64 * 64);
        let sqe = ring::Sqe {
            op: sys::CLOCK_READ as u16,
            flags: ring::LINK,
            deadline_us: 0,
            user_data: 0xfeed,
            args: [1, 2, 3, 4, 5, 6],
        };
        let words = sqe.to_words();
        assert_eq!(words[0], sys::CLOCK_READ | u64::from(ring::LINK) << 16);
        assert_eq!(ring::Sqe::from_words(&words), Some(sqe));
        let mut bytes = sqe.to_bytes();
        assert_eq!(bytes[0..2], (sys::CLOCK_READ as u16).to_le_bytes());
        assert_eq!(bytes[2..4], ring::LINK.to_le_bytes());
        assert_eq!(bytes[8..16], 0xfeed_u64.to_le_bytes());
        assert_eq!(ring::Sqe::from_bytes(&bytes), Some(sqe));
        bytes[5] = 1;
        let timed = ring::Sqe::from_bytes(&bytes).map(|s| s.deadline_us);
        assert_eq!(timed, Some(256), "срок — байты 4–7, little-endian");
        let cqe = ring::Cqe {
            user_data: 7,
            status: Error::Cancelled.status() as i32,
            flags: ring::MORE | ring::BUFFER,
            values: [8, 9],
        };
        assert_eq!(ring::Cqe::from_bytes(&cqe.to_bytes()), cqe);
        assert_eq!(ring::Cqe::from_words(&cqe.to_words()), cqe);
        assert!(cqe.more());
        let words = cqe.to_words();
        assert_eq!(words[1] as u32 as i32, -11, "статус — младшие 32 бита");
        assert_eq!(words[1] >> 32, 3, "флаги — старшие");
        assert_eq!(
            ring::FLAGS,
            ring::LINK | ring::MULTISHOT | ring::DRAIN | ring::UNDO
        );
        assert_eq!(ring::FLAGS.count_ones(), 4, "флаги не перекрываются");
        // Дескриптор CSpace — 32 бита: значение с FIXED или RESULT дескриптором быть не может,
        // и одно с другим не путается.
        assert_eq!(ring::FIXED >> 32, 1);
        assert!(ring::FIXED_MAX <= u64::from(u32::MAX));
        assert_eq!(ring::RESULT >> 32, 2);
        assert_eq!(ring::result(3, 1), ring::RESULT | 7);
        assert_eq!(ring::result(ring::CHAIN_MAX - 1, 0) & ring::FIXED, 0);
        // Сообщение IPC в буфере группы: заголовок до BUF_DATA, затем семь слов.
        assert_eq!(
            ring::MSG_BUF_BYTES,
            ring::BUF_DATA + 8 * u64::from(ipc::WORDS_MAX)
        );
        assert_eq!(ring::MSG_BYTES, 8 + 8 * u64::from(ipc::WORDS_MAX));
    }

    #[test]
    fn rights_fit_below_same() {
        assert_eq!(rights::ALL & rights::SAME, 0);
        assert_eq!(rights::ALL.count_ones(), 11);
    }

    #[test]
    fn blk_messages_roundtrip() {
        let q = blk::Request {
            op: blk::READ,
            tag: 7,
            sector: 1 << 40,
            count: 8,
            offset: 4096,
        };
        assert_eq!(blk::Request::from_bytes(&q.to_bytes()), Some(q));
        let mut bad = q.to_bytes();
        bad[21] = 1;
        assert_eq!(blk::Request::from_bytes(&bad), None, "резерв — нули");
        assert_eq!(blk::Request::from_bytes(&bad[..31]), None);
        let a = blk::Reply {
            tag: 7,
            status: -3,
            a: u64::MAX,
            b: 512 | (blk::F_FLUSH << 32),
        };
        assert_eq!(blk::Reply::from_bytes(&a.to_bytes()), Some(a));
        // Узор различает соседние байты и секторы.
        assert_ne!(blk::pattern(1, 0), blk::pattern(1, 1));
        assert_ne!(blk::pattern(1, 0), blk::pattern(1, 512));
    }

    #[test]
    fn bars_placed_in_order_aligned() {
        use pci::{BARS, Bar, place_bars};
        let mut bars = [Bar::default(); BARS];
        bars[0] = Bar {
            size: 0x1000,
            wide: false,
        };
        // 64-битный BAR 2 (BAR 3 — его старшая половина) на 1 МиБ.
        bars[2] = Bar {
            size: 0x10_0000,
            wide: true,
        };
        let (at, next) = place_bars(&bars, 0x1000_0800, 0x2000_0000).unwrap();
        assert_eq!(at[0], 0x1000_1000);
        assert_eq!(at[2], 0x1010_0000);
        assert_eq!((at[1], at[3]), (0, 0));
        assert_eq!(next, 0x1020_0000);
    }

    #[test]
    fn bars_all_or_nothing() {
        use pci::{BARS, Bar, place_bars};
        let mut bars = [Bar::default(); BARS];
        bars[0] = Bar {
            size: 0x1000,
            wide: false,
        };
        bars[1] = Bar {
            size: 0x10_0000,
            wide: false,
        };
        // Первый помещается, второй — нет: расчёта нет вовсе.
        assert_eq!(place_bars(&bars, 0x1000_0000, 0x1008_0000), None);
        // Переполнение при выравнивании и в конце окна.
        assert_eq!(place_bars(&bars, u64::MAX - 0x10, u64::MAX), None);
        // Размер не степень двойки; 64-битный BAR в последнем регистре.
        bars[1].size = 0x3000;
        assert_eq!(place_bars(&bars, 0x1000_0000, 0x2000_0000), None);
        let mut last = [Bar::default(); BARS];
        last[BARS - 1] = Bar {
            size: 0x1000,
            wide: true,
        };
        assert_eq!(place_bars(&last, 0x1000_0000, 0x2000_0000), None);
        // Пустая функция: ничего не занято.
        let empty = [Bar::default(); BARS];
        assert_eq!(place_bars(&empty, 5, 5), Some(([0; BARS], 5)));
    }
}
