// SPDX-License-Identifier: Apache-2.0
//! Длинные сообщения IPC на обоих путях ожидания, с правами и без них.
#![forbid(unsafe_code)]
use super::*;
use aid_abi::{ipc::MsgInfo, ucb::IPC_WORDS};
use aid_sys::{ipc_extended, ucb};

const LABEL: u32 = 0xffff_0010;
const C: u64 = 0x5a31_042d_8e63_8019;
fn pattern(i: usize) -> u64 {
    C.wrapping_mul((i as u64) + 1)
}
fn fill(n: usize) -> bool {
    (0..n).all(|i| ucb::store(i, pattern(i)))
}
fn intact(n: usize) -> bool {
    (0..n).all(|i| ucb::load(i) == Some(pattern(i)))
}

/// Другой процесс возвращает и инвертирует ровно полученную часть UCB.
pub(super) fn cross(t: &mut Checks, ep: u64, clock: u64, log: u64) {
    let mut passed = true;
    for n in [1, 127, IPC_WORDS] {
        let handle = new_handle(dup(clock, rights::READ | rights::TRANSFER));
        let words = [1, 2, 3, 4, 5, 6, handle];
        let head = MsgInfo {
            label: LABEL,
            words: 6,
            caps: 1,
        };
        passed &= fill(IPC_WORDS) && handle != 0;
        let msg = ipc_extended(sys::IPC_CALL, ep, head, words, n);
        let back = msg.w[6];
        passed &= msg.status == 0
            && msg.label() == LABEL + 1
            && msg.extra_words() == n
            && msg.words() == 6
            && msg.caps() == 1
            && msg.w[..6] == words[..6]
            && failed_with(inspect(handle), Error::InvalidHandle)
            && inspect(back)[1] == u64::from(obj::CLOCK)
            && (0..IPC_WORDS)
                .all(|i| ucb::load(i) == Some(if i < n { !pattern(i) } else { pattern(i) }));
        if msg.status == 0 && msg.caps() == 1 {
            close(back);
        } else {
            close(handle);
        }
    }
    t.check(
        "IPC через UCB между процессами, точная длина и возврат права",
        passed,
    );
    if passed {
        write(
            log,
            "@ipc-extra-process lengths=1,127,256 transferred=3 returned=3",
        );
    }
}

fn load_ring(tx: u64, n: usize) -> u64 {
    let h = MsgInfo::new(LABEL, 7).encode_extended(n).unwrap_or(0);
    poke(tx, 0, h);
    for i in 1..8 {
        poke(tx, i, i as u64);
    }
    for i in 0..n {
        poke(tx, 8 + i, pattern(i));
    }
    h
}

fn submit(r: &mut Ring, op: u64, ud: u64, args: [u64; 6]) -> bool {
    r.push(&sqe(op, 0, ud, args)) && ok(r.enter(1, 0, 0))
}

fn read_message(r: &mut Ring, rx: u64, ud: u64, h: u64, n: usize) -> Option<u64> {
    let c = r.pop()?;
    if c.user_data != ud || c.status != 0 || c.flags & ring::BUFFER == 0 || c.values[1] >= 2 {
        return None;
    }
    let slot = c.values[1];
    let (meta, w, _, token) = buf_msg(rx, ring::MSG_BUF_MAX, slot);
    let at = rx + slot * ring::MSG_BUF_MAX + ring::MSG_BUF_BYTES;
    let valid = meta == h
        && c.values[0] == h
        && w == [1, 2, 3, 4, 5, 6, 7]
        && (0..n).all(|i| peek(at, i) == pattern(i));
    (ok(r.buf_return(0, 1 << slot)) && valid).then_some(token)
}

fn ring_exchange(t: &mut Checks, r: &mut Ring, ep: u64, tx: u64, rx: u64) -> bool {
    let mut good = true;
    let head = load_ring(tx, IPC_WORDS);
    // Получатель ещё не ждёт. В момент приёма в пользовательском
    // источнике уже другие заголовок и содержимое.
    let queued = submit(r, sys::IPC_CALL, 1, [ep, tx, 0, 0, 0, 0]) && r.pop().is_none();
    for i in 0..8 + IPC_WORDS {
        poke(tx, i, 0);
    }
    let armed = submit(r, sys::IPC_RECV, 2, [ep, 0, 0, 0, 0, 0]);
    let got = read_message(r, rx, 2, head, IPC_WORDS);
    let snapshot = queued && armed && got.is_some_and(|tok| tok != 0);
    t.check("кольцо — снимок расширенного вызова при подаче", snapshot);
    let Some(token) = got.filter(|&tok| tok != 0) else {
        return false;
    };
    let answer = load_ring(tx, 17);
    let done = submit(r, sys::IPC_REPLY, 3, [token, tx, 0, 0, 0, 0])
        && read_message(r, rx, 1, answer, 17) == Some(0)
        && next_is(r, 3, 0);
    t.check("кольцо — расширенный ответ по праву", done);
    good &= done;
    // Отказ не расходует буфер, следующее сообщение должно войти.
    let short = submit(r, sys::IPC_RECV, 4, [ep, 1, 0, 0, 0, 0]) && fill(IPC_WORDS);
    let nofit = ipc_extended(
        sys::IPC_TRY_SEND,
        ep,
        MsgInfo::new(LABEL, 0),
        [0; 7],
        IPC_WORDS,
    );
    let retry = short
        && nofit.status == Error::WouldBlock.status()
        && next_is(r, 4, Error::BufferTooSmall.status())
        && submit(r, sys::IPC_RECV, 5, [ep, 0, 0, 0, 0, 0])
        && ipc_extended(
            sys::IPC_TRY_SEND,
            ep,
            MsgInfo::new(LABEL, 7),
            [1, 2, 3, 4, 5, 6, 7],
            17,
        )
        .status
            == 0
        && read_message(r, rx, 5, answer, 17) == Some(0);
    t.check("UCB в кольцо — отказ малого буфера и повтор", retry);
    good &= retry;
    let sent = submit(r, sys::IPC_SEND, 6, [ep, tx, 0, 0, 0, 0]) && r.pop().is_none();
    if !sent {
        t.check("кольцо — отправитель ожидает поток", false);
        return false;
    }
    ucb::store(0, 0);
    let m = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    let taken = m.status == 0
        && m.label() == LABEL
        && m.extra_words() == 17
        && m.w == [1, 2, 3, 4, 5, 6, 7]
        && intact(17)
        && next_is(r, 6, 0);
    t.check("кольцо в UCB — пробуждение и данные", taken);
    good &= taken;
    // У самого края отображения заголовок доступен, но ни одного
    // дополнительного слова прочитать нельзя. Запрос не ставится в очередь.
    let tail = rx + vm::ALIGN - ring::MSG_BYTES;
    poke(
        tail,
        0,
        MsgInfo::new(LABEL, 0).encode_extended(1).unwrap_or(0),
    );
    let refused = submit(r, sys::IPC_SEND, 7, [ep, tail, 0, 0, 0, 0])
        && next_is(r, 7, Error::WouldFault.status());
    t.check(
        "кольцо — расширение вне отображения не ставится в очередь",
        refused,
    );
    if !refused {
        return false;
    }
    // Под ответ в группе 1 ровно 88 байт. При отказе право ответа
    // расходуется один раз, а буфер возвращается в группу.
    let mut small = true;
    for tag in [8, 9] {
        if !submit(r, sys::IPC_CALL, tag, [ep, tx, 1, 0, 0, 0]) || r.pop().is_some() {
            small = false;
            break;
        }
        let request = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
        let reply = ipc_extended(sys::IPC_REPLY, 0, MsgInfo::new(LABEL, 0), [0; 7], 1);
        small &= request.status == 0
            && request.extra_words() == 17
            && reply.status == 0
            && next_is(r, tag, Error::BufferTooSmall.status())
            && ipc(sys::IPC_REPLY, 0, LABEL, 0, [0; 7]).status == Error::BadState.status();
    }
    t.check(
        "кольцо — возврат малого буфера и одноразовое право ответа",
        small,
    );
    good &= small;
    let mut cleaned = true;
    for i in 10..226 {
        if !(submit(r, sys::IPC_SEND, i, [ep, tx, 0, 0, 0, 0])
            && r.pop().is_none()
            && ok(r.cancel(i))
            && next_is(r, i, Error::Cancelled.status()))
        {
            cleaned = false;
            break;
        }
    }
    t.check(
        "расширенные сообщения — возврат места при отмене 216 раз",
        cleaned,
    );
    good && cleaned
}

/// Адрес публикуется для проверки сохранности уже поставленного в очередь
/// сообщения при изменении исходной страницы другим потоком процесса.
static ADDRESS: AtomicU64 = AtomicU64::new(0);

extern "C" fn caller(ep: u64) -> ! {
    let bad = ipc_extended(sys::IPC_TRY_SEND, ep, MsgInfo::new(LABEL, 0), [0; 7], 1);
    if aid_sys::ucb_address() != 0
        || bad.status != Error::BadState.status()
        || !ucb::enable()
        || !fill(IPC_WORDS)
    {
        exit(71);
    }
    let va = aid_sys::ucb_address();
    ADDRESS.store(va, Ordering::Release);
    let response = ipc_extended(
        sys::IPC_CALL,
        ep,
        MsgInfo::new(LABEL, 7),
        [1, 2, 3, 4, 5, 6, 7],
        IPC_WORDS,
    );
    let good = response.status == 0
        && response.label() == LABEL
        && response.extra_words() == IPC_WORDS
        && response.w == [1, 2, 3, 4, 5, 6, 7]
        && intact(IPC_WORDS)
        && aid_sys::ucb_address() == va;
    exit(if good { 0 } else { 72 });
}

extern "C" fn retry_receiver(ep: u64) -> ! {
    let first = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    if first.status != Error::BufferTooSmall.status() || !ucb::enable() {
        exit(73);
    }
    let got = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    exit(
        if got.status == 0
            && got.extra_words() == IPC_WORDS
            && got.w == [1, 2, 3, 4, 5, 6, 7]
            && intact(IPC_WORDS)
        {
            0
        } else {
            74
        },
    );
}

extern "C" fn small_caller(ep: u64) -> ! {
    let got = ipc(sys::IPC_CALL, ep, LABEL, 0, [0; 7]);
    exit(
        if got.status == Error::BufferTooSmall.status() && aid_sys::ucb_address() == 0 {
            0
        } else {
            75
        },
    );
}

struct Workers {
    clock: u64,
    proc_h: u64,
    ctl: u64,
    core: u64,
}
impl Workers {
    fn start(&self, worker: extern "C" fn(u64) -> !, ep: u64) -> (u64, u64) {
        spawn_on(self.proc_h, self.ctl, 6, worker, ep, self.core)
    }
    fn finish(&self, pair: (u64, u64)) -> bool {
        let (th, sc) = pair;
        let clean = th != 0 && wait_dead(self.clock, &[th]) && thread_code(th) == 0;
        close(th);
        close(sc);
        clean
    }
    fn queued(&self, t: &mut Checks, ep: u64) -> bool {
        ADDRESS.store(0, Ordering::Relaxed);
        let pair = self.start(caller, ep);
        let waiting = pair.0 != 0 && wait_blocked(self.clock, pair.0);
        let va = ADDRESS.load(Ordering::Acquire);
        if !waiting || va == 0 || va == aid_sys::ucb_address() {
            t.check("UCB — клиент в очереди", false);
            self.finish(pair);
            return false;
        }
        // Клиент в IPC_CALL. Он больше не меняет эту память до ответа,
        // страница закреплена до завершения потока.
        let start = va + aid_abi::ucb::IPC_OFFSET as u64;
        poke(start, 0, 0);
        poke(start, IPC_WORDS - 1, 0);
        let got = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
        let snapshot = got.status == 0
            && got.label() == LABEL
            && got.w == [1, 2, 3, 4, 5, 6, 7]
            && got.extra_words() == IPC_WORDS
            && intact(IPC_WORDS);
        fill(IPC_WORDS);
        let reply = ipc_extended(
            sys::IPC_REPLY,
            0,
            MsgInfo::new(LABEL, 7),
            [1, 2, 3, 4, 5, 6, 7],
            IPC_WORDS,
        );
        let clean = self.finish(pair);
        let good = snapshot && reply.status == 0 && clean;
        t.check("UCB — снимок ожидающего отправителя и длинный ответ", good);
        good
    }
    fn missing(&self, t: &mut Checks, ep: u64) -> bool {
        let pair = self.start(small_caller, ep);
        if pair.0 == 0 || !wait_blocked(self.clock, pair.0) {
            self.finish(pair);
            t.check("UCB — малый клиент в очереди", false);
            return false;
        }
        let got = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
        let grant = new_handle(dup(self.clock, rights::READ | rights::TRANSFER));
        let reply = ipc_extended(
            sys::IPC_REPLY,
            0,
            MsgInfo {
                label: LABEL,
                words: 0,
                caps: 1,
            },
            [grant, 0, 0, 0, 0, 0, 0],
            1,
        );
        let keep = grant != 0 && inspect(grant)[1] == u64::from(obj::CLOCK);
        close(grant);
        let clean = self.finish(pair);
        let good = clean && keep && reply.status == 0 && got.status == 0;
        t.check("UCB — ответ без места оставляет право у сервера", good);
        good
    }
    fn ring(&self, t: &mut Checks, r: &mut Ring, ep: u64, tx: u64, rx: u64) -> bool {
        let h = load_ring(tx, IPC_WORDS);
        if !submit(r, sys::IPC_SEND, 240, [ep, tx, 0, 0, 0, 0]) || r.pop().is_some() {
            t.check("UCB — ожидающая заявка отправки", false);
            return false;
        }
        let retry = self.finish(self.start(retry_receiver, ep)) && next_is(r, 240, 0);
        t.check("UCB — повтор приёма заявки после выделения страницы", retry);
        if !retry {
            return false;
        }
        if !submit(r, sys::IPC_RECV, 241, [ep, 0, 0, 0, 0, 0]) {
            t.check("UCB — ожидание вызова на кольце", false);
            return false;
        }
        let pair = self.start(caller, ep);
        let arrived = ok(r.enter(0, 1, 2_000_000_000));
        let reply = if let Some(token) = read_message(r, rx, 241, h, IPC_WORDS) {
            token != 0
                && submit(r, sys::IPC_REPLY, 242, [token, tx, 0, 0, 0, 0])
                && next_is(r, 242, 0)
        } else {
            false
        };
        let clean = self.finish(pair);
        let good = arrived && reply && clean;
        t.check("UCB — обращение к серверу в кольце и ответ в поток", good);
        good
    }
}

pub(super) fn test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, ctl_h: u64, core: u64) {
    let base = vm::MAP_BASE + (17 << 30);
    let rx = base + 2 * vm::ALIGN;
    let tx = rx + 16 * 1024;
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 8) else {
        t.check("кольцо для UCB", false);
        return;
    };
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let buf = new_handle(memobj(vm::ALIGN));
    let mapped = ok(aspace_map(
        proc_h,
        buf,
        rx,
        0,
        vm::ALIGN,
        vm::PROT_READ | vm::PROT_WRITE,
    ));
    let ready = mapped
        && ep != 0
        && ok(r.buffers(0, rx, ring::MSG_BUF_MAX, 2))
        && ok(r.buffers(1, rx + 8192, ring::MSG_BUF_BYTES, 1));
    t.check("расширенный IPC — кольцо и группы", ready);
    let workers = Workers {
        clock,
        proc_h,
        ctl: ctl_h,
        core,
    };
    let done = ready
        && ring_exchange(t, &mut r, ep, tx, rx)
        && workers.queued(t, ep)
        && workers.missing(t, ep)
        && workers.ring(t, &mut r, ep, tx, rx);
    t.check("IPC — длинные сообщения доставлены и сняты", done);
    ring_drop(proc_h, base, 8, rh, mo);
    if mapped {
        aspace_unmap(proc_h, rx, vm::ALIGN);
    }
    close(buf);
    close(ep);
    if done {
        write(
            log,
            "@ipc-extra words=256 ring=ok cancelled=216 retry=ok snapshot=ok",
        );
    }
}
