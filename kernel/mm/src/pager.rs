// SPDX-License-Identifier: Apache-2.0
//! Состояние запроса страниц. В листе PageTree под запрос зарезервированы
//! три младших бита, отличных от GONE и DYING. Очередь хранит границы
//! обхода, записи отдельных страниц уже оплачены при создании объекта.
//! Никаких выделений при отказе страницы.

/// Есть работа. Без кадра — чтение, с кадром — запись на диск.
pub const PENDING: u64 = 4;
/// Первое обращение к отсутствующей странице было записью.
pub const FOR_WRITE: u64 = 8;
/// Пейджер завершил запрос чтения ошибкой.
pub const FAILED: u64 = 16;
pub const FLAGS: u64 = PENDING | FOR_WRITE | FAILED;
pub const MAX_PAGES: u64 = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Job {
    pub start: u64,
    pub pages: u64,
    pub ticket: u32,
    pub dirty: bool,
    pub write: bool,
    pub ahead: u8,
}

impl Job {
    /// Чтение требует весь запрошенный диапазон. Дополнительные кадры
    /// передаются только подряд до ближайшей занятой страницы.
    pub fn accepts(self, ticket: u64, first: u64, pages: u64, supply: bool) -> bool {
        u64::from(self.ticket) == ticket
            && self.start == first
            && if supply {
                !self.dirty && pages >= self.pages && pages <= self.pages + u64::from(self.ahead)
            } else {
                pages == self.pages
            }
    }
}

#[derive(Clone, Copy, Default)]
struct Span {
    start: u64,
    end: u64,
}

impl Span {
    fn empty(&self) -> bool {
        self.start == self.end
    }
    fn add(&mut self, i: u64) {
        if self.empty() {
            self.start = i;
            self.end = i + 1;
        } else {
            self.start = self.start.min(i);
            self.end = self.end.max(i + 1);
        }
    }
}

#[derive(Default)]
pub struct Queue {
    scan: Span,
    // Новые обращения участвуют в следующем проходе. Циклическая
    // перезапись первой страницы не вытеснит чтение последней.
    added: Span,
    last: u32,
    issued: Option<Job>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Poll {
    Empty,
    Busy,
    More,
    Exhausted,
    Request(Job),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Wait,
    Map(u64),
    Error,
}

impl Queue {
    pub fn issued(&self) -> Option<Job> {
        self.issued
    }

    /// Обработать доступ к записи только Paged. Переход к PENDING
    /// совершается под той же блокировкой, что и постановка в ожидание.
    pub fn access(&mut self, i: u64, entry: &mut u64, write: bool) -> Fault {
        if *entry & FAILED != 0 {
            return Fault::Error;
        }
        let pa = *entry & !FLAGS;
        if (pa == 0 || write) && *entry & PENDING == 0 {
            self.retry(i, entry);
            if pa == 0 && write {
                *entry |= FOR_WRITE;
            }
        }
        if pa == 0 { Fault::Wait } else { Fault::Map(pa) }
    }

    pub fn retry(&mut self, i: u64, entry: &mut u64) {
        if *entry & PENDING == 0 {
            *entry |= PENDING;
            self.added.add(i);
        }
    }

    pub fn ready(&self) -> bool {
        self.issued.is_none() && !(self.scan.empty() && self.added.empty())
    }

    /// Обход ограничен на одно взятие блокировки. После упреждающей
    /// поставки в очереди могут быть позиции с уже готовыми кадрами.
    pub fn poll(&mut self, total: u64, mut get: impl FnMut(u64) -> u64) -> Poll {
        if self.issued.is_some() {
            return Poll::Busy;
        }
        for _ in 0..64 {
            if self.scan.empty() {
                if self.added.empty() {
                    return Poll::Empty;
                }
                self.scan = core::mem::take(&mut self.added);
            }
            let start = self.scan.start;
            let e = get(start);
            if e & PENDING == 0 {
                self.scan.start += 1;
                continue;
            }
            let Some(ticket) = self.last.checked_add(1) else {
                return Poll::Exhausted;
            };
            let dirty = e & !FLAGS != 0;
            let write = e & FOR_WRITE != 0;
            let mut end = start + 1;
            let limit = (start + MAX_PAGES).min(total);
            while end < limit.min(self.scan.end) {
                let v = get(end);
                if v & PENDING == 0 || (v & !FLAGS != 0) != dirty || (v & FOR_WRITE != 0) != write {
                    break;
                }
                end += 1;
            }
            let mut ahead = 0u8;
            if !dirty {
                while end + u64::from(ahead) < limit && get(end + u64::from(ahead)) == 0 {
                    ahead += 1;
                }
            }
            self.scan.start = end;
            let job = Job {
                start,
                pages: end - start,
                ticket,
                dirty,
                write,
                ahead,
            };
            self.issued = Some(job);
            self.last = ticket;
            return Poll::Request(job);
        }
        Poll::More
    }

    /// Снимаем отметку выдачи, но не отметки новых записей в листах.
    pub fn finish(&mut self) {
        self.issued = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FRAME: u64 = 0x1234_5678_9000;

    fn take(q: &mut Queue, entries: &[u64]) -> Job {
        loop {
            match q.poll(entries.len() as u64, |i| entries[i as usize]) {
                Poll::More => {}
                Poll::Request(job) => return job,
                other => panic!("нет следующего запроса {other:?}"),
            }
        }
    }

    #[test]
    fn one_request_for_waiters_and_bounded_prefetch() {
        let mut pages = [0; 257];
        let mut q = Queue::default();
        for index in [2, 1, 200, 1, 2, 200] {
            assert_eq!(
                q.access(index, &mut pages[index as usize], true),
                Fault::Wait
            );
        }
        pages[7] = FRAME;
        let j = take(&mut q, &pages);
        assert!(j.write && !j.dirty);
        assert_eq!((j.start, j.pages, j.ahead), (1, 2, 4));
        assert_eq!(q.poll(0, |_| unreachable!()), Poll::Busy);
        for n in 0..=17 {
            assert_eq!(j.accepts(1, 1, n, true), (2..=6).contains(&n));
        }
        assert!(!j.accepts(0x1_0000_0001, 1, 2, true));
        assert!(!j.accepts(1, 1, 3, false));
        // Пока пейджер готовил ответ, пришёл ещё один запрос на страницу
        // из подсказки. Через него не перескочили, а закрыли поставкой.
        q.access(4, &mut pages[4], false);
        pages[1..7].fill(FRAME);
        q.finish();
        let k = take(&mut q, &pages);
        assert_eq!((k.start, k.pages, k.ahead), (200, 1, 15));
        assert!(!k.accepts(1, 200, 1, true));
        pages[200] = FAILED;
        q.finish();
        assert_eq!(q.access(200, &mut pages[200], false), Fault::Error);
        assert_eq!(q.poll(257, |i| pages[i as usize]), Poll::Empty);
    }

    #[test]
    fn redirty_is_not_lost_and_cannot_starve_other_pages() {
        let mut q = Queue::default();
        let mut pages = [FRAME; 32];
        assert_eq!(q.access(0, &mut pages[0], false), Fault::Map(FRAME));
        assert!(!q.ready());
        for i in [0, 1, 31] {
            assert_eq!(q.access(i, &mut pages[i as usize], true), Fault::Map(FRAME));
        }
        let j = take(&mut q, &pages);
        assert!(j.dirty && !j.write && !j.accepts(1, 0, 2, true));
        assert_eq!((j.start, j.pages, j.ahead), (0, 2, 0));
        pages[..2].fill(FRAME);
        q.access(0, &mut pages[0], true);
        q.finish();
        assert!(q.ready());
        let next = take(&mut q, &pages);
        assert_eq!(next.start, 31);
        pages[31] = FRAME;
        q.retry(31, &mut pages[31]);
        q.finish();
        let again = take(&mut q, &pages);
        assert_eq!((again.start, again.pages), (0, 1));
        assert!(!again.accepts(1, 0, 1, false));
        pages[0] = FRAME;
        q.finish();
        assert_eq!(take(&mut q, &pages).start, 31);
    }

    #[test]
    fn last_page_limits_hint_and_tickets_do_not_wrap() {
        let mut q = Queue {
            last: u32::MAX - 1,
            ..Queue::default()
        };
        let mut pages = [0; 2];
        q.access(1, &mut pages[1], false);
        assert_eq!(take(&mut q, &pages).ahead, 0);
        pages[1] = FRAME;
        q.finish();
        q.access(0, &mut pages[0], false);
        assert_eq!(q.poll(2, |i| pages[i as usize]), Poll::Exhausted);
    }
}
