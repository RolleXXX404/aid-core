// SPDX-License-Identifier: Apache-2.0
//! Проверки отдельного сервиса разделов. Прямой канал драйвера переходит
//! к block. У каждого клиента свой канал с прежним протоколом blk v0.

use super::{
    BLK_VA, BLK_VA2, BLK_WAIT_NS, BLK_WINDOW, CHILD_LIMIT, Checks, Error, blk, blk_call,
    blk_collect, blk_done, blk_failed, blk_reply, blk_rq, blk_send, call1, ch_write, close, dup,
    fill, holds, new_handle, now, ok, process_code, rights, sleep_ns, spawn_with, sys, syscall,
    write,
};
use aid_abi::volume::{self, Open, Route};

/// Сервис получает все каналы от init. Сам создаёт только один порт.
const QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
const WIDTH: usize = blk::SECTOR as usize;
const FIRST: Open = Open {
    tag: 25,
    cpu: 0,
    start: blk::TEST_PARTITION,
    sectors: 128,
    read_only: false,
};

struct Channel {
    end: u64,
    port: u64,
}

impl Drop for Channel {
    fn drop(&mut self) {
        close(self.end);
        close(self.port);
    }
}

impl Channel {
    fn new() -> Result<(Self, u64), Error> {
        let [st, end, peer, _] = call1(sys::CHANNEL_CREATE, 0);
        if st != 0 {
            return Err(Error::NoResources);
        }
        let port = new_handle(call1(sys::PORT_CREATE, 0));
        let c = Self { end, port };
        if port == 0 || !ok(syscall(sys::PORT_BIND, [port, end, 1, 0])) {
            close(peer);
            return Err(Error::NoResources);
        }
        Ok((c, peer))
    }

    fn reply(&self) -> Option<blk::Reply> {
        blk_reply(self.port, self.end)
    }

    fn open(&self, o: Open) -> Result<Self, Error> {
        let (c, peer) = Self::new()?;
        if !ok(ch_write(self.end, &o.to_bytes(), &[peer as u32])) {
            close(peer);
            return Err(Error::PeerClosed);
        }
        let r = self
            .reply()
            .filter(|r| r.tag == o.tag)
            .ok_or(Error::BadState)?;
        if let Some(e) = Error::from_status(i64::from(r.status)) {
            return Err(e);
        }
        if r.status != 0 || r.a != o.sectors {
            return Err(Error::Internal);
        }
        Ok(c)
    }

    fn call(&self, op: u32, sector: u64, count: u32, offset: u64) -> Option<blk::Reply> {
        blk_call(
            self.port,
            self.end,
            blk_rq(op, 15, sector, count, offset),
            &[],
        )
    }

    fn attach(&self, window: u64, full: u32) -> bool {
        let gift = new_handle(dup(window, full));
        let q = blk_rq(blk::ATTACH, 70, 0, 0, BLK_WINDOW);
        if !blk_send(self.end, q, &[gift as u32]) {
            close(gift);
            return false;
        }
        blk_done(self.reply().filter(|r| r.tag == q.tag))
    }
}

fn requests(t: &mut Checks, clock: u64, admin: &Channel, windows: [u64; 2], online: u64) -> bool {
    let full = rights::MAP | rights::READ | rights::WRITE | rights::INSPECT | rights::TRANSFER;
    let [first, second] = windows;
    let read_only = Open {
        tag: 26,
        cpu: u16::from(online > 1),
        start: blk::WRITE_SECTOR,
        sectors: u64::from(blk::WRITE_COUNT),
        read_only: true,
    };
    t.check(
        "block отклоняет нулевую длину и выход за диск",
        matches!(
            admin.open(Open {
                sectors: 0,
                ..FIRST
            }),
            Err(Error::InvalidArgs)
        ) && matches!(
            admin.open(Open {
                start: u64::MAX,
                ..FIRST
            }),
            Err(Error::OutOfRange)
        ),
    );
    let (Ok(a), Ok(b)) = (admin.open(FIRST), admin.open(read_only)) else {
        return false;
    };
    t.check(
        "block удерживает диапазон занятого раздела",
        matches!(
            admin.open(Open {
                start: FIRST.start - 1,
                ..FIRST
            }),
            Err(Error::Busy)
        ),
    );
    t.check(
        "INFO сообщает размер и права каждого раздела",
        a.call(blk::INFO, 0, 0, 0)
            .is_some_and(|r| r.status == 0 && r.a == FIRST.sectors && r.b >> 32 == blk::F_FLUSH)
            && b.call(blk::INFO, 0, 0, 0).is_some_and(|r| {
                r.status == 0 && r.a == read_only.sectors && r.b >> 32 == (blk::F_FLUSH | blk::F_RO)
            }),
    );
    let raw = Route {
        slot: 1,
        request: blk_rq(blk::INFO, 88, 0, 0, 0),
    }
    .to_bytes()
    .unwrap();
    t.check(
        "клиент не может выбрать чужое окно или снять его",
        ok(ch_write(a.end, &raw, &[]))
            && blk_failed(a.reply(), Error::InvalidArgs)
            && blk_failed(a.call(volume::DETACH, 0, 0, 0), Error::NotSupported),
    );
    t.check(
        "раздел не наследует окно прямого канала драйвера",
        blk_failed(a.call(blk::READ, 0, 1, 0), Error::BadState),
    );
    let attached = a.attach(first, full) && b.attach(second, full);
    t.check(
        "block передал два разных окна без права DUPLICATE",
        attached,
    );
    if !attached {
        return false;
    }
    t.check(
        "проверка границ раздела, окна и запрета записи",
        blk_failed(
            a.call(blk::READ, FIRST.sectors - 1, 2, 0),
            Error::OutOfRange,
        ) && blk_failed(b.call(blk::READ, u64::MAX, 1, 0), Error::OutOfRange)
            && blk_failed(b.call(blk::READ, 0, 1, BLK_WINDOW - 1), Error::OutOfRange)
            && blk_failed(b.call(blk::WRITE, 0, 1, 0), Error::AccessDenied),
    );
    fill(BLK_VA, WIDTH, |i| blk::pattern(blk::SERVICE_SEED, i));
    let relative = blk::TEST_RELATIVE;
    let flushed = blk_send(a.end, blk_rq(blk::WRITE, 1, relative, 1, 0), &[])
        && blk_send(a.end, blk_rq(blk::FLUSH, 2, 0, 0, 0), &[])
        && a.reply().is_some_and(|r| r.tag == 1 && r.status == 0)
        && a.reply().is_some_and(|r| r.tag == 2 && r.status == 0);
    t.check("через раздел WRITE предшествует ответу FLUSH", flushed);
    if !flushed {
        return false;
    }
    let n = blk::MAX_INFLIGHT as u32;
    fill(BLK_VA, n as usize * WIDTH, |_| 0);
    fill(BLK_VA2, n as usize * WIDTH, |_| 0);
    let sent = (0..n).all(|i| {
        let off = u64::from(i) * blk::SECTOR;
        let lba = u64::from(i) % read_only.sectors;
        blk_send(a.end, blk_rq(blk::READ, 100 + i, relative, 1, off), &[])
            && blk_send(b.end, blk_rq(blk::READ, 100 + i, lba, 1, off), &[])
    });
    let all = (1 << n) - 1;
    let collected = sent
        && blk_collect(b.port, b.end, 100, n) == all
        && blk_collect(a.port, a.end, 100, n) == all
        && holds(BLK_VA, WIDTH * n as usize, |i| {
            blk::pattern(blk::SERVICE_SEED, i % WIDTH)
        })
        && holds(BLK_VA2, WIDTH * n as usize, |i| {
            blk::pattern(blk::WRITE_SEED, i % (blk::WRITE_COUNT as usize * WIDTH))
        });
    t.check(
        "два раза по 16 одинаковых меток, ответы и данные в своих окнах",
        collected,
    );
    if !collected {
        return false;
    }

    // Повторное открытие того же диапазона. Не меняем источник старой
    // записи до завершения барьера. Другой раздел продолжает работать.
    let old = blk::MAX_BYTES;
    let sector = relative + 10;
    fill(BLK_VA + old, WIDTH, |_| 0xa5);
    let submitted = blk_send(a.end, blk_rq(blk::WRITE, 77, sector, 1, old), &[]);
    drop(a);
    let start = now(clock);
    let next = loop {
        match admin.open(FIRST) {
            Ok(c) => break c,
            Err(Error::Busy) if now(clock).saturating_sub(start) < BLK_WAIT_NS => {
                sleep_ns(clock, 1_000_000)
            }
            _ => return false,
        }
    };
    let fenced = submitted
        && blk_failed(next.call(blk::READ, sector, 1, 0), Error::BadState)
        && next.attach(first, full)
        && blk_done(next.call(blk::WRITE, sector, 1, 0))
        && blk_done(next.call(blk::FLUSH, 0, 0, 0))
        && blk_done(next.call(blk::READ, sector, 1, old))
        && holds(BLK_VA + old, WIDTH, |i| blk::pattern(blk::SERVICE_SEED, i))
        && blk_done(b.call(blk::READ, 0, 1, 0))
        && holds(BLK_VA2, WIDTH, |i| blk::pattern(blk::WRITE_SEED, i));
    t.check(
        "забор при повторной выдаче раздела, второе окно осталось рабочим",
        fenced,
    );
    fenced
}

fn media_test() -> Option<bool> {
    match super::arg_value("aid.media_test", &mut [0; 1024]) {
        Some("fat32") => Some(false),
        Some("exfat") => Some(true),
        _ => None,
    }
}

pub(super) fn test_sectors() -> u64 {
    if media_test().is_some() {
        return blk::TEST_SECTORS + blk::FAT_SECTORS + 2 * blk::MEDIA_GUARD;
    }
    if super::arg_value("aid.fat_test", &mut [0; 1024]) == Some("1") {
        blk::TEST_SECTORS + blk::FAT_SECTORS
    } else {
        blk::TEST_SECTORS
    }
}

/// Поглощает клиентский канал запущенного vblk даже при отказе запуска сервиса.
pub(super) fn test(
    t: &mut Checks,
    (log, clock, pkg, owner): (u64, u64, u64, u64),
    driver: u64,
    windows: [u64; 2],
    online: u64,
) {
    let Ok((admin, other)) = Channel::new() else {
        close(driver);
        t.check("канал сервиса разделов создан", false);
        return;
    };
    let lg = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let r = spawn_with(
        pkg,
        "block",
        &[lg as u32, other as u32],
        0,
        0,
        CHILD_LIMIT,
        &QUOTA,
    );
    if !ok(r) {
        for h in [driver, other, lg] {
            close(h);
        }
        t.check("процесс block запущен", false);
        return;
    }
    let sent = ok(ch_write(admin.end, b"vblk", &[driver as u32]));
    if !sent {
        close(driver);
    }
    let ready = sent
        && admin
            .reply()
            .is_some_and(|r| r.status == 0 && r.a == test_sectors() && r.tag == 0);
    t.check("block получил геометрию устройства через канал vblk", ready);
    let passed = ready && requests(t, clock, &admin, windows, online);
    t.check("сервис разделов выполнил запросы двух клиентов", passed);
    if passed && media_test().is_none() && test_sectors() > blk::TEST_SECTORS {
        let boot = Open {
            tag: 90,
            cpu: 0,
            start: blk::TEST_SECTORS,
            sectors: blk::FAT_SECTORS,
            read_only: true,
        };
        let read = admin
            .open(boot)
            .is_ok_and(|c| super::files::fat(t, log, clock, pkg, c.end));
        t.check("файловый сервис прочитал раздел FAT32 через block", read);
    }
    if passed && let Some(extended) = media_test() {
        let mut complete = true;
        for read_only in [false, true] {
            let part = Open {
                tag: 91 + u32::from(read_only),
                cpu: 0,
                start: blk::TEST_SECTORS + blk::MEDIA_GUARD,
                sectors: blk::FAT_SECTORS,
                read_only,
            };
            let t0 = now(clock);
            let session = loop {
                match admin.open(part) {
                    Ok(c) => break Some(c),
                    Err(Error::Busy) if now(clock).saturating_sub(t0) < BLK_WAIT_NS => {
                        sleep_ns(clock, 1_000_000)
                    }
                    _ => break None,
                }
            };
            let ok = session.is_some_and(|c| {
                super::files::media((log, clock, pkg, owner), c.end, extended, read_only, online)
            });
            t.check(
                if read_only {
                    "раздел: чтение после перезапуска, от записи защищён"
                } else {
                    "раздел: создание, фрагментация, переименование, удаление и SYNC"
                },
                ok,
            );
            if !ok {
                complete = false;
                break;
            }
        }
        if complete {
            write(
                log,
                if extended {
                    "@media format=exfat bytes=4613 remount=1"
                } else {
                    "@media format=fat32 bytes=4613 remount=1"
                },
            );
        }
    }
    drop(admin);
    let ended = process_code(clock, r[1], r[2]) == Some(0);
    close(r[1]);
    close(r[2]);
    t.check("block снял окна и завершился за администратором", ended);
    if passed && ended {
        write(
            log,
            "block проверен на двух разделах с разными правами и повторной выдачей",
        );
    }
}
