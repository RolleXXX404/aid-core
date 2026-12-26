// SPDX-License-Identifier: Apache-2.0
//! Э5. Ввод — HMP sendkey в виртуальную клавиатуру. Условие следующего
//! шага — пиксели ramfb из screendump. Порт не участвует в распознавании.

use crate::qemu::Screens;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

const W: usize = 8;
const H: usize = 16;
const PROMPT: &[u8] = b"(qemu) ";

/// QEMU пишет P6 без комментариев. Размеры берём из события fb ядра.
/// Разбираем только кадр целиком, не доверяем длинам в файле.
struct Frame<'a> {
    width: usize,
    height: usize,
    rgb: &'a [[u8; 3]],
}

impl<'a> Frame<'a> {
    fn parse(data: &'a [u8], w: usize, h: usize) -> Option<Self> {
        if !(W..=4096).contains(&w) || !(H..=2160).contains(&h) {
            return None;
        }
        let header = format!("P6\n{w} {h}\n255\n");
        let body = data.strip_prefix(header.as_bytes())?;
        if body.len() != w * h * 3 {
            return None;
        }
        Some(Self {
            width: w,
            height: h,
            rgb: body.as_chunks::<3>().0,
        })
    }

    fn pixel(&self, x: usize, y: usize) -> [u8; 3] {
        self.rgb[y * self.width + x]
    }

    /// У искомых глифов верхний левый пиксель пуст. Цвет текста
    /// произволен, рисунок всех 128 точек каждой буквы должен совпасть.
    fn letter(&self, col: usize, row: usize, ch: char) -> bool {
        let (x, y) = (col * W, row * H);
        let bg = self.pixel(x, y);
        for (dy, &bits) in aid_fbcon::glyph(ch).iter().enumerate() {
            for dx in 0..W {
                if (self.pixel(x + dx, y + dy) != bg) != (bits & (0x80 >> dx) != 0) {
                    return false;
                }
            }
        }
        true
    }

    /// Число строк с таким началом. Сравнение от первого столбца
    /// отличает результат echo от набранной команды после приглашения.
    fn lines(&self, s: &str) -> usize {
        if s.chars().count() > self.width / W {
            return 0;
        }
        (0..self.height / H)
            .filter(|&y| s.chars().enumerate().all(|(x, c)| self.letter(x, y, c)))
            .count()
    }

    fn panel(&self, journal: bool) -> bool {
        let rows = (self.height / H).min(67);
        let x = if journal { 22 } else { 5 };
        if self.width / W < 42 || rows < 3 {
            return false;
        }
        let label = if journal {
            " Alt+F2 Журнал"
        } else {
            " Alt+F1 Оболочка"
        };
        self.pixel(x * W, (rows - 1) * H) == [119, 221, 202]
            && label
                .chars()
                .enumerate()
                .all(|(i, c)| self.letter(x + i, rows - 1, c))
    }
}

struct Monitor<'a> {
    socket: UnixStream,
    dir: &'a Path,
    size: (usize, usize),
    deadline: Instant,
}

impl Monitor<'_> {
    /// Следующее приглашение приходит уже после закрытия файла снимка.
    fn prompt(&mut self) -> Result<Vec<u8>, String> {
        let mut data = Vec::new();
        let mut block = [0; 1024];
        while data.len() < 65536 && Instant::now() < self.deadline {
            let n = self
                .socket
                .read(&mut block)
                .map_err(|e| format!("монитор QEMU не ответил ({e})"))?;
            if n == 0 {
                break;
            }
            data.extend_from_slice(&block[..n]);
            if data.ends_with(PROMPT) {
                return Ok(data);
            }
        }
        Err("не дождались приглашения монитора QEMU".into())
    }

    fn send(&mut self, line: &str) -> Result<(), String> {
        writeln!(self.socket, "{line}").map_err(|e| format!("монитор QEMU недоступен ({e})"))
    }

    /// Очередь 1 сама возвращает дескрипторы. Сверяем счётчики
    /// эмулятора независимо от состояния клавиш внутри драйвера.
    fn statusq(&mut self, expected: u16) -> Result<(), String> {
        let until = self.deadline.min(Instant::now() + Duration::from_secs(5));
        loop {
            self.send("info virtio-queue-status /machine/peripheral/aid-kbd 1")?;
            let response = self.prompt()?;
            if statusq_complete(&response, expected) {
                std::fs::write(self.dir.join(format!("statusq-{expected}.txt")), response)
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
            if Instant::now() >= until {
                let text = String::from_utf8_lossy(&response);
                let summary = text
                    .lines()
                    .filter(|l| l.contains("idx:") || l.contains("inuse:"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "statusq не завершила {expected} команд ({summary})"
                ));
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    fn keys(&mut self, keys: &str) -> Result<(), String> {
        for key in keys.split_ascii_whitespace() {
            self.send(&format!("sendkey {key} 25"))?;
            self.prompt()?;
            std::thread::sleep(Duration::from_millis(55));
        }
        Ok(())
    }

    fn expect(&mut self, name: &str, accept: impl Fn(&Frame<'_>) -> bool) -> Result<(), String> {
        let path = self.dir.join(format!("{name}.ppm"));
        let file = path
            .to_str()
            .filter(|s| !s.contains(['\n', '\r', '"', '\\']))
            .ok_or("недопустимый путь к снимку")?;
        let limit = self.deadline.min(Instant::now() + Duration::from_secs(15));
        let (w, h) = self.size;
        while Instant::now() < limit {
            self.send(&format!("screendump \"{file}\""))?;
            self.prompt()?;
            let data =
                std::fs::read(&path).map_err(|e| format!("снимок {name} не прочитан ({e})"))?;
            let frame = Frame::parse(&data, w, h)
                .ok_or_else(|| format!("неверный PPM {name}, ожидался кадр {w}×{h}"))?;
            if accept(&frame) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        Err(format!(
            "не совпал экран на шаге {name}, последний снимок в {}",
            path.display()
        ))
    }
}

fn statusq_complete(response: &[u8], expected: u16) -> bool {
    let text = String::from_utf8_lossy(response);
    let field = |k: &str| {
        let mut values = text.lines().filter_map(|s| s.trim().strip_prefix(k));
        let first = values.next()?.trim().parse::<u16>().ok()?;
        values.next().is_none().then_some(first)
    };
    field("queue_index:") == Some(1)
        && field("inuse:") == Some(0)
        && field("used_idx:") == Some(expected)
        && field("last_avail_idx:") == Some(expected)
}

pub const SCREEN: &str = " name=fbterm caps=";
pub const PANIC: &str = "@aid:panic ";

pub fn exercise(
    s: Screens,
    size: Option<(usize, usize)>,
    deadline: Instant,
    keyboard: crate::qemu::Keyboard,
) -> Result<(), String> {
    let socket = UnixStream::connect(&s.socket).map_err(|e| e.to_string())?;
    let timeout = Some(Duration::from_secs(3));
    socket
        .set_read_timeout(timeout)
        .and_then(|()| socket.set_write_timeout(timeout))
        .map_err(|e| e.to_string())?;
    let mut m = Monitor {
        socket,
        dir: &s.dir,
        size: size.ok_or("нет размеров GOP")?,
        deadline,
    };
    m.prompt()?;
    if s.trigger == PANIC {
        return m.expect("panic", |f| {
            let Some(area) = aid_fbcon::Screen::new(f.width as u32, f.height as u32) else {
                return false;
            };
            // Даже под последней строкой отчёта не должно остаться
            // цветного фона или текста fbterm.
            f.lines("!!! ПАНИКА ядра") == 1
                && f.lines("@aid:") == 0
                && f.rgb
                    .chunks_exact(f.width)
                    .take(area.rows as usize * H)
                    .all(|row| {
                        row[..area.cols as usize * W]
                            .iter()
                            .all(|&[r, g, b]| r == g && g == b)
                    })
        });
    }
    m.expect("shell", |f| {
        f.panel(false) && f.lines("aid>") == 1 && f.lines("оболочка AID") == 1
    })?;
    m.keys("e c h o spc ctrl-spc g h b d t n ret")?;
    m.expect("ru", |f| f.lines("привет") == 1 && f.lines("aid>") == 2)?;
    m.keys("ctrl-spc e c h o spc a alt-f2")?;
    m.expect("log", |f| {
        f.panel(true)
            && f.lines("aid>") == 0
            && f.lines("@aid:") == 0
            && f.lines("[supervisor] supervisor: экран") == 1
    })?;
    // Набранное на странице журнала не должно изменить скрытую команду.
    m.keys("x alt-f1 b ret")?;
    m.expect("restore", |f| {
        f.panel(false)
            && f.lines("привет") == 1
            && f.lines("ab") == 1
            && f.lines("axb") == 0
            && f.lines("один") == 0
            && f.lines("два") == 0
    })?;
    if keyboard == crate::qemu::Keyboard::Virtio {
        m.statusq(3)?;
        m.keys("e c h o spc caps_lock")?;
        m.statusq(4)?;
        m.keys("l caps_lock")?;
        m.statusq(5)?;
        m.keys("e d num_lock")?;
        m.statusq(6)?;
        m.keys("kp_1 num_lock")?;
        m.statusq(7)?;
        m.keys("scroll_lock")?;
        m.statusq(8)?;
        m.keys("scroll_lock ret")?;
        m.statusq(9)?;
        m.expect("leds", |f| f.lines("Led1") == 1)?;
    }
    if keyboard == crate::qemu::Keyboard::Usb {
        // Более 256 отчётов (нажать и отпустить). И кольцо Interrupt IN
        // с Link TRB, и кольцо событий должны успеть сменить фазу.
        for (pair, end, name) in [("ab", 'x', "ring1"), ("cd", 'y', "ring2")] {
            let line = format!("{}{end}", pair.repeat(32));
            m.keys("e c h o spc")?;
            let keys = line
                .chars()
                .map(|ch| ch.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            m.keys(&keys)?;
            m.keys("ret")?;
            m.expect(name, |f| f.lines(&line) == 1)?;
        }
    }
    m.keys("r u n spc h o g spc k e y s spc m a r k s ret")?;
    m.expect("keys", |f| {
        f.lines("hog: клавиши") == 1 && f.lines("й ё é ấ") == 1
    })?;
    m.keys("shift-up")?;
    m.expect("shift", |f| f.lines("KEY UP mods=1") == 1)?;
    m.keys("ctrl-c")?;
    m.expect("interrupt", |f| f.lines("hog: код 130") == 1)?;
    if keyboard == crate::qemu::Keyboard::Virtio {
        m.keys("caps_lock")?;
        m.statusq(10)?;
    }
    m.keys("z ctrl-alt-esc")?;
    m.expect("sak", |f| f.lines("оболочка AID") == 2 && f.panel(false))?;
    if keyboard == crate::qemu::Keyboard::Virtio {
        m.statusq(11)?;
    }
    if keyboard == crate::qemu::Keyboard::Usb {
        // Второй порт уже занят к моменту отключения первого. Перезапуск
        // пары не зависит от того, успел ли хост за паузу супервизора.
        m.keys("e c h o spc u s b")?;
        m.expect("before-unplug", |f| {
            f.lines("aid> echo usb") == 1 && f.lines("оболочка AID") == 2
        })?;
        m.send("device_add usb-kbd,bus=xhci.0,port=2,id=nextkbd")?;
        m.prompt()?;
        m.send("device_del bootkbd")?;
        m.prompt()?;
        // На новом экране нет прежнего вывода. Незаконченная строка
        // принадлежит tty и должна вернуться без повторного набора.
        m.expect("replug", |f| {
            f.panel(false)
                && f.lines("оболочка AID") == 0
                && f.lines("aid>") == 1
                && f.lines("aid> echo usb") == 1
        })?;
        m.keys("p l u g ret")?;
        m.expect("continued", |f| {
            f.lines("usbplug") == 1 && f.lines("aid>") == 2
        })?;
    }
    m.keys("p o w e r o f f")?;
    // После SAK заголовок новой оболочки мог появиться до её
    // приглашения. Проверяем и саму команду, и приём последней
    // клавиши монитором, прежде чем закрыть сокет HMP.
    m.expect("poweroff", |f| f.panel(false) && f.lines("aid> poweroff") == 1)?;
    m.send("sendkey ret 25")?;
    m.prompt().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_needs_matching_indices_in_the_correct_queue() {
        let ok = "  queue_index:    1\r\n  used_idx: 11\r\n  shadow_avail_idx: 0\r\n  last_avail_idx: 11\r\n  inuse: 0\r\n";
        assert!(statusq_complete(ok.as_bytes(), 11));
        for bad in [
            ok.repeat(2),
            ok.replace("index:    1", "index:    0"),
            ok.replace("inuse: 0", "inuse: 1"),
            ok.replace("used_idx: 11", "used_idx: 9"),
            ok.replace("last_avail_idx: 11", "last_avail_idx: 10"),
        ] {
            assert!(!statusq_complete(bad.as_bytes(), 11));
        }
        aid_mutfuzz::run(
            "virtio-input-monitor",
            &[ok.as_bytes().to_vec()],
            1000,
            aid_mutfuzz::as_is,
            |v| {
                let _ = statusq_complete(v, 11);
            },
        );
    }

    #[test]
    fn exact_glyphs_and_complete_frames() {
        let mut b = b"P6\n8 16\n255\n".to_vec();
        for row in aid_fbcon::glyph('Ж') {
            for x in 0..8 {
                b.extend([if row & (0x80 >> x) == 0 { 0 } else { 240 }; 3]);
            }
        }
        let f = Frame::parse(&b, 8, 16).unwrap();
        assert_eq!(f.lines("Ж"), 1);
        assert_eq!(f.lines("Х"), 0);
        assert_eq!(f.lines("ЖЖ"), 0);
        assert!(!f.panel(false));
        assert!(Frame::parse(&b, 8, 17).is_none());
        assert!(Frame::parse(&b, usize::MAX, 16).is_none());
        b.pop();
        assert!(Frame::parse(&b, 8, 16).is_none());
    }
    #[test]
    fn mutated_screen_dump_has_a_complete_grid() {
        let mut small = b"P6\n8 16\n255\n".to_vec();
        small.resize(small.len() + 8 * 16 * 3, 0);
        let mut panel = b"P6\n336 48\n255\n".to_vec();
        panel.resize(panel.len() + 336 * 48 * 3, 17);
        let seeds = [small, panel];
        aid_mutfuzz::run("qemu-fb", &seeds, 2000, aid_mutfuzz::as_is, |b| {
            for (w, h) in [(8, 16), (336, 48)] {
                if let Some(f) = Frame::parse(b, w, h) {
                    assert_eq!(f.rgb.len(), w * h);
                    assert!(f.lines("Ж") <= h / 16);
                    f.panel(true);
                    f.panel(false);
                }
            }
        });
    }
}
