// SPDX-License-Identifier: Apache-2.0
//! Проверка формата видеожурнала. Нужен только Python 3 со стандартной библиотекой.
#![forbid(unsafe_code)]
use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn python() -> Command {
    let mut cmd =
        Command::new(std::env::var_os("AIDCTL_PYTHON").unwrap_or_else(|| "python3".into()));
    cmd.arg("-B").current_dir(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap(),
    );
    cmd
}

#[test]
fn qr_pages_video_framing_and_atomic_output() {
    assert!(python().arg("test_qrlog.py").status().unwrap().success());
}

#[test]
fn mutate_qr_pages_and_video_frames() {
    let mut child = python()
        .args([
            "-c",
            r#"
import io, sys, qrlog, zlib
count = 0
for line in sys.stdin.buffer:
    data = bytes.fromhex(line.decode('ascii'))
    page = qrlog.parse_page(data)
    if page is not None:
        s, index, pages, total, checksum, chunk = page
        assert data[:3] == b'AQ\x01' and 0 <= index < pages <= total <= qrlog.OUT_MAX
        assert 0 < len(chunk) <= qrlog.PAGE_MAX - qrlog.HEADER.size
        # Один пакет с действующей CRC проходит разбор deflate независимо от повреждений внутри.
        if index == 0 and pages == 1:
            raw = qrlog.HEADER.pack(b'AQ', 1, s, 0, 1, len(chunk), zlib.crc32(chunk)) + chunk
            bag = qrlog.Pages(s)
            bag.add(raw)
            try:
                log = bag.assemble({})
                assert 0 < len(log) <= qrlog.COPY_MAX
            except (ValueError, zlib.error):
                pass
    try:
        frame = qrlog.pgm(io.BytesIO(data))
        if frame is not None:
            (w, h), pixels = frame
            assert len(pixels) == w * h > 0
    except ValueError:
        pass
    count += 1
    print("ok",flush=True)
assert count > 0
"#,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pipe = std::cell::RefCell::new((
        std::io::BufWriter::new(child.stdin.take().unwrap()),
        child.stdout.take().unwrap(),
    ));
    let mut page = b"AQ\x01".to_vec();
    page.extend(42u32.to_le_bytes());
    page.extend(0u16.to_le_bytes());
    page.extend(1u16.to_le_bytes());
    page.extend(3u32.to_le_bytes());
    page.extend(0u32.to_le_bytes());
    page.extend([0x73, 0x04, 0x00]);
    let seeds = [page, b"P5\n2 2\n255\nABCD".to_vec()];
    aid_mutfuzz::run("qr-video", &seeds, 2000, aid_mutfuzz::as_is, |data| {
        let pair = &mut *pipe.borrow_mut();
        let (input, output) = pair;
        for b in data {
            write!(input, "{b:02x}").unwrap();
        }
        writeln!(input).unwrap();
        input.flush().unwrap();
        let mut ack = [0; 3];
        output.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"ok\n");
    });
    drop(pipe);
    assert!(child.wait().unwrap().success());
}
