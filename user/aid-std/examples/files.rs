// SPDX-License-Identifier: Apache-2.0
//! Обычная программа Rust. Единственная файловая система процесса
//! задаётся ссылкой на каталог в стартовом сообщении.
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const DIRECTORY: &str = "Rust";
const NAME: &str = "Rust/данные.txt";

fn save(durable: bool) -> io::Result<()> {
    fs::create_dir(DIRECTORY)?;
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open("Rust/first")?;
    assert_eq!(
        File::create_new("Rust/first").unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        OpenOptions::new()
            .append(true)
            .truncate(true)
            .open("Rust/first")
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput,
    );
    let data: Vec<u8> = (0..8315).map(|i| (i % 251 + 1) as u8).collect();
    file.write_all(&data)?;
    let mut second = file.try_clone()?;
    second.seek(SeekFrom::Start(4093))?;
    let mut sample = [0; 16];
    file.read_exact(&mut sample)?;
    assert_eq!(sample, data[4093..4109]);
    assert_eq!(second.stream_position()?, 4109);
    assert_eq!(
        file.seek(SeekFrom::Current(-5000)).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(file.stream_position()?, 4109);
    second.set_len(11)?;
    file.set_len(20)?;
    assert_eq!(file.seek(SeekFrom::End(0))?, 20);
    fs::rename("Rust/first", NAME)?;
    let mut out = OpenOptions::new().append(true).open(NAME)?;
    out.seek(SeekFrom::Start(0))?;
    out.write_all("Запись".as_bytes())?;
    if durable {
        out.sync_all()?;
    }
    Ok(())
}

fn inspect(ro: bool) -> io::Result<()> {
    let data = fs::read(NAME)?;
    assert_eq!(data.len(), 32);
    assert_eq!(&data[..11], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    assert!(data[11..20].iter().all(|&b| b == 0));
    assert_eq!(&data[20..], "Запись".as_bytes());
    let meta = fs::metadata(NAME)?;
    assert_eq!(meta.len(), 32);
    assert_eq!(meta.permissions().readonly(), ro);
    assert_eq!(
        fs::canonicalize("./Rust/данные.txt")?,
        Path::new("/Rust/данные.txt")
    );
    assert_eq!(
        fs::metadata("Rust/данные.txt/").unwrap_err().kind(),
        ErrorKind::NotADirectory
    );
    assert_eq!(fs::read("/Rust/данные.txt")?, data);
    assert_eq!(
        File::open(NAME)?.set_len(2).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(Path::new("/").is_dir());
    assert_eq!(fs::metadata("").unwrap_err().kind(), ErrorKind::NotFound);
    assert!(!Path::new("Rust/first").try_exists()?);
    let list = fs::read_dir(DIRECTORY)?.collect::<Result<Vec<_>, _>>()?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].file_name(), "данные.txt");
    assert!(list[0].file_type()?.is_file());
    assert_eq!(list[0].metadata()?.len(), 32);
    assert_eq!(
        File::open("../elsewhere").unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    if ro {
        assert_eq!(
            File::create("Rust/no").unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(fs::read("PERSIST.BIN")?.len(), 4613);
    }
    Ok(())
}

fn main() -> io::Result<()> {
    assert_eq!(std::env::consts::OS, "aid");
    let start = Instant::now();
    for _ in 0..48 {
        let v = vec![0x42u8; 65537];
        assert_eq!(std::hint::black_box(&v)[65536], 0x42);
    }
    let mut huge = Vec::<u8>::new();
    assert!(huge.try_reserve_exact(2 << 20).is_err());
    assert_eq!(std::thread::available_parallelism()?.get(), 1);
    std::thread::yield_now();
    let mode = std::env::args().nth(1).ok_or(ErrorKind::InvalidInput)?;
    match mode.as_str() {
        "ram" => {
            save(false)?;
            inspect(false)?;
            assert_eq!(fs::copy(NAME, "copy")?, 32);
            assert_eq!(fs::read("copy")?, fs::read(NAME)?);
            assert_eq!(
                fs::remove_file("copy/").unwrap_err().kind(),
                ErrorKind::NotADirectory
            );
            assert_eq!(
                fs::remove_dir("copy").unwrap_err().kind(),
                ErrorKind::NotADirectory
            );
            assert_eq!(
                fs::remove_file(DIRECTORY).unwrap_err().kind(),
                ErrorKind::IsADirectory
            );
            assert_eq!(
                fs::remove_dir(DIRECTORY).unwrap_err().kind(),
                ErrorKind::DirectoryNotEmpty
            );
            fs::remove_file("copy")?;
            fs::create_dir_all("Rust/a/b")?;
            fs::create_dir_all("Rust/a/b")?;
            fs::write("Rust/a/b/text", "ответ")?;
            assert_eq!(fs::read_to_string("Rust/a/b/text")?, "ответ");
            fs::write("Rust/a/b/text", "да")?;
            assert_eq!(fs::read_to_string("Rust/a/b/text")?, "да");
            fs::write("Rust/a/data", [0; 64])?;
            fs::remove_dir_all("Rust/a")?;
            assert!(!Path::new("Rust/a").try_exists()?);
            fs::remove_file(NAME)?;
            fs::remove_dir(DIRECTORY)?;
        }
        "unbound" => {
            assert_eq!(
                File::open("PERSIST.BIN").unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            assert_eq!(
                fs::read_dir("/").unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            assert_eq!(
                File::create("file").unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            println!("@aid-std mode=unbound denied=3");
            return Ok(());
        }
        "write" => {
            save(true)?;
            inspect(false)?;
        }
        "read" => inspect(true)?,
        _ => return Err(ErrorKind::InvalidInput.into()),
    }
    std::thread::sleep(Duration::from_millis(1));
    assert!(start.elapsed() >= Duration::from_millis(1));
    println!("@aid-std mode={mode} bytes=32");
    Ok(())
}
