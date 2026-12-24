// SPDX-License-Identifier: Apache-2.0
//! Обычная программа Rust. Единственная файловая система процесса
//! задаётся ссылкой на каталог в стартовом сообщении.
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex, OnceLock, RwLock};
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

static DROPPED: AtomicUsize = AtomicUsize::new(0);
struct Local(std::cell::Cell<usize>);
impl Drop for Local {
    fn drop(&mut self) {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}
thread_local! {static LOCAL:Local=const{Local(std::cell::Cell::new(0))};}

fn memory() {
    // Суммарно больше пула программы. Освобождение должно возвращать
    // квоту отображений, большие выделения и стеки.
    for i in 1..=12 {
        let mut v = vec![0u8; 2 << 20];
        assert_eq!(v[65536], 0);
        v[65536] = i;
        assert_eq!(std::hint::black_box(&v)[65536], i);
    }
    let mut grow = Vec::from([9u8; 32]);
    grow.resize(65537, 7);
    assert_eq!(grow[0], 9);
    assert_eq!(grow[65536], 7);
    grow.truncate(32);
    grow.shrink_to_fit();
    assert_eq!(grow, [9; 32]);
    let mut huge = Vec::<u8>::new();
    assert!(huge.try_reserve_exact(64 << 20).is_err());
}

fn threads() -> io::Result<()> {
    assert!((1..=8).contains(&std::thread::available_parallelism()?.get()));
    let both = Arc::new(Barrier::new(3));
    let lock = Arc::new(RwLock::new(Vec::new()));
    let once = Arc::new(OnceLock::new());
    let file = File::create("concurrent")?;
    let mut joins = Vec::new();
    for i in 1..=2 {
        let gate = both.clone();
        let values = lock.clone();
        let shared = once.clone();
        let mut f = file.try_clone()?;
        joins.push(
            std::thread::Builder::new()
                .name(format!("writer{i}"))
                .spawn(move || {
                    LOCAL.with(|v| assert_eq!(v.0.replace(i), 0));
                    let first = *shared.get_or_init(|| i);
                    gate.wait();
                    for _ in 0..8 {
                        std::thread::yield_now();
                        LOCAL.with(|v| assert_eq!(v.0.get(), i));
                        values.write().unwrap().push(i);
                        f.write_all(&[i as u8; 32]).unwrap();
                    }
                    first
                })?,
        );
    }
    both.wait();
    for join in joins {
        assert_eq!(join.join().unwrap(), *once.get().unwrap());
    }
    assert_eq!(DROPPED.load(Ordering::Acquire), 2);
    assert_eq!(lock.read().unwrap().len(), 16);
    drop(file);
    let content = fs::read("concurrent")?;
    assert_eq!(content.len(), 512);
    for byte in [1, 2] {
        assert_eq!(content.iter().filter(|&&b| b == byte).count(), 256);
    }
    fs::remove_file("concurrent")?;
    // В проверочном пуле восемь потоков вместе с главным. Неудача
    // создания девятого должна вернуть и стек, и пакет замыкания.
    let quota = Arc::new((Mutex::new(false), Condvar::new()));
    let mut group = Vec::new();
    for _ in 0..7 {
        let q = quota.clone();
        group.push(std::thread::Builder::new().spawn(move || {
            let mut go = q.0.lock().unwrap();
            while !*go {
                go = q.1.wait(go).unwrap();
            }
        })?);
    }
    let token = Arc::new(());
    for _ in 0..33 {
        let borrowed = token.clone();
        assert_eq!(
            std::thread::Builder::new()
                .spawn(move || drop(borrowed))
                .unwrap_err()
                .kind(),
            ErrorKind::ResourceBusy
        );
        assert_eq!(Arc::strong_count(&token), 1);
    }
    *quota.0.lock().unwrap() = true;
    quota.1.notify_all();
    for worker in group {
        worker.join().unwrap();
    }
    let state = Arc::new((Mutex::new(false), Condvar::new()));
    let peer = state.clone();
    let detached = std::thread::Builder::new().spawn(move || {
        LOCAL.with(|x| assert_eq!(x.0.get(), 0));
        *peer.0.lock().unwrap() = true;
        peer.1.notify_one();
    })?;
    drop(detached);
    let mut ready = state.0.lock().unwrap();
    while !*ready {
        ready = state.1.wait(ready).unwrap();
    }
    let (_guard, deadline) = state
        .1
        .wait_timeout(ready, Duration::from_millis(1))
        .unwrap();
    assert!(deadline.timed_out());
    for i in 0..12 {
        let result = std::thread::Builder::new()
            .spawn(move || i)?
            .join()
            .unwrap();
        assert_eq!(result, i);
    }
    let counter = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                counter.fetch_add(1, Ordering::Relaxed);
            });
        }
    });
    assert_eq!(counter.load(Ordering::Acquire), 2);
    let wait = Instant::now();
    while DROPPED.load(Ordering::Acquire) != 3 {
        assert!(wait.elapsed() < Duration::from_secs(5));
        std::thread::yield_now();
    }
    Ok(())
}

fn streams() -> io::Result<()> {
    assert!(
        !io::stdin().is_terminal() && !io::stdout().is_terminal() && !io::stderr().is_terminal()
    );
    let mut input = io::stdin().lock();
    let mut first = [0; 7];
    assert_eq!(input.read(&mut [])?, 0);
    input.read_exact(&mut first[..1])?;
    input.read_exact(&mut first[1..])?;
    assert_eq!(&first, b"\x00\xffA\r\n\x80B");
    assert_eq!(input.read(&mut [0])?, 0);
    assert_eq!(input.read(&mut [0])?, 0);
    let worker = std::thread::spawn(move || -> io::Result<()> {
        let mut out = io::stdout().lock();
        out.write_all(&first)?;
        let data: Vec<_> = (0..100_000).map(|i| (i % 251) as u8).collect();
        out.write_all(&data)?;
        out.flush()
    });
    std::thread::sleep(Duration::from_millis(25));
    io::stderr().write_all(b"ready")?;
    worker.join().unwrap()?;
    io::stderr().write_all(b"complete")
}

fn terminal() -> io::Result<()> {
    assert!(io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal());
    let worker = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(25));
        println!("reader");
    });
    let mut text = String::new();
    io::stdin().read_line(&mut text)?;
    assert_eq!(text, "ответ\n");
    worker.join().unwrap();
    assert_eq!(io::stdin().read(&mut [0])?, 0);
    io::stderr().write_all(text.as_bytes())
}

fn main() -> io::Result<()> {
    assert_eq!(std::env::consts::OS, "aid");
    let start = Instant::now();
    std::thread::yield_now();
    let mode = std::env::args().nth(1).ok_or(ErrorKind::InvalidInput)?;
    match mode.as_str() {
        "streams" => return streams(),
        "terminal" => return terminal(),
        "interactive" => {
            assert!(io::stdin().is_terminal() && io::stdout().is_terminal());
            assert_eq!(std::thread::available_parallelism()?.get(), 2);
            let reader = std::thread::Builder::new().spawn(|| {
                let mut text = String::new();
                io::stdin().read_line(&mut text).unwrap();
                text
            })?;
            println!("std reader ready");
            let text = reader.join().unwrap();
            assert_eq!(text, "aid\n");
            println!("std received {}", text.trim_end().to_uppercase());
            return Ok(());
        }
        "send" => {
            assert!(io::stdin().is_terminal() && !io::stdout().is_terminal());
            let bytes: Vec<_> = (0..100_000).map(|i| (i % 256) as u8).collect();
            io::stdout().write_all(&bytes)?;
            return io::stdout().flush();
        }
        "receive" => {
            assert!(
                !io::stdin().is_terminal()
                    && !io::stdout().is_terminal()
                    && !io::stderr().is_terminal()
            );
            let mut data = Vec::new();
            io::stdin().read_to_end(&mut data)?;
            assert_eq!(data.len(), 100_000);
            assert!(data.iter().enumerate().all(|(i, &b)| b == i as u8));
            eprintln!("std stderr ready");
            println!("std pipe {}", data.len());
            return Ok(());
        }
        "ram" => {
            memory();
            threads()?;
            println!("@aid-runtime threads=2 tls=3 reclaim=1");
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
