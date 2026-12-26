// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::{vec, vec::Vec};

#[derive(Default)]
pub(super) struct TestHost {
    pub(super) file: Vec<u8>,
    pub(super) output: Vec<u8>,
    directory: bool,
    cancel: bool,
    entropy: usize,
}

impl Host for TestHost {
    type Open = ();
    fn directory(&self) -> bool {
        self.directory
    }
    fn open(&mut self, name: &str, _: Rights) -> Result<(), Errno> {
        assert_eq!(name, "data");
        Ok(())
    }
    fn read(&mut self, _: &mut (), at: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        let src = self.file.get(at as usize..).unwrap_or_default();
        let n = src.len().min(dst.len());
        dst[..n].copy_from_slice(&src[..n]);
        Ok(n)
    }
    fn write(&mut self, _: &mut (), at: u64, src: &[u8]) -> Result<(), Errno> {
        assert_eq!(self.file.len() as u64, at);
        self.file.extend_from_slice(src);
        Ok(())
    }
    fn size(&mut self, _: &mut ()) -> Result<u64, Errno> {
        Ok(self.file.len() as u64)
    }
    fn input(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if self.cancel {
            return Err(Errno::Intr);
        }
        let src = if self.directory { b"go\n" } else { b"ok\n" };
        let n = dst.len().min(src.len());
        dst[..n].copy_from_slice(&src[..n]);
        Ok(n)
    }
    fn output(&mut self, _: bool, bytes: &[u8]) -> Result<(), Errno> {
        self.output.extend_from_slice(bytes);
        Ok(())
    }
    fn monotonic_ns(&self) -> Result<u64, Errno> {
        Ok(123)
    }
    fn random(&mut self, bytes: &mut [u8]) -> Result<(), Errno> {
        self.entropy = self.entropy.checked_sub(bytes.len()).ok_or(Errno::Again)?;
        bytes.fill(1);
        Ok(())
    }
    fn interrupted(&mut self) -> bool {
        false
    }
}

#[test]
fn malformed_module_and_argument_limits() {
    let mut h = TestHost::default();
    assert_eq!(run(&mut h, b"", &[]), INVALID);
    assert_eq!(run(&mut h, &vec![0; MAX_CODE + 1], &[]), INVALID);
    assert_eq!(run(&mut h, b"\0asm\x01\0\0\0", &[b"x\0y"]), INVALID);
    assert_eq!(run(&mut h, b"\0asm\x01\0\0\0", &[]), INVALID);
}

#[test]
fn portable_guest() {
    let Some(path) = std::env::var_os("AID_TEST_WASM") else {
        // Запуск вне tools/aidwasm.py: строим тот же самостоятельный пример.
        let dir = std::env::temp_dir().join(std::format!("aid-wasm-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("demo.wasm");
        let status = std::process::Command::new("clang")
            .args([
                "--target=wasm32-wasip1",
                "-Oz",
                "-nostdlib",
                "-ffreestanding",
                "-fno-builtin",
                "-Wl,--no-entry",
                "-Wl,--export-memory",
                "-Wl,--strip-all",
                "guest/probe.c",
                "-o",
            ])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        let guest = std::fs::read(path).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        return guest_cases(&guest);
    };
    guest_cases(&std::fs::read(path).unwrap())
}

fn guest_cases(module: &[u8]) {
    for (mode, code) in [
        ("hello", 0),
        ("input", 0),
        ("cpu", EXHAUSTED),
        ("trap", TRAP),
        ("trap-open", TRAP),
        ("memory", 0),
        ("exit", 37),
        ("writer-a", 0),
        ("writer-b", 0),
    ] {
        let mut h = TestHost {
            directory: mode.starts_with("writer") || mode == "trap-open",
            entropy: if mode.starts_with("writer") { 32 } else { 0 },
            ..Default::default()
        };
        assert_eq!(
            run(&mut h, module, &[b"wasi.wasm", mode.as_bytes()]),
            code,
            "{mode}"
        );
        if mode == "trap-open" {
            assert_eq!(h.file, b"partial");
        } else if h.directory {
            assert_eq!(h.file.len(), 8192);
            assert_eq!(h.entropy, 0);
            assert_eq!(h.file[0], if mode == "writer-a" { b'A' } else { b'K' });
        }
        if mode == "input" {
            assert!(h.output.ends_with(b"WASI echo: ok\n"));
        }
    }
    let mut h = TestHost {
        cancel: true,
        ..Default::default()
    };
    assert_eq!(run(&mut h, module, &[b"guest", b"input"]), INTERRUPTED);
    assert_eq!(run(&mut h, module, &[b"guest", b"writer-a"]), 31);
}
