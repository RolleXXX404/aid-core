// SPDX-License-Identifier: Apache-2.0
//! `aidctl gdb`: QEMU на паузе (`-s -S`) и gdb с символами ядра.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::qemu::{self, LOAD_BASE};
use crate::report::Report;
use crate::run::{self, RunOptions};
use crate::{kbuild, util};

pub fn run(root: &Path, opts: &RunOptions) -> Report {
    let mut r = Report::new("gdb");
    if qemu::version().is_none() {
        r.error("AID-ENV-0003", format!("не найден {}", qemu::binary()));
        return r;
    }
    let gdb = ["gdb", "gdb-multiarch"]
        .into_iter()
        .find(|g| util::tool_version(g, &["--version"]).is_some());
    let Some(gdb) = gdb else {
        r.error("AID-ENV-0004", "gdb не найден");
        return r;
    };
    let level = opts
        .level
        .unwrap_or_else(|| run::auto_level(&opts.machine.cpu));
    let Some(built) = kbuild::build(root, level, opts.release, &mut r) else {
        return r;
    };
    let serial_log = root.join("target").join("aidctl").join("serial.log");
    let _ = std::fs::create_dir_all(serial_log.parent().expect("есть родитель"));
    let mut machine = opts.machine.clone();
    // Без KASLR код после включения MMU живёт ровно по адресам ELF.
    let extra = format!("aid.kaslr=0 {}", machine.append);
    machine.append = run::bootargs(opts.selftest.as_deref(), true, extra.trim());
    machine.serial = Some(format!("file:{}", serial_log.display()));
    machine.initrd = Some(built.package.clone());
    machine.console = run::console_files(root);
    let mut qemu = match Command::new(qemu::binary())
        .args(machine.args(&built.image))
        .args(["-s", "-S"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            r.error("AID-RUN-0001", format!("QEMU не запустился: {e}"));
            return r;
        }
    };
    println!(
        "QEMU ждёт отладчик на :1234; консоль ядра: tail -f {}",
        util::rel(root, &serial_log)
    );
    let offset = LOAD_BASE.wrapping_sub(built.link_base);
    println!(
        "Символы: по адресам ELF (ядро под MMU, aid.kaslr=0) и со сдвигом {offset:#x} \
         (физический образ по {LOAD_BASE:#x} до включения MMU)."
    );
    let status = Command::new(gdb)
        .arg("-q")
        .args(["-ex", "set confirm off"])
        .args(["-ex", "target remote :1234"])
        .args(["-ex", &format!("symbol-file {}", built.elf.display())])
        .args([
            "-ex",
            &format!("add-symbol-file {} -o {offset:#x}", built.elf.display()),
        ])
        .args(["-ex", "break aid_boot_main"])
        .args(["-ex", "continue"])
        .status();
    let _ = qemu.kill();
    let _ = qemu.wait();
    match status {
        Ok(s) => r.ok("сеанс gdb", format!("завершён ({s})")),
        Err(e) => {
            r.error("AID-ENV-0004", format!("gdb не запустился: {e}"));
        }
    }
    r
}
