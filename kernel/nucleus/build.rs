// SPDX-License-Identifier: Apache-2.0
//! Подключает скрипт компоновки ядра. Программы EL0 ядро берёт из загрузочного пакета
//! (`-initrd`), а не из образа.
#![forbid(unsafe_code)]

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    println!("cargo:rustc-link-arg-bins=-T{dir}/linker.ld");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=src/arch/boot.S");
    println!("cargo:rerun-if-changed=src/arch/mem.S");
    println!("cargo:rerun-if-changed=src/arch/vectors.S");
    println!("cargo:rerun-if-env-changed=AID_ISA_LEVEL");
}
