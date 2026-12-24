// SPDX-License-Identifier: Apache-2.0
//! Доступы производственного Window к области памяти теста.
#[path = "../../../kernel/nucleus/src/mmio.rs"]
mod mmio;
mod mm {
    pub fn ioremap(_pa: u64, size: u64) -> Option<usize> {
        if size > 128 {
            return None;
        }
        // Как и у ioremap ядра, отображение живёт до конца процесса.
        let words = Box::leak(Box::new([0u64; 16]));
        Some(words.as_mut_ptr() as usize)
    }
}
use mmio::Window;

#[test]
fn nested_window_keeps_absolute_alignment_and_last_byte() {
    assert!(Window::map(0x1000, 0).is_none());
    assert!(Window::map(0x1000, 129).is_none());
    let m = Window::map(0x1000, 128).unwrap();
    let w = m.subwindow(64, 64).unwrap();
    w.write64(56, 0xdead_beef_f00d_cafe);
    assert_eq!(m.read64(120), 0xdead_beef_f00d_cafe);
    w.write32(60, 0x1234_5678);
    assert_eq!(m.read32(124), 0x1234_5678);
    w.write16(62, 0x4321);
    assert_eq!(m.read16(126), 0x4321);
    w.write8(63, 0x42);
    assert_eq!(m.read8(127), 0x42);
    assert!(m.subwindow(127, 2).is_none());
    assert!(w.subwindow(u64::MAX, 8).is_none());
    assert!(w.subwindow(0, 0).is_none());
    let short = w.subwindow(0, 7).unwrap();
    assert!(std::panic::catch_unwind(|| short.read64(0)).is_err());
    let odd = w.subwindow(1, 8).unwrap();
    assert!(std::panic::catch_unwind(|| odd.write32(0, 0)).is_err());
    assert!(std::panic::catch_unwind(|| m.read8(usize::MAX)).is_err());
    // Отказ не затронул последнюю допустимую запись.
    assert_eq!(m.read8(127), 0x42);
}
