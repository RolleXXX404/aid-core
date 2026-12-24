// SPDX-License-Identifier: Apache-2.0
//! Ключ — адрес статического LazyKey. Таблица указателей принадлежит
//! текущему потоку от входа в рантайм до конца очистки, без общей блокировки.
use core::{arch::asm, cell::Cell, ptr};

pub type Key = &'static LazyKey;
type Dtor = unsafe extern "C" fn(*mut u8);

pub struct LazyKey(Option<Dtor>);
impl LazyKey {
    pub const fn new(dtor: Option<Dtor>) -> Self {
        Self(dtor)
    }
    pub fn force(&'static self) -> Key {
        self
    }
}

struct Slot {
    key: Cell<Option<Key>>,
    value: Cell<*mut u8>,
}
struct Local([Slot; 256]);

// TPIDR_EL0 содержит ссылку на таблицу вызвавшего потока. Замыкание
// не может вынести заимствование со стека with_tls.
fn local<T>(f: impl FnOnce(&Local) -> T) -> T {
    let p: *const Local;
    // SAFETY: код AID задаёт регистр до первого обращения к std.
    unsafe {
        asm!("mrs {}, tpidr_el0", out(reg) p, options(nostack, preserves_flags));
    }
    if p.is_null() {
        aid_sys::exit(111);
    }
    // SAFETY: единственная точка записи указателя — with_tls. Доступ
    // только локальный, через общую ссылку с внутренней изменяемостью.
    f(unsafe { &*p })
}

pub unsafe fn get(key: Key) -> *mut u8 {
    local(|t| {
        t.0.iter()
            .find(|s| s.key.get().is_some_and(|k| ptr::eq(k, key)))
            .map_or(ptr::null_mut(), |s| s.value.get())
    })
}

pub unsafe fn set(key: Key, p: *mut u8) {
    local(|t| {
        let mut vacant = None;
        for slot in &t.0 {
            match slot.key.get() {
                Some(k) if ptr::eq(k, key) => {
                    slot.value.set(p);
                    return;
                }
                None => {
                    vacant = Some(slot);
                    break;
                }
                _ => {}
            }
        }
        let Some(slot) = vacant else {
            crate::sys::aid::terminate(112)
        };
        slot.key.set(Some(key));
        slot.value.set(p);
    });
}

/// Никакое значение TLS не переживает выполнение потока. Деструкторы
/// могут инициализировать другие ключи, поэтому обход повторяется.
#[inline(never)]
pub(crate) fn with_tls<T>(f: impl FnOnce() -> T) -> T {
    let table = Local(
        [const {
            Slot {
                key: Cell::new(None),
                value: Cell::new(ptr::null_mut()),
            }
        }; 256],
    );
    // SAFETY: адрес таблицы остаётся действительным до явного сброса.
    // Ядро подтверждает сохранение TPIDR_EL0 битом THREAD_POINTER.
    unsafe {
        asm!("msr tpidr_el0, {}",in(reg) &table,options(nostack,preserves_flags));
    }
    let result = f();
    // Как и у pthread, повторная регистрация не должна зациклить выход.
    for _ in 0..4 {
        let mut ran = false;
        for slot in &table.0 {
            let Some(dtor) = slot.key.get().and_then(|k| k.0) else {
                continue;
            };
            let v = slot.value.replace(ptr::null_mut());
            if !v.is_null() {
                // SAFETY: std хранит под ключом значение соответствующего
                // типа. Перед деструктором указатель уже снят из таблицы.
                unsafe { dtor(v) };
                ran = true;
            }
        }
        if !ran {
            break;
        }
    }
    crate::rt::thread_cleanup();
    // SAFETY: после возврата разрешено только завершение потока.
    unsafe {
        asm!("msr tpidr_el0, xzr", options(nostack, preserves_flags));
    }
    result
}
