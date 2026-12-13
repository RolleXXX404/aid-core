// SPDX-License-Identifier: Apache-2.0
//! Что пришло в `x0` при входе (раздел 5.3): блок BootInfo от `aid-boot` (путь UEFI) или DTB
//! (протокол arm64 Image). BootInfo узнаётся по магии и разбирается как недоверенный ввод
//! (`aid-bootinfo`); всё прочее о железе ядро по-прежнему берёт из DTB — его копию кладёт в
//! блок загрузчик.

use aid_bootinfo::{BootInfo, HEADER, MAGIC};

/// Блок BootInfo не больше: заголовок, карта памяти, параметры и копия DTB.
const MAX_SIZE: usize = 16 << 20;

pub struct Handoff {
    pub dtb: usize,
    pub info: Option<BootInfo<'static>>,
}

impl Handoff {
    /// Физический диапазон блока передачи: в нём DTB и параметры — резерв навсегда.
    pub fn range(&self, base: usize) -> Option<(u64, u64)> {
        self.info
            .as_ref()
            .map(|info| (base as u64, info.size() as u64))
    }
}

/// Блок BootInfo по адресу `va` (после включения MMU — через линейное отображение) длиной
/// `size`, уже проверенный при входе.
pub fn at(va: usize, size: usize) -> Option<BootInfo<'static>> {
    // SAFETY: блок проверен при входе (`detect`) и зарезервирован навсегда (`mm::switch`);
    // `va` отображает те же `size` байт, память неизменна.
    let bytes = unsafe { core::slice::from_raw_parts(va as *const u8, size) };
    BootInfo::parse(bytes).ok()
}

/// Разобрать `x0`. Испорченный блок BootInfo — `Err`: консоли ещё нет, решает вызывающий.
pub fn detect(x0: usize) -> Result<Handoff, aid_bootinfo::Error> {
    // SAFETY: загрузчик передал в x0 физический адрес DTB или блока BootInfo в ОЗУ (MMU
    // выключен — адрес и есть указатель); 16 байт есть у обоих: заголовок DTB — 40 байт,
    // BootInfo — `HEADER`. Память неизменна, пока ядро её читает.
    let head = unsafe { core::slice::from_raw_parts(x0 as *const u8, 16) };
    if head[..8] != MAGIC {
        return Ok(Handoff {
            dtb: x0,
            info: None,
        });
    }
    let size = u32::from_le_bytes([head[12], head[13], head[14], head[15]]) as usize;
    if !(HEADER..=MAX_SIZE).contains(&size) {
        return Err(aid_bootinfo::Error::Truncated);
    }
    // SAFETY: блок занимает `size` байт с x0 — столько выделил под него загрузчик (заявленный
    // размер ограничен сверху, остальное проверит разбор); память неизменна.
    let bytes = unsafe { core::slice::from_raw_parts(x0 as *const u8, size) };
    let info = BootInfo::parse(bytes)?;
    Ok(Handoff {
        dtb: info.dtb().unwrap_or(0) as usize,
        info: Some(info),
    })
}
