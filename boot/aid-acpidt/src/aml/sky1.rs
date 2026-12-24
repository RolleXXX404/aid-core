// SPDX-License-Identifier: Apache-2.0
//! Узкие формы _STA корней PCI и USB на CIX Sky1. Прежде
//! чем просить байт у загрузчика, проверяем всё тело GETV и его область.
use super::{Term, Value, term};

pub(super) const LEN: usize = 44;

// Serialized GETV(Arg0): вне 0..44 возвращает 0. Иначе объявляет SystemMemory
// длиной 1 по GNVA + Arg0, извлекает поле VARV шириной 8 бит и возвращает его
// целым. Другой порядок, другой предел или лишняя операция не подходят.
const GETV: &[u8] = b"\xa0\x08\x92\x95\x68\x0a\x2c\xa4\x00\
                      \x72\x68GNVA\x60\x5b\x80GPNV\x00\x60\x01\
                      \x5b\x81\x0bGPNV\x01VARV\x08\x99VARV\x60\xa4\x60";

fn number(name: &[u8]) -> Option<u8> {
    match name {
        [b'P', b'C', b'I', n @ b'0'..=b'4'] => Some(n - b'0'),
        _ => None,
    }
}

fn usb_id(name: &[u8]) -> Option<u8> {
    match name {
        [b'X', b'H', b'C', n @ b'0'..=b'5'] => Some(n - b'0'),
        [b'U', b'S', b'B', n @ b'0'..=b'3'] => Some(6 + n - b'0'),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(super) struct UsbStatus {
    pub uid: u8,
    pub on: usize,
    pub other_role: Option<usize>,
}

/// _STA проверяет разрешение контроллера и у трёх разъёмов
/// дополнительно исключает альтернативный режим работы.
pub(super) fn usb(name: &[u8], body: &[u8]) -> Option<UsbStatus> {
    let uid = usb_id(name)?;
    let on = [18, 19, 22, 21, 23, 24, 20, 27, 26, 25][usize::from(uid)];
    let other_role = match uid {
        0 => Some(28),
        4 => Some(29),
        5 => Some(30),
        _ => None,
    };
    let cond = body.strip_suffix(b"\xa4\x0a\x0f\xa1\x03\xa4\x00")?;
    if let Some(role) = other_role {
        let [a, b'\x93', b'G', b'E', b'T', b'V', 0x0a, b, 0] =
            cond.strip_prefix(b"\xa0\x13\x90GETV\x0a")?
        else {
            return None;
        };
        if usize::from(*a) != on || usize::from(*b) != role {
            return None;
        }
    } else if cond.strip_prefix(b"\xa0\x0aGETV\x0a")? != [on as u8] {
        return None;
    }
    Some(UsbStatus {
        uid,
        on,
        other_role,
    })
}

/// В этой DSDT объявления идут после устройств. Разбираем весь пакет,
/// отказываясь от неоднозначных имён и незнакомых термов верхнего уровня.
pub(super) fn base(mut aml: &[u8]) -> Option<u64> {
    let mut bus = None;
    while !aml.is_empty() {
        match term(&mut aml)? {
            Term::Scope(b"_SB_", body) if bus.is_none() => bus = Some(body),
            Term::Other => {}
            _ => return None,
        }
    }
    let mut body = bus?;
    let (mut addr, mut len, mut getv) = (None, false, false);
    let mut roots = 0u16;
    while !body.is_empty() {
        match term(&mut body)? {
            Term::Binding(b"GNVA", Value::Integer(a)) if addr.is_none() => addr = Some(a),
            Term::Binding(b"GNVL", Value::Integer(n)) if !len && n == LEN as u64 => len = true,
            Term::Binding(b"GETV", Value::Method(9, GETV)) if !getv => getv = true,
            Term::Binding(b"GNVA" | b"GNVL" | b"GETV", _) => return None,
            Term::Device(false, name, _) => {
                if let Some(i) = number(name).or_else(|| usb_id(name).map(|id| id + 5)) {
                    if roots & (1 << i) != 0 {
                        return None;
                    }
                    roots |= 1 << i;
                }
            }
            Term::Scope(_, _) | Term::Device(true, _, _) => return None,
            _ => {}
        }
    }
    let a = addr?;
    (len && getv && a != 0 && a.checked_add(LEN as u64)? <= 1 << 32).then_some(a)
}

/// If (GETV (13 + номер PCI)) { Return (15) } Else { Return (0) }.
pub(super) fn index(name: &[u8], body: &[u8]) -> Option<usize> {
    let [i] = body
        .strip_prefix(b"\xa0\x0aGETV\x0a")?
        .strip_suffix(b"\xa4\x0a\x0f\xa1\x03\xa4\x00")?
    else {
        return None;
    };
    (*i == 13 + number(name)?).then_some(usize::from(*i))
}
