// SPDX-License-Identifier: Apache-2.0
//! Ограниченный разбор выражений ресурсов AML в DSDT ревизии 2 и выше.
//! Нет обращений к OperationRegion, вызовов методов или переходов назад.
//! Изменять можно только Local0..7 и поля локальной копии одного буфера.
use super::{Value, byte, integer, take, value};

pub(crate) const BUFFER: usize = 2048;
const MAX_FIELDS: usize = 24;
const MAX_DEPTH: usize = 8;
const MAX_OPS: usize = 128;

#[derive(Clone, Copy, Default)]
struct Field {
    name: [u8; 4],
    offset: usize,
    width: usize,
}

struct Eval<'a> {
    buf: &'a mut [u8],
    label: [u8; 4],
    locals: [Option<u64>; 8],
    fields: [Field; MAX_FIELDS],
    count: usize,
    budget: usize,
}

fn name(b: &mut &[u8]) -> Option<[u8; 4]> {
    let id: [u8; 4] = take(b, 4)?.try_into().ok()?;
    // Одно имя текущего метода, без переходов в другие области.
    id.iter()
        .enumerate()
        .all(|(i, c)| c.is_ascii_uppercase() || (i > 0 && (c.is_ascii_digit() || *c == b'_')))
        .then_some(id)
}
fn local(op: u8) -> Option<usize> {
    op.checked_sub(0x60).filter(|v| *v < 8).map(usize::from)
}

impl<'a> Eval<'a> {
    fn new(buf: &'a mut [u8], label: [u8; 4]) -> Self {
        Self {
            buf,
            label,
            locals: [None; 8],
            fields: [Field::default(); MAX_FIELDS],
            count: 0,
            budget: MAX_OPS,
        }
    }
    fn field(&self, id: [u8; 4]) -> Option<Field> {
        self.fields[..self.count]
            .iter()
            .find(|f| f.name == id)
            .copied()
    }
    fn target(&mut self, b: &mut &[u8], v: u64, optional: bool) -> Option<()> {
        match *b.first()? {
            0 if optional => {
                byte(b)?;
            }
            op if local(op).is_some() => {
                self.locals[local(byte(b)?)?] = Some(v);
            }
            _ => {
                let f = self.field(name(b)?)?;
                if f.width < 8 && v >= (1u64 << (f.width * 8)) {
                    return None;
                }
                self.buf
                    .get_mut(f.offset..f.offset + f.width)?
                    .copy_from_slice(&v.to_le_bytes()[..f.width]);
            }
        }
        Some(())
    }
    fn expr(&mut self, b: &mut &[u8], depth: usize) -> Option<u64> {
        self.budget = self.budget.checked_sub(1)?;
        if depth >= MAX_DEPTH {
            return None;
        }
        let op = *b.first()?;
        if let Some(i) = local(op) {
            byte(b)?;
            return self.locals[i];
        }
        if op.is_ascii_uppercase() {
            let f = self.field(name(b)?)?;
            let mut raw = [0; 8];
            raw[..f.width].copy_from_slice(self.buf.get(f.offset..f.offset + f.width)?);
            return Some(u64::from_le_bytes(raw));
        }
        byte(b)?;
        if !matches!(op, 0x72 | 0x74 | 0x77 | 0x79 | 0x7a | 0x7b | 0x7d | 0x7f) {
            return integer(op, b);
        }
        let left = self.expr(b, depth + 1)?;
        let right = self.expr(b, depth + 1)?;
        let v = match op {
            0x72 => left.checked_add(right)?,
            0x74 => left.checked_sub(right)?,
            0x77 => left.checked_mul(right)?,
            0x79 => {
                let count = u32::try_from(right).ok()?;
                if left > u64::MAX.checked_shr(count)? {
                    return None;
                }
                left.checked_shl(count)?
            }
            0x7a => left.checked_shr(u32::try_from(right).ok()?)?,
            0x7b => left & right,
            0x7d => left | right,
            0x7f => left ^ right,
            _ => return None,
        };
        self.target(b, v, true)?;
        Some(v)
    }
    fn define(&mut self, b: &mut &[u8], width: usize) -> Option<()> {
        if self.buf.is_empty() || name(b)? != self.label {
            return None;
        }
        let offset = usize::try_from(self.expr(b, 0)?).ok()?;
        let limit = offset.checked_add(width)?;
        let id = name(b)?;
        if limit > self.buf.len()
            || id == self.label
            || self.fields[..self.count]
                .iter()
                .any(|f| f.name == id || (offset < f.offset + f.width && f.offset < limit))
        {
            return None;
        }
        *self.fields.get_mut(self.count)? = Field {
            name: id,
            offset,
            width,
        };
        self.count += 1;
        Some(())
    }
    fn statements(&mut self, b: &mut &[u8]) -> Option<()> {
        loop {
            self.budget = self.budget.checked_sub(1)?;
            match *b.first()? {
                0xa4 => {
                    byte(b)?;
                    return Some(());
                }
                0x70 => {
                    byte(b)?;
                    let v = self.expr(b, 0)?;
                    self.target(b, v, false)?;
                }
                op @ (0x8a | 0x8b | 0x8c | 0x8f) => {
                    byte(b)?;
                    let width = match op {
                        0x8a => 4,
                        0x8b => 2,
                        0x8c => 1,
                        _ => 8,
                    };
                    self.define(b, width)?;
                }
                0x72 | 0x74 | 0x77 | 0x79 | 0x7a | 0x7b | 0x7d | 0x7f => {
                    self.expr(b, 0)?;
                }
                _ => return None,
            }
        }
    }
}

pub(crate) fn scalar(mut program: &[u8]) -> Option<u64> {
    let mut eval = Eval::new(&mut [], [0; 4]);
    eval.statements(&mut program)?;
    let v = eval.expr(&mut program, 0)?;
    program.is_empty().then_some(v)
}

pub(crate) fn resources<'a>(
    mut program: &[u8],
    scratch: &'a mut [u8; BUFFER],
    mut scope: &[u8],
) -> Option<&'a [u8]> {
    if byte(&mut program)? != 8 {
        return None;
    }
    let label = name(&mut program)?;
    let Value::Buffer(template) = value(&mut program)? else {
        return None;
    };
    let buf = scratch.get_mut(..template.len())?;
    buf.copy_from_slice(template);
    let mut eval = Eval::new(buf, label);
    eval.statements(&mut program)?;
    if name(&mut program)? != label || !program.is_empty() {
        return None;
    }
    // Метод не вправе скрыть объект в области устройства. Учитываем
    // все объявления независимо от их положения относительно _CRS.
    while !scope.is_empty() {
        match super::term(&mut scope)? {
            super::Term::Binding(id, _)
            | super::Term::Device(_, id, _)
            | super::Term::Scope(id, _) => {
                if id == label || eval.fields[..eval.count].iter().any(|f| id == f.name) {
                    return None;
                }
            }
            super::Term::Other => return None,
        }
    }
    Some(buf)
}
