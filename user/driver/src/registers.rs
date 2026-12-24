// SPDX-License-Identifier: Apache-2.0
//! Направление и ширина регистра находятся в его типе. Доступ к
//! самому устройству по-прежнему проверяется в ядре на каждом вызове.
use aid_abi::Error;
use core::marker::PhantomData;

pub enum Read {}
pub enum Write {}
pub enum ReadWrite {}
pub trait Readable {}
pub trait Writable {}
impl Readable for Read {}
impl Readable for ReadWrite {}
impl Writable for Write {}
impl Writable for ReadWrite {}

/// Реализация для MMIO или модели на хосте.
pub trait Bus {
    fn load(&self, offset: u32, bytes: u32) -> Result<u64, Error>;
    fn store(&self, offset: u32, bytes: u32, value: u64) -> Result<(), Error>;
}

mod sealed {
    pub trait Value {}
    impl Value for u8 {}
    impl Value for u16 {}
    impl Value for u32 {}
    impl Value for u64 {}
}

pub trait Value: sealed::Value + Copy + Into<u64> + TryFrom<u64> {}
impl Value for u8 {}
impl Value for u16 {}
impl Value for u32 {}
impl Value for u64 {}

/// Запись в регистр только для чтения отклоняется при компиляции.
///
/// ```compile_fail
/// use aid_driver::registers::{Bus,Read,Register};
/// fn try_write(bus:&impl Bus) {
///     Register::<u32,Read>::at(0).write(bus,1);
/// }
/// ```
pub struct Register<T: Value, Access> {
    offset: u32,
    _type: PhantomData<(T, Access)>,
}

impl<T: Value, A> Register<T, A> {
    pub const fn at(offset: u32) -> Self {
        Self {
            offset,
            _type: PhantomData,
        }
    }
    fn width(&self) -> Result<u32, Error> {
        let n = core::mem::size_of::<T>() as u32;
        if !self.offset.is_multiple_of(n) {
            return Err(Error::InvalidArgs);
        }
        Ok(n)
    }
}
impl<T: Value, A: Readable> Register<T, A> {
    pub fn read(&self, bus: &impl Bus) -> Result<T, Error> {
        let raw = bus.load(self.offset, self.width()?)?;
        T::try_from(raw).map_err(|_| Error::OutOfRange)
    }
}
impl<T: Value, A: Writable> Register<T, A> {
    pub fn write(&self, bus: &impl Bus, value: T) -> Result<(), Error> {
        bus.store(self.offset, self.width()?, value.into())
    }
}

/// Дескриптор остаётся во владении вызывающего процесса.
#[cfg(target_os = "none")]
pub struct Mmio(pub u64);

#[cfg(target_os = "none")]
impl Bus for Mmio {
    fn load(&self, offset: u32, bytes: u32) -> Result<u64, Error> {
        let [status, v, _, _] = aid_sys::syscall(
            aid_abi::sys::MMIO_READ,
            [self.0, offset.into(), bytes.into(), 0],
        );
        if status == 0 {
            Ok(v)
        } else {
            Err(Error::from_status(status as i64).unwrap_or(Error::Internal))
        }
    }
    fn store(&self, offset: u32, bytes: u32, value: u64) -> Result<(), Error> {
        let status = aid_sys::syscall(
            aid_abi::sys::MMIO_WRITE,
            [self.0, offset.into(), bytes.into(), value],
        )[0];
        if status == 0 {
            Ok(())
        } else {
            Err(Error::from_status(status as i64).unwrap_or(Error::Internal))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    struct Model(Cell<(u32, u32, u64)>);
    impl Bus for Model {
        fn load(&self, off: u32, n: u32) -> Result<u64, Error> {
            if off >= 128 {
                return Err(Error::AccessDenied);
            }
            self.0.set((off, n, self.0.get().2));
            Ok(self.0.get().2)
        }
        fn store(&self, off: u32, n: u32, value: u64) -> Result<(), Error> {
            self.0.set((off, n, value));
            Ok(())
        }
    }

    #[test]
    fn register_controls_width_and_direction() {
        let m = Model(Cell::new((0, 0, 0)));
        Register::<u16, Write>::at(2).write(&m, 0xcafe).unwrap();
        assert_eq!(m.0.get(), (2, 2, 0xcafe));
        assert_eq!(
            Register::<u32, Read>::at(2).read(&m),
            Err(Error::InvalidArgs)
        );
        assert_eq!(m.0.get(), (2, 2, 0xcafe));
        assert_eq!(Register::<u8, Read>::at(7).read(&m), Err(Error::OutOfRange));
        assert_eq!(
            Register::<u64, Read>::at(128).read(&m),
            Err(Error::AccessDenied)
        );
        let status = Register::<u32, ReadWrite>::at(0x70);
        status.write(&m, 17).unwrap();
        assert_eq!(status.read(&m), Ok(17));
        assert_eq!(m.0.get(), (0x70, 4, 17));
    }
}
