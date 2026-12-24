// SPDX-License-Identifier: Apache-2.0
//! Пара непересекающихся окон для одной команды. Состояние Submitted
//! не предоставляет доступа к содержимому. Владелец отображения
//! отвечает за его время жизни и подтверждение сброса при остановке.
use aid_abi::Error;

#[derive(Debug)]
pub struct Cpu;
#[derive(Debug)]
pub struct Submitted {
    head: u16,
    input: usize,
    output: usize,
}
#[derive(Debug)]
pub struct Returned {
    written: usize,
}

/// Перемещение в очередь забирает доступ к окнам CPU.
///
/// ```compile_fail
/// use aid_driver::dma::Exchange;
/// let ready=Exchange::new([0u8;32],0x1000,0x2000,16).unwrap();
/// let active=ready.submit(0,8,8).unwrap();
/// active.buffer();
/// ```
#[must_use]
#[derive(Debug)]
pub struct Exchange<B, S> {
    backing: B,
    input: u64,
    output: u64,
    capacity: usize,
    state: S,
}

impl<B, S> Exchange<B, S> {
    fn transition<T>(self, state: T) -> Exchange<B, T> {
        Exchange {
            backing: self.backing,
            input: self.input,
            output: self.output,
            capacity: self.capacity,
            state,
        }
    }
}
impl<B> Exchange<B, Cpu> {
    pub fn new(backing: B, input: u64, output: u64, capacity: usize) -> Result<Self, Error> {
        let n = capacity as u64;
        if capacity == 0
            || input == 0
            || output == 0
            || input.abs_diff(output) < n
            || input.checked_add(n).is_none()
            || output.checked_add(n).is_none()
        {
            return Err(Error::OutOfRange);
        }
        Ok(Self {
            backing,
            input,
            output,
            capacity,
            state: Cpu,
        })
    }

    pub fn buffer(&mut self) -> &mut B {
        &mut self.backing
    }

    pub fn submit(
        self,
        head: u16,
        input: usize,
        output: usize,
    ) -> Result<Exchange<B, Submitted>, Self> {
        if input > self.capacity || output > self.capacity || (input == 0 && output == 0) {
            return Err(self);
        }
        Ok(self.transition(Submitted {
            head,
            input,
            output,
        }))
    }
}

impl<B> Exchange<B, Submitted> {
    pub fn input(&self) -> Option<(u64, usize)> {
        (self.state.input != 0).then_some((self.input, self.state.input))
    }
    pub fn output(&self) -> Option<(u64, usize)> {
        (self.state.output != 0).then_some((self.output, self.state.output))
    }
    /// Вызывать только после барьера DMA и проверки принадлежности цепочки.
    /// При ошибке право процессора на данные не восстанавливается.
    pub fn complete(self, head: u32, written: u32) -> Result<Exchange<B, Returned>, Self> {
        let written = written as usize;
        if head != u32::from(self.state.head) || written > self.state.output {
            return Err(self);
        }
        Ok(self.transition(Returned { written }))
    }
}
impl<B> Exchange<B, Returned> {
    pub fn receipt(&self) -> (&B, usize) {
        (&self.backing, self.state.written)
    }
    pub fn recycle(self) -> Exchange<B, Cpu> {
        self.transition(Cpu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_does_not_return_ownership_early() {
        let mut free = Exchange::new([1u8], 0x1000, 0x2000, 4096).unwrap();
        free.buffer()[0] = 27;
        let free = free.submit(1, 0, 0).unwrap_err();
        let free = free.submit(1, 4097, 0).unwrap_err();
        let active = free.submit(2, 7, 128).unwrap();
        assert_eq!(active.input(), Some((4096, 7)));
        assert_eq!(active.output(), Some((8192, 128)));
        let active = active.complete(3, 10).unwrap_err();
        let active = active.complete(2, 129).unwrap_err();
        let receipt = active.complete(2, 37).unwrap();
        assert_eq!(receipt.receipt(), (&[27], 37));
        let active = receipt.recycle().submit(4, 8, 0).unwrap();
        assert_eq!(active.output(), None);
        assert!(active.complete(4, 1).unwrap_err().complete(4, 0).is_ok());
    }
    #[test]
    fn malformed_addresses_never_become_device_buffers() {
        for (src, dst, len) in [
            (0, 8, 8),
            (8, 0, 8),
            (8, 16, 0),
            (8, 12, 8),
            (9, 8, 2),
            (u64::MAX, 8, 1),
            (8, u64::MAX - 3, 4),
        ] {
            assert!(Exchange::new((), src, dst, len).is_err());
        }
    }
}
