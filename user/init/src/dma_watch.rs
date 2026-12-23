// SPDX-License-Identifier: Apache-2.0
//! Вторая привязка отказов SMMU. Настоящие операции edu запускает
//! dma_domain_test. До первого отказа обе привязки должны быть активны.
#![forbid(unsafe_code)]

use super::{Checks, EDU_BUF, WATCHDOG_BIT, close, dup, edu_dma, port_wait, wait_bits};
use aid_abi::{Error, dma, port, rights, sys, vm};
use aid_sys::{call1, failed_with, new_handle, ok, syscall, syscall8};

const KEY: u64 = 0xfade;
const BITS: u64 = 0x40;

pub(super) struct Observer {
    limited: u64,
    port: u64,
    notify: u64,
    timer: u64,
}

impl Observer {
    pub fn bind(t: &mut Checks, dom: u64) -> Self {
        let watch = |h, target, key, flags| syscall(sys::DMA_WATCH, [h, target, key, flags]);
        let limited = new_handle(dup(dom, rights::INSPECT | rights::WAIT));
        let weak = new_handle(dup(dom, rights::INSPECT));
        let port = new_handle(call1(sys::PORT_CREATE, 0));
        let notify = new_handle(call1(sys::NOTIFY_CREATE, 0));
        let timer = new_handle(syscall(sys::TIMER_CREATE, [notify, WATCHDOG_BIT, 0, 0]));
        t.check(
            "DMA_WATCH: WAIT не даёт прав управления, отображения и замены привязки владельца",
            [weak, limited, port, notify, timer]
                .into_iter()
                .all(|h| h != 0)
                && failed_with(watch(weak, notify, BITS, 0), Error::AccessDenied)
                && failed_with(
                    syscall(sys::DMA_BIND, [limited, notify, BITS, 0]),
                    Error::AccessDenied,
                )
                && failed_with(
                    syscall(sys::PORT_BIND, [port, limited, KEY, 0]),
                    Error::AccessDenied,
                )
                && failed_with(
                    syscall(sys::DMA_UNMAP, [limited, 0, vm::ALIGN, 0]),
                    Error::AccessDenied,
                )
                && failed_with(watch(limited, notify, BITS, 2), Error::InvalidArgs)
                && failed_with(watch(limited, 0, 1, 0), Error::InvalidArgs)
                && failed_with(watch(limited, notify, 0, 0), Error::InvalidArgs)
                && failed_with(watch(limited, notify, KEY, dma::PORT), Error::WrongType)
                && failed_with(
                    syscall8(sys::DMA_WATCH, [limited, port, KEY, dma::PORT, 1, 0, 0, 0]),
                    Error::InvalidArgs,
                )
                && ok(watch(limited, port, KEY, dma::PORT)),
        );
        close(weak);
        Self {
            limited,
            port,
            notify,
            timer,
        }
    }

    fn packet(&self, key: u64, addr: u64) -> bool {
        let (st, got, signals, _, v) = port_wait(self.port, 2_000_000_000);
        st == 0 && got == key && signals == port::DMA_FAULT && u64::from(v) & !0xfff == addr
    }

    pub fn first(&self, t: &mut Checks, addr: u64) {
        t.check(
            "DMA_WATCH: пакет драйвера с тем же IOVA, что у владельца",
            self.packet(KEY, addr)
                && matches!(call1(sys::DMA_INFO,self.limited),[0,n,a,1] if n>0 && a&!0xfff==addr),
        );
        t.check(
            "DMA_WATCH: отдельное уведомление драйвера",
            ok(syscall(
                sys::DMA_WATCH,
                [self.limited, self.notify, BITS, 0],
            )),
        );
    }

    pub fn second(&self, t: &mut Checks, addr: u64) {
        t.check(
            "DMA_WATCH: смена порта на уведомление сохраняет привязку владельца",
            wait_bits(self.notify, self.timer, BITS) == BITS
                && matches!(call1(sys::DMA_INFO,self.limited),[0,n,a,0] if n>0 && a&!0xfff==addr)
                && port_wait(self.port, 1_000_000).0 == Error::TimedOut.status(),
        );
        t.check(
            "DMA_WATCH: снятие только цели драйвера",
            ok(call1(sys::DMA_WATCH, self.limited)),
        );
    }

    pub fn retire(&mut self, t: &mut Checks) {
        t.check(
            "DMA_WATCH: можно привязаться повторно перед разбором домена",
            ok(syscall(
                sys::DMA_WATCH,
                [self.limited, self.port, KEY, dma::PORT],
            )),
        );
        close(core::mem::take(&mut self.limited));
    }

    pub fn reused(&self, t: &mut Checks, clock: u64, device: u64, domain: u64, addr: u64) {
        let key = KEY + 1;
        t.check(
            "DMA_WATCH: новый домен без старого отказа и без прежней цели",
            matches!(call1(sys::DMA_INFO, domain), [0, 0, 0, 0])
                && ok(syscall(sys::DMA_WATCH, [domain, self.port, key, dma::PORT]))
                && port_wait(self.port, 1_000_000).0 == Error::TimedOut.status()
                && edu_dma(clock, device, EDU_BUF, addr, 64, true, false)
                && self.packet(key, addr)
                && matches!(call1(sys::DMA_INFO,domain),[0,n,a,0] if n>0 && a&!0xfff==addr),
        );
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        for h in [self.limited, self.port, self.notify, self.timer]
            .into_iter()
            .filter(|h| *h != 0)
        {
            close(h);
        }
    }
}
