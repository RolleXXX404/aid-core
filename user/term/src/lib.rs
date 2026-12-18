// SPDX-License-Identifier: Apache-2.0
//! aid-term — терминал в EL0 (Э3, ADR 062; концепт TTY 6 и 9.6): разборщики и автомат сервера
//! терминалов `tty` и последняя ступень вывода драйвера порта. `line` — редактор строки режима
//! LINE, `keys` — декодер клавиш режима KEYS, `ansi` — фильтр вывода клиента (список ANSI, модель
//! терминала, стиль сеанса), `session` — автомат сервера, `port` — щит порта, который драйвер
//! делит с ядром (`CONSOLE_WRITE`), `utf8` — сборщик знаков и их ширина, `cmdline` — слова и звенья
//! строки команды оболочки (Э4, ADR 063). Ввод устройства, вывод клиента и строка команды —
//! недоверенные: разбор без кучи и `unsafe`, с пределами, под мутационными фаззерами.
//!
//! Драйверы консоли (`uart`, `vcon`) строку не ведут и вывод не толкуют: по протоколу
//! `aid.term.Device` они отдают `tty` принятые байты и получают от него готовый вывод. Дисциплина
//! строки, эхо, приглашение и фильтр вывода — у `tty`; клиент (оболочка, программа) говорит с ним
//! по `aid.term.Session` (`aid_sys::session`).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod ansi;
pub mod cmdline;
pub mod keyboard;
pub mod keys;
pub mod line;
#[cfg(test)]
pub(crate) mod oracle;
pub mod port;
pub mod screen;
pub mod session;
pub mod utf8;
