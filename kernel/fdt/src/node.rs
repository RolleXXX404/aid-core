// SPDX-License-Identifier: Apache-2.0
//! Узлы дерева и их обход.

use crate::prop::{Prop, RegIter, StrList};
use crate::{CellSizes, Fdt, Token};

/// Узел дерева. Хранит размеры ячеек родителя, чтобы разбирать `reg`.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    fdt: Fdt<'a>,
    name: &'a str,
    body: usize,
    parent: CellSizes,
}

impl<'a> Node<'a> {
    pub(crate) fn new(fdt: Fdt<'a>, name: &'a str, body: usize, parent: CellSizes) -> Self {
        Node {
            fdt,
            name,
            body,
            parent,
        }
    }

    /// Полное имя: `cpu@0`.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// Имя без адреса узла: `cpu`.
    pub fn base_name(&self) -> &'a str {
        self.name.split('@').next().unwrap_or(self.name)
    }

    /// Адрес узла после `@`, если он есть.
    pub fn unit_address(&self) -> Option<&'a str> {
        self.name.split_once('@').map(|(_, addr)| addr)
    }

    pub fn properties(&self) -> Props<'a> {
        Props {
            fdt: self.fdt,
            pos: self.body,
            done: false,
        }
    }

    pub fn property(&self, name: &str) -> Option<Prop<'a>> {
        self.properties().find(|p| p.name == name)
    }

    pub fn children(&self) -> Children<'a> {
        Children {
            fdt: self.fdt,
            pos: self.body,
            cells: self.cells(),
            done: false,
        }
    }

    /// Дочерний узел по имени; без `@` подходит и имя без адреса узла.
    pub fn child(&self, name: &str) -> Option<Node<'a>> {
        let mut by_base = None;
        for c in self.children() {
            if c.name == name {
                return Some(c);
            }
            if by_base.is_none() && !name.contains('@') && c.base_name() == name {
                by_base = Some(c);
            }
        }
        by_base
    }

    /// Строки `compatible`.
    pub fn compatible(&self) -> StrList<'a> {
        self.property("compatible")
            .map(|p| p.strings())
            .unwrap_or_default()
    }

    pub fn is_compatible(&self, compat: &str) -> bool {
        self.compatible().any(|c| c == compat)
    }

    /// `#address-cells`/`#size-cells` этого узла — размеры ячеек его детей.
    pub fn cells(&self) -> CellSizes {
        let get = |name| self.property(name).and_then(|p| p.as_u32());
        CellSizes {
            address: get("#address-cells").unwrap_or(CellSizes::DEFAULT.address),
            size: get("#size-cells").unwrap_or(CellSizes::DEFAULT.size),
        }
    }

    /// Размеры ячеек родителя (по ним разбирается `reg` этого узла).
    pub fn parent_cells(&self) -> CellSizes {
        self.parent
    }

    /// Записи `reg`: пары (адрес, размер).
    pub fn reg(&self) -> RegIter<'a> {
        let data = self.property("reg").map(|p| p.value).unwrap_or(&[]);
        RegIter::new(data, self.parent)
    }

    pub fn phandle(&self) -> Option<u32> {
        self.property("phandle")
            .or_else(|| self.property("linux,phandle"))
            .and_then(|p| p.as_u32())
    }

    /// `status` отсутствует или равен `okay`.
    pub fn is_enabled(&self) -> bool {
        match self.property("status").and_then(|p| p.as_str()) {
            None => true,
            Some(s) => s == "okay" || s == "ok",
        }
    }

    pub fn device_type(&self) -> Option<&'a str> {
        self.property("device_type").and_then(|p| p.as_str())
    }
}

/// Свойства узла (они всегда идут до дочерних узлов).
pub struct Props<'a> {
    fdt: Fdt<'a>,
    pos: usize,
    done: bool,
}

impl<'a> Iterator for Props<'a> {
    type Item = Prop<'a>;

    fn next(&mut self) -> Option<Prop<'a>> {
        if self.done {
            return None;
        }
        match self.fdt.token(self.pos) {
            Ok((Token::Prop(p), next)) => {
                self.pos = next;
                Some(p)
            }
            _ => {
                self.done = true;
                None
            }
        }
    }
}

/// Непосредственные дети узла.
pub struct Children<'a> {
    fdt: Fdt<'a>,
    pos: usize,
    cells: CellSizes,
    done: bool,
}

impl<'a> Iterator for Children<'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Node<'a>> {
        while !self.done {
            match self.fdt.token(self.pos) {
                Ok((Token::Prop(_), next)) => self.pos = next,
                Ok((Token::Begin(name), body)) => {
                    match skip_subtree(self.fdt, body) {
                        Some(end) => self.pos = end,
                        None => self.done = true,
                    }
                    return Some(Node::new(self.fdt, name, body, self.cells));
                }
                _ => self.done = true,
            }
        }
        None
    }
}

/// Позиция сразу за концом узла, тело которого начинается с `body`.
fn skip_subtree(fdt: Fdt<'_>, body: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut pos = body;
    loop {
        let (tok, next) = fdt.token(pos).ok()?;
        pos = next;
        match tok {
            Token::Begin(_) => depth += 1,
            Token::End => {
                depth -= 1;
                if depth == 0 {
                    return Some(pos);
                }
            }
            Token::Prop(_) => {}
            Token::Finish => return None,
        }
    }
}

/// Узел при обходе всего дерева.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub node: Node<'a>,
    /// Глубина: 0 — корень.
    pub depth: usize,
}

const MAX_DEPTH: usize = 32;

/// Обход всех узлов в глубину.
pub struct Nodes<'a> {
    fdt: Fdt<'a>,
    pos: usize,
    depth: usize,
    cells: [CellSizes; MAX_DEPTH],
    done: bool,
}

impl<'a> Nodes<'a> {
    /// Дошёл ли обход до конца дерева. При превышении предела глубины
    /// итератор также возвращает None, но внутри остаются незакрытые узлы.
    pub fn is_complete(&self) -> bool {
        self.done && self.depth == 0
    }

    pub(crate) fn new(fdt: Fdt<'a>) -> Self {
        Nodes {
            fdt,
            pos: 0,
            depth: 0,
            cells: [CellSizes::DEFAULT; MAX_DEPTH],
            done: false,
        }
    }
}

impl<'a> Iterator for Nodes<'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        while !self.done {
            match self.fdt.token(self.pos) {
                Ok((Token::Begin(name), body)) => {
                    self.pos = body;
                    let depth = self.depth;
                    if depth >= MAX_DEPTH {
                        self.done = true;
                        break;
                    }
                    let parent = if depth == 0 {
                        CellSizes::DEFAULT
                    } else {
                        self.cells[depth - 1]
                    };
                    let node = Node::new(self.fdt, name, body, parent);
                    self.cells[depth] = node.cells();
                    self.depth += 1;
                    return Some(Entry { node, depth });
                }
                Ok((Token::End, next)) => {
                    self.pos = next;
                    self.depth = self.depth.saturating_sub(1);
                }
                Ok((Token::Prop(_), next)) => self.pos = next,
                _ => self.done = true,
            }
        }
        None
    }
}
