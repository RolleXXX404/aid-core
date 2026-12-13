// SPDX-License-Identifier: Apache-2.0
//! Минимальный JSON без внешних зависимостей (только запись).

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    /// Числовой литерал как есть (дробные метки времени трассы в микросекундах).
    Number(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn obj() -> Json {
        Json::Obj(Vec::new())
    }

    /// `value / 1000` с тремя знаками после точки (наносекунды → микросекунды).
    pub fn thousandths(value: u64) -> Json {
        Json::Number(format!("{}.{:03}", value / 1000, value % 1000))
    }

    /// Добавить поле (для `Obj`); удобно цепочкой.
    pub fn with(mut self, key: &str, value: impl Into<Json>) -> Json {
        self.set(key, value);
        self
    }

    pub fn set(&mut self, key: &str, value: impl Into<Json>) {
        if let Json::Obj(fields) = self {
            let value = value.into();
            match fields.iter_mut().find(|(k, _)| k == key) {
                Some((_, v)) => *v = value,
                None => fields.push((key.to_string(), value)),
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out
    }

    fn write(&self, out: &mut String, indent: usize) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(n) => out.push_str(&n.to_string()),
            Json::Number(n) => out.push_str(n),
            Json::Str(s) => escape(s, out),
            Json::Arr(items) if items.is_empty() => out.push_str("[]"),
            Json::Obj(fields) if fields.is_empty() => out.push_str("{}"),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    out.push_str(if i == 0 { "\n" } else { ",\n" });
                    pad(out, indent + 1);
                    item.write(out, indent + 1);
                }
                out.push('\n');
                pad(out, indent);
                out.push(']');
            }
            Json::Obj(fields) => {
                out.push('{');
                for (i, (key, value)) in fields.iter().enumerate() {
                    out.push_str(if i == 0 { "\n" } else { ",\n" });
                    pad(out, indent + 1);
                    escape(key, out);
                    out.push_str(": ");
                    value.write(out, indent + 1);
                }
                out.push('\n');
                pad(out, indent);
                out.push('}');
            }
        }
    }
}

fn pad(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

fn escape(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // C0, DEL и C1 — записью: отчёт печатают в терминал, а строки несут вывод гостя.
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl From<bool> for Json {
    fn from(v: bool) -> Json {
        Json::Bool(v)
    }
}

impl From<i64> for Json {
    fn from(v: i64) -> Json {
        Json::Int(v)
    }
}

impl From<u64> for Json {
    fn from(v: u64) -> Json {
        i64::try_from(v).map_or_else(|_| Json::Str(format!("{v:#x}")), Json::Int)
    }
}

impl From<usize> for Json {
    fn from(v: usize) -> Json {
        Json::from(v as u64)
    }
}

impl From<u32> for Json {
    fn from(v: u32) -> Json {
        Json::Int(i64::from(v))
    }
}

impl From<&str> for Json {
    fn from(v: &str) -> Json {
        Json::Str(v.to_string())
    }
}

impl From<String> for Json {
    fn from(v: String) -> Json {
        Json::Str(v)
    }
}

impl From<&String> for Json {
    fn from(v: &String) -> Json {
        Json::Str(v.clone())
    }
}

impl From<Vec<Json>> for Json {
    fn from(v: Vec<Json>) -> Json {
        Json::Arr(v)
    }
}

impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(v: Option<T>) -> Json {
        v.map_or(Json::Null, Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pretty_object_and_escapes() {
        let j = Json::obj()
            .with("name", "a\"b\\c\nd")
            .with("n", 5i64)
            .with("list", vec![Json::Bool(true), Json::Null])
            .with("empty", Json::obj());
        assert_eq!(
            j.pretty(),
            "{\n  \"name\": \"a\\\"b\\\\c\\nd\",\n  \"n\": 5,\n  \"list\": [\n    true,\n    null\n  ],\n  \"empty\": {}\n}"
        );
    }

    #[test]
    fn set_replaces_and_big_u64_is_hex() {
        let mut j = Json::obj().with("k", 1i64);
        j.set("k", 2i64);
        assert_eq!(j.get("k"), Some(&Json::Int(2)));
        assert_eq!(Json::from(u64::MAX), Json::Str("0xffffffffffffffff".into()));
        assert_eq!(Json::from("\u{1}"), Json::Str("\u{1}".into()));
        assert_eq!(Json::from("\u{1}").pretty(), "\"\\u0001\"");
        // C1 (U+009B — CSI для части терминалов) и DEL — тоже записью: отчёт печатают в терминал.
        assert_eq!(Json::from("\u{9b}6n\u{7f}").pretty(), "\"\\u009b6n\\u007f\"");
    }
}
