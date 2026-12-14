use std::fmt::{Debug, Display};

use serde::{Deserialize, Serialize};

///  https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-psrp/c8c85974-ffd7-4455-84a8-e49016c20683
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PsPrimitiveValue {
    Str(String),
    Bool(bool),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    Guid(String),
    Char(char),
    Nil,
    Bytes(Vec<u8>),
    SecureString(Vec<u8>),
    Version(String),
    DateTime(String), // Store as string for now
    TimeSpan(String), // Store as string for now
    // Double/Single/Decimal keep their lexical text: the enum must stay Eq+Hash+Ord
    // (it backs the serializer's RefId map), which f64/f32 can't.
    Double(String),
    Single(String),
    Decimal(String),
    Int16(i16),
    UInt16(u16),
    Byte(u8),
    SByte(i8),
    Uri(String),
    ScriptBlock(String),
    Xml(String),
}

impl Debug for PsPrimitiveValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Str(v) => f.debug_tuple("Str").field(v).finish(),
            Self::Bool(v) => f.debug_tuple("Bool").field(v).finish(),
            Self::I32(v) => f.debug_tuple("I32").field(v).finish(),
            Self::U32(v) => f.debug_tuple("U32").field(v).finish(),
            Self::I64(v) => f.debug_tuple("I64").field(v).finish(),
            Self::U64(v) => f.debug_tuple("U64").field(v).finish(),
            Self::Guid(v) => f.debug_tuple("Guid").field(v).finish(),
            Self::Char(v) => f.debug_tuple("Char").field(v).finish(),
            Self::Nil => f.write_str("Nil"),
            Self::Bytes(v) => f.debug_tuple("Bytes").field(v).finish(),
            Self::SecureString(b) => write!(f, "SecureString(<{} bytes redacted>)", b.len()),
            Self::Version(v) => f.debug_tuple("Version").field(v).finish(),
            Self::DateTime(v) => f.debug_tuple("DateTime").field(v).finish(),
            Self::TimeSpan(v) => f.debug_tuple("TimeSpan").field(v).finish(),
            Self::Double(v) => f.debug_tuple("Double").field(v).finish(),
            Self::Single(v) => f.debug_tuple("Single").field(v).finish(),
            Self::Decimal(v) => f.debug_tuple("Decimal").field(v).finish(),
            Self::Int16(v) => f.debug_tuple("Int16").field(v).finish(),
            Self::UInt16(v) => f.debug_tuple("UInt16").field(v).finish(),
            Self::Byte(v) => f.debug_tuple("Byte").field(v).finish(),
            Self::SByte(v) => f.debug_tuple("SByte").field(v).finish(),
            Self::Uri(v) => f.debug_tuple("Uri").field(v).finish(),
            Self::ScriptBlock(v) => f.debug_tuple("ScriptBlock").field(v).finish(),
            Self::Xml(v) => f.debug_tuple("Xml").field(v).finish(),
        }
    }
}

impl Display for PsPrimitiveValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Str(s)
            | Self::Guid(s)
            | Self::Version(s)
            | Self::DateTime(s)
            | Self::TimeSpan(s)
            | Self::Double(s)
            | Self::Single(s)
            | Self::Decimal(s)
            | Self::Uri(s)
            | Self::ScriptBlock(s)
            | Self::Xml(s) => write!(f, "{s}"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::I32(i) => write!(f, "{i}"),
            Self::U32(u) => write!(f, "{u}"),
            Self::I64(i) => write!(f, "{i}"),
            Self::U64(u) => write!(f, "{u}"),
            Self::Char(c) => write!(f, "{c}"),
            Self::Nil => write!(f, ""), // PowerShell $null stringifies to empty string
            Self::Bytes(_bytes) => write!(f, "System.Byte[]"),
            Self::SecureString(_bytes) => write!(f, "System.Security.SecureString"),
            Self::Int16(i) => write!(f, "{i}"),
            Self::UInt16(u) => write!(f, "{u}"),
            Self::Byte(b) => write!(f, "{b}"),
            Self::SByte(i) => write!(f, "{i}"),
        }
    }
}

impl From<()> for PsPrimitiveValue {
    fn from(_value: ()) -> Self {
        Self::Nil
    }
}

impl From<uuid::Uuid> for PsPrimitiveValue {
    fn from(guid: uuid::Uuid) -> Self {
        Self::Guid(super::known_types::format_guid(guid))
    }
}

impl From<&str> for PsPrimitiveValue {
    fn from(s: &str) -> Self {
        Self::Str(s.to_string())
    }
}

impl From<String> for PsPrimitiveValue {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl From<bool> for PsPrimitiveValue {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<i32> for PsPrimitiveValue {
    fn from(i: i32) -> Self {
        Self::I32(i)
    }
}
impl From<u32> for PsPrimitiveValue {
    fn from(u: u32) -> Self {
        Self::U32(u)
    }
}

impl From<i64> for PsPrimitiveValue {
    fn from(i: i64) -> Self {
        Self::I64(i)
    }
}

impl From<char> for PsPrimitiveValue {
    fn from(c: char) -> Self {
        Self::Char(c)
    }
}

impl From<u64> for PsPrimitiveValue {
    fn from(u: u64) -> Self {
        Self::U64(u)
    }
}

impl From<Vec<u8>> for PsPrimitiveValue {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes)
    }
}

impl From<&[u8]> for PsPrimitiveValue {
    fn from(bytes: &[u8]) -> Self {
        Self::Bytes(bytes.to_vec())
    }
}
