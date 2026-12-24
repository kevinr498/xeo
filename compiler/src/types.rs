//! Concrete representation types. Width is semantic; all current native ABI
//! integer slots are 64-bit, with canonical sign/zero extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Integer {
    pub signed: bool,
    pub bits: u8,
}
impl Integer {
    pub const INT: Self = Self {
        signed: true,
        bits: 64,
    };
    pub fn from_name(name: &str) -> Option<Self> {
        let (signed, bits) = match name {
            "Int" | "Int64" => (true, 64),
            "Int8" => (true, 8),
            "Int16" => (true, 16),
            "Int32" => (true, 32),
            "UInt8" => (false, 8),
            "UInt16" => (false, 16),
            "UInt32" => (false, 32),
            "UInt64" => (false, 64),
            _ => return None,
        };
        Some(Self { signed, bits })
    }
    pub fn min(self) -> i128 {
        if self.signed {
            -(1i128 << (self.bits - 1))
        } else {
            0
        }
    }
    pub fn max(self) -> i128 {
        if self.signed {
            (1i128 << (self.bits - 1)) - 1
        } else {
            (1i128 << self.bits) - 1
        }
    }
    pub fn contains(self, value: i128) -> bool {
        value >= self.min() && value <= self.max()
    }
}
impl std::fmt::Display for Integer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if *self == Self::INT {
            write!(f, "Int")
        } else {
            write!(f, "{}Int{}", if self.signed { "" } else { "U" }, self.bits)
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primitive {
    Integer(Integer),
    Bool,
    String,
}
impl Primitive {
    pub fn from_name(name: &str) -> Option<Self> {
        if let Some(i) = Integer::from_name(name) {
            Some(Self::Integer(i))
        } else {
            match name {
                "Bool" => Some(Self::Bool),
                "String" => Some(Self::String),
                _ => None,
            }
        }
    }
    pub fn comparable(self) -> bool {
        matches!(self, Self::Integer(_) | Self::Bool)
    }
}
impl std::fmt::Display for Primitive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Integer(i) => write!(f, "{i}"),
            Self::Bool => write!(f, "Bool"),
            Self::String => write!(f, "String"),
        }
    }
}
/// The declaration name is unique in a closed source unit. No implicit
/// construction or representation reinterpretation is permitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Unit,
    Primitive(Primitive),
    Nominal { name: String, repr: Primitive },
    Struct { name: String, words: usize },
    Enum { name: String, words: usize },
    Array { element: Box<Type>, len: usize },
    Reference { mutable: bool, pointee: Box<Type> },
    Owned(Box<Type>),
    ArenaBox(Box<Type>),
    HeapBox(Box<Type>),
    HeapVec(Box<Type>),
}
impl Type {
    pub const INT: Self = Self::Primitive(Primitive::Integer(Integer::INT));
    pub const BOOL: Self = Self::Primitive(Primitive::Bool);
    pub const STRING: Self = Self::Primitive(Primitive::String);
    pub fn integer(&self) -> Option<Integer> {
        if let Self::Primitive(Primitive::Integer(i)) = self {
            Some(*i)
        } else {
            None
        }
    }
    pub fn words(&self) -> usize {
        match self {
            Self::Unit => 0,
            Self::Struct { words, .. } | Self::Enum { words, .. } => *words,
            Self::Array { element, len } => element.words() * len,
            _ => 1,
        }
    }
    pub fn aggregate(&self) -> bool {
        matches!(
            self,
            Self::Struct { .. } | Self::Enum { .. } | Self::Array { .. }
        )
    }
    pub fn affine(&self) -> bool {
        matches!(
            self,
            Self::Owned(_) | Self::ArenaBox(_) | Self::HeapBox(_) | Self::HeapVec(_)
        )
    }
    pub fn heap(&self) -> bool {
        matches!(self, Self::HeapBox(_) | Self::HeapVec(_))
    }
    pub fn arena(&self) -> bool {
        matches!(self, Self::ArenaBox(_))
    }
    pub fn heap_vec_descriptor(&self) -> Option<u8> {
        match self {
            Self::Primitive(Primitive::Bool)
            | Self::Nominal {
                repr: Primitive::Bool,
                ..
            } => Some(1),
            Self::Primitive(Primitive::Integer(i))
            | Self::Nominal {
                repr: Primitive::Integer(i),
                ..
            } => Some(i.bits + if i.signed { 128 } else { 0 }),
            _ => None,
        }
    }
    pub fn comparable(&self) -> bool {
        match self {
            Self::Primitive(p) => p.comparable(),
            Self::Nominal { repr, .. } => repr.comparable(),
            Self::Unit
            | Self::Struct { .. }
            | Self::Enum { .. }
            | Self::Array { .. }
            | Self::Reference { .. }
            | Self::Owned(_)
            | Self::ArenaBox(_)
            | Self::HeapBox(_)
            | Self::HeapVec(_) => false,
        }
    }
}
impl std::fmt::Display for Type {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unit => write!(f, "Unit"),
            Self::Array { element, len } => write!(f, "[{element};{len}]"),
            Self::Primitive(p) => write!(f, "{p}"),
            Self::Owned(inner) => write!(f, "Owned<{inner}>"),
            Self::ArenaBox(inner) => write!(f, "ArenaBox<{inner}>"),
            Self::HeapBox(inner) => write!(f, "HeapBox<{inner}>"),
            Self::HeapVec(inner) => write!(f, "HeapVec<{inner}>"),
            Self::Reference { mutable, pointee } => {
                write!(f, "&{}{pointee}", if *mutable { "mut " } else { "" })
            }
            Self::Nominal { name, .. } | Self::Struct { name, .. } | Self::Enum { name, .. } => {
                write!(f, "{name}")
            }
        }
    }
}
