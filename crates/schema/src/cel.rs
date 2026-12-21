//! CEL-syntax rule expressions (design §14.1 Rules): a small subset of [CEL](https://github.com/google/cel-spec),
//! compiled when the schema loads into a versioned bytecode ([`Program`]) that one bounded interpreter runs on the
//! server and on devices, so both give the same answer.
//!
//! ```toml
//! [collections.service.access]
//! create = ["mechanic"]
//! create_if = "size(new.signature) == 64 && new.work != ''"   # a signed entry, with its work said
//! ```
//!
//! - **What an expression sees.** One op at a time: `op` (`"create"`, `"update"` or `"delete"`), `role` (the
//!   author's role id), `record` (the record id as text; empty for kv ops), `new` (the
//!   values the op writes, by field name: a `Create`'s fields, or the one field an update writes; see
//!   [`crate::permits`]) and `changed` (the names of those fields). Never the record as stored: the server and each
//!   device may hold it at different points, and the answer must not depend on that. Not the author's account
//!   (in private spaces devices know an author by its identity key, not its account id) nor the space kind (a
//!   device may not know it yet when the server does).
//! - **The language.** `null`, booleans, integers, doubles, strings, bytes (`b"…"`), lists, maps; `! - * / % + -
//!   < <= > >= == != in && || ?:`; field access (`new.work`), indexing (`list[0]`, `map['k']`); `has(new.f)`,
//!   `size(x)` and `x.size()`, `s.startsWith(t)`, `s.endsWith(t)`, `s.contains(t)`. No macros or comprehensions, no
//!   regular expressions, no timestamps: nothing loops. `&&` and `||` go left to right. Any error (a missing field,
//!   a type that doesn't fit, an overflow) makes the expression refuse.
//! - **Bounds.** Source up to [`MAX_SOURCE`] bytes, at most [`MAX_CODE`] instructions and [`MAX_DEPTH`] nesting, and
//!   a stack that never goes over [`MAX_STACK`] (checked when it compiles and loads); a run has a cost budget
//!   ([`BUDGET`]: one per instruction, and one per 64 bytes and per element a comparison, `in`, `size` or a built
//!   value reads). Values from the op are read in place, never copied. Jumps only go forward, so a program runs at
//!   most once through.
//! - **Versions.** A program carries [`IR_VERSION`]; an interpreter refuses a version it doesn't know. Widening the
//!   language is a new version; the meaning of an existing one never changes.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

/// The bytecode's version.
pub const IR_VERSION: u16 = 1;
/// The longest expression, in bytes.
pub const MAX_SOURCE: usize = 1024;
/// The most instructions a program may have.
pub const MAX_CODE: usize = 512;
/// The deepest nesting an expression may have.
pub const MAX_DEPTH: usize = 32;
/// The deepest the stack may get.
pub const MAX_STACK: usize = 64;
/// What one run may cost.
pub const BUDGET: u64 = 4096;
/// The longest string or bytes value a run may build.
const MAX_BUILT: usize = 4096;

/// A value in an expression.
#[derive(Clone, PartialEq, Debug)]
pub enum Val {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A 64-bit integer.
    Int(i64),
    /// A double.
    Double(f64),
    /// Text.
    Str(String),
    /// Bytes.
    Bytes(Vec<u8>),
    /// A list.
    List(Vec<Val>),
    /// A map with text keys.
    Map(BTreeMap<String, Val>),
}

impl Val {
    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Double(_) => "double",
            Self::Str(_) => "string",
            Self::Bytes(_) => "bytes",
            Self::List(_) => "list",
            Self::Map(_) => "map",
        }
    }
}

/// What an expression runs against: one op of a change, built once and read in place.
#[derive(Clone, Debug)]
pub struct Input {
    role: u16,
    record: Val,
    new: Val,
    changed: Val,
}

/// The variables an expression can name, in the order the bytecode numbers them.
const VARS: [&str; 5] = ["op", "role", "record", "new", "changed"];

impl Input {
    /// An op by an author holding `role`, of record `record` (its id as text; empty for kv ops), writing `new`.
    pub fn new(role: u16, record: String, new: BTreeMap<String, Val>) -> Self {
        let changed = Val::List(new.keys().map(|k| Val::Str(k.clone())).collect());
        Self { role, record: Val::Str(record), new: Val::Map(new), changed }
    }
}

/// Why an expression didn't compile, or a program didn't load or run.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CelError {
    /// The expression doesn't read, or uses what the subset doesn't have.
    #[error("expression: {0}")]
    Syntax(String),
    /// The expression or program is over a bound.
    #[error("expression too large: {0}")]
    TooLarge(&'static str),
    /// The bytecode doesn't read, or is of a version this build doesn't know.
    #[error("rule bytecode: {0}")]
    Bytecode(String),
    /// The run failed: a type that doesn't fit, a missing field, an overflow, the budget.
    #[error("rule: {0}")]
    Eval(String),
}

/// One instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ins {
    /// Pushes constant n.
    Const(u16),
    /// Pushes variable n.
    Var(u8),
    /// Replaces a map with its entry named by constant n (an error when missing).
    Field(u16),
    /// Replaces a map with whether it has the entry named by constant n.
    Has(u16),
    /// Pops an index, replaces a list or map with the element.
    Index,
    Not,
    Neg,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    /// Pops a list or map, replaces a value with whether it is in it.
    In,
    Size,
    StartsWith,
    EndsWith,
    Contains,
    /// Collects the top n values into a list.
    List(u16),
    /// Collects the top 2n values (key, value) into a map.
    Map(u16),
    /// When the top is false, jumps to n keeping it; when true, pops it (`&&`). Anything else is an error.
    AndJump(u16),
    /// When the top is true, jumps to n keeping it; when false, pops it (`||`).
    OrJump(u16),
    /// Pops a bool; when false, jumps to n (`?:`).
    JumpIfFalse(u16),
    /// Jumps to n.
    Jump(u16),
    /// Checks the top is a bool, leaving it (the right side of `&&` and `||`).
    IsBool,
}

impl Ins {
    fn code(self) -> (u8, Option<u16>) {
        match self {
            Self::Const(n) => (1, Some(n)),
            Self::Var(n) => (2, Some(u16::from(n))),
            Self::Field(n) => (3, Some(n)),
            Self::Has(n) => (4, Some(n)),
            Self::Index => (5, None),
            Self::Not => (6, None),
            Self::Neg => (7, None),
            Self::Eq => (8, None),
            Self::Ne => (9, None),
            Self::Lt => (10, None),
            Self::Le => (11, None),
            Self::Gt => (12, None),
            Self::Ge => (13, None),
            Self::Add => (14, None),
            Self::Sub => (15, None),
            Self::Mul => (16, None),
            Self::Div => (17, None),
            Self::Mod => (18, None),
            Self::In => (19, None),
            Self::Size => (20, None),
            Self::StartsWith => (21, None),
            Self::EndsWith => (22, None),
            Self::Contains => (23, None),
            Self::List(n) => (24, Some(n)),
            Self::Map(n) => (25, Some(n)),
            Self::AndJump(n) => (26, Some(n)),
            Self::OrJump(n) => (27, Some(n)),
            Self::JumpIfFalse(n) => (28, Some(n)),
            Self::Jump(n) => (29, Some(n)),
            Self::IsBool => (30, None),
        }
    }

    fn from_code(op: u8, arg: Option<u16>) -> Option<Self> {
        let a = || arg;
        Some(match op {
            1 => Self::Const(a()?),
            2 => Self::Var(u8::try_from(a()?).ok()?),
            3 => Self::Field(a()?),
            4 => Self::Has(a()?),
            5 => Self::Index,
            6 => Self::Not,
            7 => Self::Neg,
            8 => Self::Eq,
            9 => Self::Ne,
            10 => Self::Lt,
            11 => Self::Le,
            12 => Self::Gt,
            13 => Self::Ge,
            14 => Self::Add,
            15 => Self::Sub,
            16 => Self::Mul,
            17 => Self::Div,
            18 => Self::Mod,
            19 => Self::In,
            20 => Self::Size,
            21 => Self::StartsWith,
            22 => Self::EndsWith,
            23 => Self::Contains,
            24 => Self::List(a()?),
            25 => Self::Map(a()?),
            26 => Self::AndJump(a()?),
            27 => Self::OrJump(a()?),
            28 => Self::JumpIfFalse(a()?),
            29 => Self::Jump(a()?),
            30 => Self::IsBool,
            _ => return None,
        })
    }

    fn has_arg(op: u8) -> bool {
        matches!(op, 1..=4 | 24..=29)
    }

    fn jump(self) -> Option<u16> {
        match self {
            Self::AndJump(n) | Self::OrJump(n) | Self::JumpIfFalse(n) | Self::Jump(n) => Some(n),
            _ => None,
        }
    }
}

/// A compiled expression: what the server and devices run.
#[derive(Clone, PartialEq, Debug)]
pub struct Program {
    version: u16,
    consts: Vec<Val>,
    code: Vec<Ins>,
}

impl Program {
    /// Compiles an expression.
    pub fn compile(source: &str) -> Result<Self, CelError> {
        if source.len() > MAX_SOURCE {
            return Err(CelError::TooLarge("the expression is over 1024 bytes"));
        }
        let tokens = lex(source)?;
        let mut p = Parser { tokens, at: 0, depth: 0 };
        let ast = p.expr()?;
        if p.at != p.tokens.len() {
            return Err(CelError::Syntax(format!("unexpected {}", p.tokens[p.at])));
        }
        let mut c = Compiler { prog: Self { version: IR_VERSION, consts: Vec::new(), code: Vec::new() } };
        c.emit_expr(&ast)?;
        if c.prog.code.len() > MAX_CODE {
            return Err(CelError::TooLarge("over 512 instructions"));
        }
        stack_depth(&c.prog.code)?;
        Ok(c.prog)
    }

    /// Whether it reads `role`: then two roles may get different answers.
    pub fn reads_role(&self) -> bool {
        self.code.contains(&Ins::Var(1))
    }

    /// Its bytes: the version, the constants and the code ([`Program::from_bytes`] reads them back).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_be_bytes());
        put_len(&mut out, self.consts.len());
        for c in &self.consts {
            put_val(&mut out, c);
        }
        put_len(&mut out, self.code.len());
        for i in &self.code {
            let (op, arg) = i.code();
            out.push(op);
            if let Some(a) = arg {
                out.extend_from_slice(&a.to_be_bytes());
            }
        }
        out
    }

    /// Reads a program, checking it: a known version, constants and variables that exist, jumps only forward and
    /// within the code, and the bounds.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CelError> {
        let bad = |m: &str| CelError::Bytecode(m.into());
        let mut r = Reader { b, at: 0 };
        let version = u16::from_be_bytes(r.take::<2>().ok_or_else(|| bad("short"))?);
        if version != IR_VERSION {
            return Err(CelError::Bytecode(format!("version {version}; this build runs {IR_VERSION}")));
        }
        let n = r.len().ok_or_else(|| bad("short"))?;
        let mut consts = Vec::new();
        for _ in 0..n {
            consts.push(r.val(0).ok_or_else(|| bad("a constant doesn't read"))?);
        }
        let n = r.len().ok_or_else(|| bad("short"))?;
        if n > MAX_CODE {
            return Err(CelError::TooLarge("over 512 instructions"));
        }
        let mut code = Vec::new();
        for _ in 0..n {
            let op = r.byte().ok_or_else(|| bad("short"))?;
            let arg = if Ins::has_arg(op) {
                Some(u16::from_be_bytes(r.take::<2>().ok_or_else(|| bad("short"))?))
            } else {
                None
            };
            code.push(Ins::from_code(op, arg).ok_or_else(|| bad("an unknown instruction"))?);
        }
        if r.at != b.len() {
            return Err(bad("bytes after the code"));
        }
        let prog = Self { version, consts, code };
        for (pc, i) in prog.code.iter().enumerate() {
            let ok = match *i {
                Ins::Const(n) | Ins::Field(n) | Ins::Has(n) => usize::from(n) < prog.consts.len(),
                Ins::Var(n) => usize::from(n) < VARS.len(),
                _ => i.jump().is_none_or(|t| usize::from(t) > pc && usize::from(t) <= prog.code.len()),
            };
            if !ok {
                return Err(bad("an instruction out of range"));
            }
        }
        stack_depth(&prog.code)?;
        Ok(prog)
    }

    /// Runs it against `input`, for an op that does `op` (`create`, `update` or `delete`): `Ok(true)` lets the op,
    /// `Ok(false)` refuses it, and an error refuses it too.
    pub fn eval(&self, op: &str, input: &Input) -> Result<bool, CelError> {
        match self.run(op, input)?.as_ref() {
            Val::Bool(b) => Ok(*b),
            v => Err(CelError::Eval(format!("the expression is a {}, not a bool", v.type_name()))),
        }
    }

    /// Runs the code. Values from the input stay borrowed; only what the program builds is new, and reading a value
    /// costs its size ([`weight`]).
    #[allow(clippy::too_many_lines)] // one arm per instruction
    fn run<'i>(&'i self, op: &str, input: &'i Input) -> Result<Cow<'i, Val>, CelError> {
        let err = |m: String| CelError::Eval(m);
        let mut stack: Vec<Cow<'i, Val>> = Vec::new();
        let mut cost: u64 = 0;
        let mut pc = 0;
        while pc < self.code.len() {
            let ins = self.code[pc];
            pc += 1;
            cost += 1;
            match ins {
                Ins::Const(n) => {
                    let c = self.consts.get(usize::from(n)).ok_or_else(|| err("no constant".into()))?;
                    stack.push(Cow::Borrowed(c));
                }
                Ins::Var(n) => stack.push(match n {
                    0 => Cow::Owned(Val::Str(op.to_string())),
                    1 => Cow::Owned(Val::Int(i64::from(input.role))),
                    2 => Cow::Borrowed(&input.record),
                    3 => Cow::Borrowed(&input.new),
                    4 => Cow::Borrowed(&input.changed),
                    _ => return Err(err("no variable".into())),
                }),
                Ins::Field(n) | Ins::Has(n) => {
                    let Some(Val::Str(name)) = self.consts.get(usize::from(n)) else {
                        return Err(err("no field name".into()));
                    };
                    let v = pop(&mut stack)?;
                    if let Ins::Has(_) = ins {
                        let Val::Map(m) = v.as_ref() else {
                            return Err(err(format!("`.{name}` on a {}", v.type_name())));
                        };
                        stack.push(Cow::Owned(Val::Bool(m.contains_key(name))));
                    } else {
                        stack.push(entry(v, name).ok_or_else(|| err(format!("no field `{name}`")))?);
                    }
                }
                Ins::Index => {
                    let i = pop(&mut stack)?;
                    let v = pop(&mut stack)?;
                    let got = match (v, i.as_ref()) {
                        (Cow::Borrowed(Val::List(l)), Val::Int(n)) => {
                            usize::try_from(*n).ok().and_then(|n| l.get(n)).map(Cow::Borrowed)
                        }
                        (Cow::Owned(Val::List(mut l)), Val::Int(n)) => {
                            usize::try_from(*n).ok().filter(|n| *n < l.len()).map(|n| Cow::Owned(l.swap_remove(n)))
                        }
                        (v @ (Cow::Borrowed(Val::Map(_)) | Cow::Owned(Val::Map(_))), Val::Str(k)) => entry(v, k),
                        (v, _) => return Err(err(format!("{}[{}]", v.type_name(), i.type_name()))),
                    };
                    stack.push(got.ok_or_else(|| err("no such element".into()))?);
                }
                Ins::Not => match pop(&mut stack)?.as_ref() {
                    Val::Bool(b) => stack.push(Cow::Owned(Val::Bool(!b))),
                    v => return Err(err(format!("!{}", v.type_name()))),
                },
                Ins::Neg => match pop(&mut stack)?.as_ref() {
                    Val::Int(n) => {
                        stack.push(Cow::Owned(Val::Int(n.checked_neg().ok_or_else(|| err("overflow".into()))?)));
                    }
                    Val::Double(d) => stack.push(Cow::Owned(Val::Double(-d))),
                    v => return Err(err(format!("-{}", v.type_name()))),
                },
                Ins::Eq | Ins::Ne => {
                    let b = pop(&mut stack)?;
                    let a = pop(&mut stack)?;
                    cost += weight(&a) + weight(&b);
                    let same = equal(&a, &b);
                    stack.push(Cow::Owned(Val::Bool(if ins == Ins::Eq { same } else { !same })));
                }
                Ins::Lt | Ins::Le | Ins::Gt | Ins::Ge => {
                    let b = pop(&mut stack)?;
                    let a = pop(&mut stack)?;
                    cost += weight(&a) + weight(&b);
                    let o = order(&a, &b).ok_or_else(|| err(format!("{} < {}", a.type_name(), b.type_name())))?;
                    stack.push(Cow::Owned(Val::Bool(match ins {
                        Ins::Lt => o.is_lt(),
                        Ins::Le => o.is_le(),
                        Ins::Gt => o.is_gt(),
                        _ => o.is_ge(),
                    })));
                }
                Ins::Add | Ins::Sub | Ins::Mul | Ins::Div | Ins::Mod => {
                    let b = pop(&mut stack)?;
                    let a = pop(&mut stack)?;
                    cost += weight(&a) + weight(&b);
                    stack.push(Cow::Owned(arith(ins, &a, &b)?));
                }
                Ins::In => {
                    let c = pop(&mut stack)?;
                    let v = pop(&mut stack)?;
                    cost += weight(&c) + weight(&v);
                    stack.push(Cow::Owned(Val::Bool(match c.as_ref() {
                        Val::List(l) => l.iter().any(|x| equal(x, &v)),
                        Val::Map(m) => matches!(v.as_ref(), Val::Str(k) if m.contains_key(k)),
                        c => return Err(err(format!("in {}", c.type_name()))),
                    })));
                }
                Ins::Size => {
                    let v = pop(&mut stack)?;
                    let n = match v.as_ref() {
                        Val::Str(s) => s.chars().count(),
                        Val::Bytes(b) => b.len(),
                        Val::List(l) => l.len(),
                        Val::Map(m) => m.len(),
                        v => return Err(err(format!("size({})", v.type_name()))),
                    };
                    cost += weight(&v);
                    stack.push(Cow::Owned(Val::Int(i64::try_from(n).unwrap_or(i64::MAX))));
                }
                Ins::StartsWith | Ins::EndsWith | Ins::Contains => {
                    let b = pop(&mut stack)?;
                    let a = pop(&mut stack)?;
                    let (Val::Str(s), Val::Str(t)) = (a.as_ref(), b.as_ref()) else {
                        return Err(err(format!("{}.startsWith({})", a.type_name(), b.type_name())));
                    };
                    cost += weight(&a) + weight(&b);
                    stack.push(Cow::Owned(Val::Bool(match ins {
                        Ins::StartsWith => s.starts_with(t.as_str()),
                        Ins::EndsWith => s.ends_with(t.as_str()),
                        _ => s.contains(t.as_str()),
                    })));
                }
                Ins::List(n) => {
                    let at = stack.len().checked_sub(usize::from(n)).ok_or_else(|| err("stack".into()))?;
                    let items = stack.split_off(at);
                    cost += items.iter().map(|v| weight(v)).sum::<u64>();
                    if cost > BUDGET {
                        return Err(err("over its cost budget".into()));
                    }
                    stack.push(Cow::Owned(Val::List(items.into_iter().map(Cow::into_owned).collect())));
                }
                Ins::Map(n) => {
                    let at = stack.len().checked_sub(2 * usize::from(n)).ok_or_else(|| err("stack".into()))?;
                    let kv = stack.split_off(at);
                    cost += kv.iter().map(|v| weight(v)).sum::<u64>();
                    if cost > BUDGET {
                        return Err(err("over its cost budget".into()));
                    }
                    let mut m = BTreeMap::new();
                    let mut it = kv.into_iter();
                    while let (Some(k), Some(v)) = (it.next(), it.next()) {
                        let Val::Str(k) = k.into_owned() else { return Err(err("map keys are strings".into())) };
                        m.insert(k, v.into_owned());
                    }
                    stack.push(Cow::Owned(Val::Map(m)));
                }
                Ins::AndJump(t) | Ins::OrJump(t) => {
                    let jump_on = matches!(ins, Ins::OrJump(_));
                    match stack.last().map(AsRef::as_ref) {
                        Some(Val::Bool(b)) if *b == jump_on => pc = usize::from(t),
                        Some(Val::Bool(_)) => {
                            stack.pop();
                        }
                        Some(v) => return Err(err(format!("{} in && or ||", v.type_name()))),
                        None => return Err(err("stack".into())),
                    }
                }
                Ins::JumpIfFalse(t) => match pop(&mut stack)?.as_ref() {
                    Val::Bool(true) => {}
                    Val::Bool(false) => pc = usize::from(t),
                    v => return Err(err(format!("{} ? :", v.type_name()))),
                },
                Ins::Jump(t) => pc = usize::from(t),
                Ins::IsBool => match stack.last().map(AsRef::as_ref) {
                    Some(Val::Bool(_)) => {}
                    Some(v) => return Err(err(format!("{} in && or ||", v.type_name()))),
                    None => return Err(err("stack".into())),
                },
            }
            if stack.len() > MAX_STACK {
                return Err(err("the stack is too deep".into()));
            }
            if cost > BUDGET {
                return Err(err("over its cost budget".into()));
            }
        }
        let v = pop(&mut stack)?;
        if !stack.is_empty() {
            return Err(err("stack".into()));
        }
        Ok(v)
    }
}

impl fmt::Display for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{} {} consts {} ins", self.version, self.consts.len(), self.code.len())
    }
}

/// The deepest the stack gets running `code`, refusing more than [`MAX_STACK`], a pop of an empty stack, two paths
/// that meet at different depths, and an end with other than one value. Jumps only go forward, so one pass in order
/// sees every path into an instruction before the instruction.
fn stack_depth(code: &[Ins]) -> Result<usize, CelError> {
    let bad = |m: &str| CelError::Bytecode(m.into());
    let mut at: Vec<Option<usize>> = vec![None; code.len() + 1];
    at[0] = Some(0);
    let mut deepest = 0;
    let meet = |at: &mut Vec<Option<usize>>, to: usize, d: usize| -> Result<(), CelError> {
        match at.get(to).copied().flatten() {
            Some(e) if e != d => Err(bad("paths meet at different stack depths")),
            _ => {
                if let Some(slot) = at.get_mut(to) {
                    *slot = Some(d);
                }
                Ok(())
            }
        }
    };
    for (pc, ins) in code.iter().enumerate() {
        let Some(d) = at[pc] else { continue };
        let (pops, pushes) = match *ins {
            Ins::Const(_) | Ins::Var(_) => (0, 1),
            Ins::Field(_) | Ins::Has(_) | Ins::Not | Ins::Neg | Ins::Size | Ins::IsBool => (1, 1),
            Ins::List(n) => (usize::from(n), 1),
            Ins::Map(n) => (2 * usize::from(n), 1),
            Ins::AndJump(t) | Ins::OrJump(t) => {
                // Taken, the value stays; else it is popped.
                if d == 0 {
                    return Err(bad("a jump on an empty stack"));
                }
                meet(&mut at, usize::from(t), d)?;
                meet(&mut at, pc + 1, d - 1)?;
                continue;
            }
            Ins::JumpIfFalse(t) => {
                let after = d.checked_sub(1).ok_or_else(|| bad("a jump on an empty stack"))?;
                meet(&mut at, usize::from(t), after)?;
                meet(&mut at, pc + 1, after)?;
                continue;
            }
            Ins::Jump(t) => {
                meet(&mut at, usize::from(t), d)?;
                continue;
            }
            _ => (2, 1),
        };
        let next = d.checked_sub(pops).ok_or_else(|| bad("a pop of an empty stack"))? + pushes;
        deepest = deepest.max(next);
        if deepest > MAX_STACK {
            return Err(CelError::TooLarge("the stack would go over 64 values"));
        }
        meet(&mut at, pc + 1, next)?;
    }
    if at[code.len()] != Some(1) {
        return Err(bad("a program that doesn't end with one value"));
    }
    Ok(deepest)
}

fn pop<'i>(stack: &mut Vec<Cow<'i, Val>>) -> Result<Cow<'i, Val>, CelError> {
    stack.pop().ok_or_else(|| CelError::Eval("stack".into()))
}

/// A map's entry, borrowed from a borrowed map.
fn entry<'i>(v: Cow<'i, Val>, name: &str) -> Option<Cow<'i, Val>> {
    match v {
        Cow::Borrowed(Val::Map(m)) => m.get(name).map(Cow::Borrowed),
        Cow::Owned(Val::Map(mut m)) => m.remove(name).map(Cow::Owned),
        _ => None,
    }
}

/// What reading a value costs: one per 64 bytes of text or bytes, one per element, nested ones included.
fn weight(v: &Val) -> u64 {
    match v {
        Val::Str(s) => u64::try_from(s.len() / 64).unwrap_or(u64::MAX),
        Val::Bytes(b) => u64::try_from(b.len() / 64).unwrap_or(u64::MAX),
        Val::List(l) => l.iter().map(|x| 1 + weight(x)).sum(),
        Val::Map(m) => m.iter().map(|(k, x)| 1 + u64::try_from(k.len() / 64).unwrap_or(u64::MAX) + weight(x)).sum(),
        _ => 0,
    }
}

/// Equality: numbers compare by value across int and double (exactly, as CEL does); other types only with their
/// own.
#[allow(clippy::float_cmp)]
fn equal(a: &Val, b: &Val) -> bool {
    match (a, b) {
        (Val::Int(x), Val::Double(y)) | (Val::Double(y), Val::Int(x)) => (*x as f64) == *y,
        (Val::List(x), Val::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(a, b)| equal(a, b)),
        (Val::Map(x), Val::Map(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| equal(v, w)))
        }
        _ => a == b,
    }
}

fn order(a: &Val, b: &Val) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Some(x.cmp(y)),
        (Val::Double(x), Val::Double(y)) => x.partial_cmp(y),
        (Val::Int(x), Val::Double(y)) => (*x as f64).partial_cmp(y),
        (Val::Double(x), Val::Int(y)) => x.partial_cmp(&(*y as f64)),
        (Val::Str(x), Val::Str(y)) => Some(x.cmp(y)),
        (Val::Bytes(x), Val::Bytes(y)) => Some(x.cmp(y)),
        (Val::Bool(x), Val::Bool(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

fn arith(ins: Ins, a: &Val, b: &Val) -> Result<Val, CelError> {
    let over = || CelError::Eval("overflow or division by zero".into());
    let long = || CelError::Eval("a value too long to build".into());
    Ok(match (ins, a, b) {
        (Ins::Add, Val::Int(x), Val::Int(y)) => Val::Int(x.checked_add(*y).ok_or_else(over)?),
        (Ins::Sub, Val::Int(x), Val::Int(y)) => Val::Int(x.checked_sub(*y).ok_or_else(over)?),
        (Ins::Mul, Val::Int(x), Val::Int(y)) => Val::Int(x.checked_mul(*y).ok_or_else(over)?),
        (Ins::Div, Val::Int(x), Val::Int(y)) => Val::Int(x.checked_div(*y).ok_or_else(over)?),
        (Ins::Mod, Val::Int(x), Val::Int(y)) => Val::Int(x.checked_rem(*y).ok_or_else(over)?),
        (Ins::Add, Val::Double(x), Val::Double(y)) => Val::Double(x + y),
        (Ins::Sub, Val::Double(x), Val::Double(y)) => Val::Double(x - y),
        (Ins::Mul, Val::Double(x), Val::Double(y)) => Val::Double(x * y),
        (Ins::Div, Val::Double(x), Val::Double(y)) => Val::Double(x / y),
        (Ins::Add, Val::Str(x), Val::Str(y)) if x.len() + y.len() <= MAX_BUILT => Val::Str(format!("{x}{y}")),
        (Ins::Add, Val::Bytes(x), Val::Bytes(y)) if x.len() + y.len() <= MAX_BUILT => {
            Val::Bytes([&x[..], &y[..]].concat())
        }
        (Ins::Add, Val::List(x), Val::List(y)) if x.len() + y.len() <= MAX_BUILT => {
            Val::List(x.iter().chain(y).cloned().collect())
        }
        (Ins::Add, Val::Str(_), Val::Str(_))
        | (Ins::Add, Val::Bytes(_), Val::Bytes(_))
        | (Ins::Add, Val::List(_), Val::List(_)) => {
            return Err(long());
        }
        (_, a, b) => return Err(CelError::Eval(format!("{ins:?} on {} and {}", a.type_name(), b.type_name()))),
    })
}

// ---- Encoding of constants ----

fn put_len(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
}

fn put_val(out: &mut Vec<u8>, v: &Val) {
    match v {
        // Constants are literals: lists and maps are built by instructions.
        Val::Null | Val::List(_) | Val::Map(_) => out.push(0),
        Val::Bool(b) => out.extend_from_slice(&[1, u8::from(*b)]),
        Val::Int(n) => {
            out.push(2);
            out.extend_from_slice(&n.to_be_bytes());
        }
        Val::Double(d) => {
            out.push(3);
            out.extend_from_slice(&d.to_bits().to_be_bytes());
        }
        Val::Str(s) => {
            out.push(4);
            put_len(out, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        Val::Bytes(b) => {
            out.push(5);
            put_len(out, b.len());
            out.extend_from_slice(b);
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let s = self.b.get(self.at..self.at + N)?;
        self.at += N;
        s.try_into().ok()
    }
    fn byte(&mut self) -> Option<u8> {
        self.take::<1>().map(|[b]| b)
    }
    fn len(&mut self) -> Option<usize> {
        usize::try_from(u32::from_be_bytes(self.take::<4>()?)).ok().filter(|n| *n <= MAX_SOURCE * 4)
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.len()?;
        let s = self.b.get(self.at..self.at + n)?.to_vec();
        self.at += n;
        Some(s)
    }
    fn val(&mut self, _depth: usize) -> Option<Val> {
        Some(match self.byte()? {
            0 => Val::Null,
            1 => Val::Bool(self.byte()? != 0),
            2 => Val::Int(i64::from_be_bytes(self.take::<8>()?)),
            3 => Val::Double(f64::from_bits(u64::from_be_bytes(self.take::<8>()?))),
            4 => Val::Str(String::from_utf8(self.bytes()?).ok()?),
            5 => Val::Bytes(self.bytes()?),
            _ => return None,
        })
    }
}

// ---- Lexer ----

#[derive(Clone, PartialEq, Debug)]
enum Tok {
    Int(i64),
    Double(f64),
    Str(String),
    Bytes(Vec<u8>),
    Ident(String),
    Punct(&'static str),
}

impl fmt::Display for Tok {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(n) => write!(f, "{n}"),
            Self::Double(d) => write!(f, "{d}"),
            Self::Str(s) => write!(f, "{s:?}"),
            Self::Bytes(_) => f.write_str("bytes"),
            Self::Ident(s) => write!(f, "`{s}`"),
            Self::Punct(p) => write!(f, "`{p}`"),
        }
    }
}

const PUNCT: [&str; 23] = [
    "&&", "||", "==", "!=", "<=", ">=", "<", ">", "!", "+", "-", "*", "/", "%", "?", ":", ".", ",", "(", ")", "[", "]",
    "{",
];

#[allow(clippy::many_single_char_names)] // a scanner: bytes, position, quote, char
fn lex(src: &str) -> Result<Vec<Tok>, CelError> {
    let syntax = |m: String| CelError::Syntax(m);
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit))
            {
                i += 1;
            }
            let text = &src[start..i];
            out.push(if text.contains('.') {
                Tok::Double(text.parse().map_err(|_| syntax(format!("number {text}")))?)
            } else {
                Tok::Int(text.parse().map_err(|_| syntax(format!("number {text} is too large")))?)
            });
        } else if c == b'"' || c == b'\'' || (c == b'b' && matches!(b.get(i + 1), Some(b'"' | b'\''))) {
            let bytes = c == b'b';
            if bytes {
                i += 1;
            }
            let q = b[i];
            i += 1;
            let mut s = Vec::new();
            loop {
                let Some(&ch) = b.get(i) else { return Err(syntax("a string that doesn't end".into())) };
                i += 1;
                match ch {
                    _ if ch == q => break,
                    b'\\' => {
                        let Some(&e) = b.get(i) else { return Err(syntax("a string that doesn't end".into())) };
                        i += 1;
                        s.push(match e {
                            b'n' => b'\n',
                            b't' => b'\t',
                            b'r' => b'\r',
                            b'\\' | b'"' | b'\'' => e,
                            _ => return Err(syntax(format!("escape \\{}", char::from(e)))),
                        });
                    }
                    _ => s.push(ch),
                }
            }
            out.push(if bytes {
                Tok::Bytes(s)
            } else {
                Tok::Str(String::from_utf8(s).map_err(|_| syntax("a string that isn't UTF-8".into()))?)
            });
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Tok::Ident(src[start..i].to_string()));
        } else if c == b'}' {
            out.push(Tok::Punct("}"));
            i += 1;
        } else if let Some(p) = PUNCT.iter().find(|p| src[i..].starts_with(**p)) {
            out.push(Tok::Punct(p));
            i += p.len();
        } else {
            return Err(syntax(format!("unexpected `{}`", src[i..].chars().next().unwrap_or(' '))));
        }
    }
    Ok(out)
}

// ---- Parser ----

#[derive(Clone, PartialEq, Debug)]
enum Ast {
    Lit(Val),
    Var(u8),
    Field(Box<Ast>, String),
    Has(Box<Ast>, String),
    Index(Box<Ast>, Box<Ast>),
    Unary(Ins, Box<Ast>),
    Binary(Ins, Box<Ast>, Box<Ast>),
    And(Box<Ast>, Box<Ast>),
    Or(Box<Ast>, Box<Ast>),
    Cond(Box<Ast>, Box<Ast>, Box<Ast>),
    Call(Ins, Vec<Ast>),
    List(Vec<Ast>),
    Map(Vec<(Ast, Ast)>),
}

struct Parser {
    tokens: Vec<Tok>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.at)
    }

    fn eat(&mut self, p: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Punct(q)) if *q == p) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, p: &str) -> Result<(), CelError> {
        if self.eat(p) {
            Ok(())
        } else {
            Err(CelError::Syntax(match self.peek() {
                Some(t) => format!("expected `{p}`, found {t}"),
                None => format!("expected `{p}` at the end"),
            }))
        }
    }

    fn deeper(&mut self) -> Result<(), CelError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(CelError::TooLarge("nested more than 32 deep"));
        }
        Ok(())
    }

    fn expr(&mut self) -> Result<Ast, CelError> {
        self.deeper()?;
        let cond = self.or()?;
        let out = if self.eat("?") {
            let then = self.or()?;
            self.expect(":")?;
            let other = self.expr()?;
            Ast::Cond(Box::new(cond), Box::new(then), Box::new(other))
        } else {
            cond
        };
        self.depth -= 1;
        Ok(out)
    }

    fn or(&mut self) -> Result<Ast, CelError> {
        let mut a = self.and()?;
        while self.eat("||") {
            a = Ast::Or(Box::new(a), Box::new(self.and()?));
        }
        Ok(a)
    }

    fn and(&mut self) -> Result<Ast, CelError> {
        let mut a = self.rel()?;
        while self.eat("&&") {
            a = Ast::And(Box::new(a), Box::new(self.rel()?));
        }
        Ok(a)
    }

    fn rel(&mut self) -> Result<Ast, CelError> {
        let mut a = self.add()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Punct("==")) => Ins::Eq,
                Some(Tok::Punct("!=")) => Ins::Ne,
                Some(Tok::Punct("<")) => Ins::Lt,
                Some(Tok::Punct("<=")) => Ins::Le,
                Some(Tok::Punct(">")) => Ins::Gt,
                Some(Tok::Punct(">=")) => Ins::Ge,
                Some(Tok::Ident(w)) if w == "in" => Ins::In,
                _ => return Ok(a),
            };
            self.at += 1;
            a = Ast::Binary(op, Box::new(a), Box::new(self.add()?));
        }
    }

    fn add(&mut self) -> Result<Ast, CelError> {
        let mut a = self.mul()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Punct("+")) => Ins::Add,
                Some(Tok::Punct("-")) => Ins::Sub,
                _ => return Ok(a),
            };
            self.at += 1;
            a = Ast::Binary(op, Box::new(a), Box::new(self.mul()?));
        }
    }

    fn mul(&mut self) -> Result<Ast, CelError> {
        let mut a = self.unary()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Punct("*")) => Ins::Mul,
                Some(Tok::Punct("/")) => Ins::Div,
                Some(Tok::Punct("%")) => Ins::Mod,
                _ => return Ok(a),
            };
            self.at += 1;
            a = Ast::Binary(op, Box::new(a), Box::new(self.unary()?));
        }
    }

    fn unary(&mut self) -> Result<Ast, CelError> {
        if self.eat("!") {
            self.deeper()?;
            let a = Ast::Unary(Ins::Not, Box::new(self.unary()?));
            self.depth -= 1;
            return Ok(a);
        }
        if self.eat("-") {
            self.deeper()?;
            // A negative literal folds into one constant.
            let a = match self.peek() {
                Some(Tok::Int(_) | Tok::Double(_)) => match self.member()? {
                    Ast::Lit(Val::Int(n)) => Ast::Lit(Val::Int(-n)),
                    Ast::Lit(Val::Double(d)) => Ast::Lit(Val::Double(-d)),
                    other => Ast::Unary(Ins::Neg, Box::new(other)),
                },
                _ => Ast::Unary(Ins::Neg, Box::new(self.unary()?)),
            };
            self.depth -= 1;
            return Ok(a);
        }
        self.member()
    }

    fn member(&mut self) -> Result<Ast, CelError> {
        let mut a = self.primary()?;
        loop {
            if self.eat(".") {
                let Some(Tok::Ident(name)) = self.peek().cloned() else {
                    return Err(CelError::Syntax("a field name after `.`".into()));
                };
                self.at += 1;
                if self.eat("(") {
                    let mut args = vec![a];
                    args.extend(self.args(")")?);
                    a = call(&name, args)?;
                } else {
                    a = Ast::Field(Box::new(a), name);
                }
            } else if self.eat("[") {
                let i = self.expr()?;
                self.expect("]")?;
                a = Ast::Index(Box::new(a), Box::new(i));
            } else {
                return Ok(a);
            }
        }
    }

    fn args(&mut self, end: &str) -> Result<Vec<Ast>, CelError> {
        let mut out = Vec::new();
        if self.eat(end) {
            return Ok(out);
        }
        loop {
            out.push(self.expr()?);
            if self.eat(end) {
                return Ok(out);
            }
            self.expect(",")?;
        }
    }

    fn primary(&mut self) -> Result<Ast, CelError> {
        let Some(t) = self.peek().cloned() else { return Err(CelError::Syntax("an expression ends early".into())) };
        self.at += 1;
        Ok(match t {
            Tok::Int(n) => Ast::Lit(Val::Int(n)),
            Tok::Double(d) => Ast::Lit(Val::Double(d)),
            Tok::Str(s) => Ast::Lit(Val::Str(s)),
            Tok::Bytes(b) => Ast::Lit(Val::Bytes(b)),
            Tok::Ident(w) => match w.as_str() {
                "true" => Ast::Lit(Val::Bool(true)),
                "false" => Ast::Lit(Val::Bool(false)),
                "null" => Ast::Lit(Val::Null),
                "has" => {
                    self.expect("(")?;
                    let arg = self.expr()?;
                    self.expect(")")?;
                    match arg {
                        Ast::Field(m, f) => Ast::Has(m, f),
                        _ => return Err(CelError::Syntax("has() takes a field: has(new.name)".into())),
                    }
                }
                _ if self.eat("(") => {
                    let args = self.args(")")?;
                    call(&w, args)?
                }
                _ => match VARS.iter().position(|v| *v == w) {
                    Some(i) => Ast::Var(u8::try_from(i).unwrap_or(u8::MAX)),
                    None => return Err(CelError::Syntax(format!("unknown name `{w}` ({})", VARS.join(", ")))),
                },
            },
            Tok::Punct("(") => {
                let e = self.expr()?;
                self.expect(")")?;
                e
            }
            Tok::Punct("[") => Ast::List(self.args("]")?),
            Tok::Punct("{") => {
                let mut entries = Vec::new();
                if !self.eat("}") {
                    loop {
                        let k = self.expr()?;
                        self.expect(":")?;
                        entries.push((k, self.expr()?));
                        if self.eat("}") {
                            break;
                        }
                        self.expect(",")?;
                    }
                }
                Ast::Map(entries)
            }
            t @ Tok::Punct(_) => return Err(CelError::Syntax(format!("unexpected {t}"))),
        })
    }
}

/// A function call, by name, with the receiver first for the method forms.
fn call(name: &str, args: Vec<Ast>) -> Result<Ast, CelError> {
    let (ins, n) = match name {
        "size" => (Ins::Size, 1),
        "startsWith" => (Ins::StartsWith, 2),
        "endsWith" => (Ins::EndsWith, 2),
        "contains" => (Ins::Contains, 2),
        _ => return Err(CelError::Syntax(format!("unknown function `{name}` (size, startsWith, endsWith, contains)"))),
    };
    if args.len() != n {
        return Err(CelError::Syntax(format!("{name} takes {} argument(s)", n - 1 + usize::from(name == "size"))));
    }
    Ok(Ast::Call(ins, args))
}

// ---- Code generation ----

struct Compiler {
    prog: Program,
}

impl Compiler {
    fn konst(&mut self, v: Val) -> Result<u16, CelError> {
        let i = if let Some(i) = self.prog.consts.iter().position(|c| *c == v && c.type_name() == v.type_name()) {
            i
        } else {
            self.prog.consts.push(v);
            self.prog.consts.len() - 1
        };
        u16::try_from(i).map_err(|_| CelError::TooLarge("too many constants"))
    }

    fn here(&self) -> Result<u16, CelError> {
        u16::try_from(self.prog.code.len()).map_err(|_| CelError::TooLarge("over 512 instructions"))
    }

    fn push(&mut self, i: Ins) -> Result<usize, CelError> {
        if self.prog.code.len() >= MAX_CODE {
            return Err(CelError::TooLarge("over 512 instructions"));
        }
        self.prog.code.push(i);
        Ok(self.prog.code.len() - 1)
    }

    /// Points the jump at `at` to the next instruction.
    fn land(&mut self, at: usize) -> Result<(), CelError> {
        let to = self.here()?;
        self.prog.code[at] = match self.prog.code[at] {
            Ins::AndJump(_) => Ins::AndJump(to),
            Ins::OrJump(_) => Ins::OrJump(to),
            Ins::JumpIfFalse(_) => Ins::JumpIfFalse(to),
            _ => Ins::Jump(to),
        };
        Ok(())
    }

    #[allow(clippy::many_single_char_names)] // one arm per node, its parts by letter
    fn emit_expr(&mut self, a: &Ast) -> Result<(), CelError> {
        match a {
            Ast::Lit(v) => {
                let k = self.konst(v.clone())?;
                self.push(Ins::Const(k))?;
            }
            Ast::Var(i) => {
                self.push(Ins::Var(*i))?;
            }
            Ast::Field(m, f) | Ast::Has(m, f) => {
                self.emit_expr(m)?;
                let k = self.konst(Val::Str(f.clone()))?;
                self.push(if matches!(a, Ast::Has(..)) { Ins::Has(k) } else { Ins::Field(k) })?;
            }
            Ast::Index(v, i) => {
                self.emit_expr(v)?;
                self.emit_expr(i)?;
                self.push(Ins::Index)?;
            }
            Ast::Unary(op, x) => {
                self.emit_expr(x)?;
                self.push(*op)?;
            }
            Ast::Binary(op, x, y) => {
                self.emit_expr(x)?;
                self.emit_expr(y)?;
                self.push(*op)?;
            }
            Ast::And(x, y) | Ast::Or(x, y) => {
                self.emit_expr(x)?;
                let j = self.push(if matches!(a, Ast::And(..)) { Ins::AndJump(0) } else { Ins::OrJump(0) })?;
                self.emit_expr(y)?;
                // The right side must be a bool too: `true && 3` is an error, as `3 && true` is.
                self.push(Ins::IsBool)?;
                self.land(j)?;
            }
            Ast::Cond(c, t, e) => {
                self.emit_expr(c)?;
                let j = self.push(Ins::JumpIfFalse(0))?;
                self.emit_expr(t)?;
                let k = self.push(Ins::Jump(0))?;
                self.land(j)?;
                self.emit_expr(e)?;
                self.land(k)?;
            }
            Ast::Call(op, args) => {
                for x in args {
                    self.emit_expr(x)?;
                }
                self.push(*op)?;
            }
            Ast::List(items) => {
                for x in items {
                    self.emit_expr(x)?;
                }
                let n = u16::try_from(items.len()).map_err(|_| CelError::TooLarge("a list too long"))?;
                self.push(Ins::List(n))?;
            }
            Ast::Map(entries) => {
                for (k, v) in entries {
                    self.emit_expr(k)?;
                    self.emit_expr(v)?;
                }
                let n = u16::try_from(entries.len()).map_err(|_| CelError::TooLarge("a map too long"))?;
                self.push(Ins::Map(n))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn input() -> Input {
        let mut new = BTreeMap::new();
        new.insert("work".into(), Val::Str("new chain".into()));
        new.insert("signature".into(), Val::Bytes(vec![7; 64]));
        new.insert("km".into(), Val::Int(120));
        new.insert("tags".into(), Val::List(vec![Val::Str("urgent".into())]));
        Input::new(4, "r1".into(), new)
    }

    fn eval(src: &str) -> Result<bool, CelError> {
        Program::compile(src)?.eval("create", &input())
    }

    #[test]
    fn evaluates_the_subset() {
        for (src, want) in [
            ("true", true),
            ("op == 'create' && role == 4", true),
            ("has(new.signature) && size(new.signature) == 64", true),
            ("has(new.ghost)", false),
            ("size(new.work) > 0 && new.work.startsWith('new')", true),
            ("new.work.endsWith('chain') && new.work.contains(' ')", true),
            ("'work' in changed && !('ghost' in changed)", true),
            ("changed == ['km', 'signature', 'tags', 'work']", true),
            ("new.km + 1 == 121 && new.km * 2 >= 240 && new.km / 7 == 17 && new.km % 7 == 1", true),
            ("new.km > 100.5 && -new.km < 0 && 1.5 + 1.5 == 3.0", true),
            ("'urgent' in new.tags && new.tags[0] == 'urgent' && new.tags.size() == 1", true),
            ("{'a': 1}['a'] == 1 && 'a' in {'a': 1}", true),
            ("role == 5 ? false : op != 'delete'", true),
            ("role == 4 ? new.km < 100 : true", false),
            ("false && new.ghost == 1", false),
            ("true || new.ghost == 1", true),
            ("b'x' == b'x' && null == null && 'it\\'s' == \"it's\"", true),
            ("record != '' && 'r' + '1' == record", true),
            ("-9223372036854775807 < 0 && -(1) == -1", true),
        ] {
            assert_eq!(eval(src), Ok(want), "{src}");
        }
    }

    #[test]
    fn errors_refuse() {
        for src in [
            "new.ghost == 1",
            "1 + 'a' == 2",
            "9223372036854775807 + 1 > 0",
            "new.km / 0 == 1",
            "new.tags[5] == 'x'",
            "1",
            "true && 1",
            "!new.km",
            "size(role) == 1",
        ] {
            assert!(matches!(eval(src), Err(CelError::Eval(_))), "{src}: {:?}", eval(src));
        }
    }

    #[test]
    fn refuses_what_it_does_not_have() {
        for src in [
            "",
            "new.tags.exists(t, t == 'x')",
            "matches(new.work, 'x')",
            "account == 'x'",
            "has(new)",
            "kind == 'workshop'",
            "1 +",
            "(true",
            "'open",
            "a.b.c",
            "new.work.size(1)",
        ] {
            assert!(matches!(Program::compile(src), Err(CelError::Syntax(_))), "{src}");
        }
        assert!(matches!(Program::compile(&"!".repeat(40).add_true()), Err(CelError::TooLarge(_))));
        assert!(matches!(Program::compile(&"1 + ".repeat(300).add_one()), Err(CelError::TooLarge(_))));
        assert!(matches!(Program::compile(&"x".repeat(MAX_SOURCE + 1)), Err(CelError::TooLarge(_))));
        // A list literal that would need more than 64 stack slots is refused when it compiles, not at every run.
        let list = (0..70).map(|i| format!("'a{i}'")).collect::<Vec<_>>().join(",");
        assert!(matches!(Program::compile(&format!("new.work in [{list}]")), Err(CelError::TooLarge(_))));
        let list = (0..60).map(|i| format!("'a{i}'")).collect::<Vec<_>>().join(",");
        assert_eq!(Program::compile(&format!("new.work in [{list}]")).unwrap().eval("create", &input()), Ok(false));
    }

    trait Tail {
        fn add_true(self) -> String;
        fn add_one(self) -> String;
    }
    impl Tail for String {
        fn add_true(self) -> String {
            self + "true"
        }
        fn add_one(self) -> String {
            self + "1 == 1"
        }
    }

    #[test]
    fn a_run_is_bounded() {
        // Big values cost what they read: comparing a long string many times runs out of budget.
        let mut new = BTreeMap::new();
        new.insert("blob".into(), Val::Str("x".repeat(8000)));
        let i = Input::new(4, String::new(), new);
        let src = vec!["new.blob == new.blob"; 40].join(" && ");
        let p = Program::compile(&src).unwrap();
        assert!(matches!(p.eval("create", &i), Err(CelError::Eval(m)) if m.contains("budget")));
        assert_eq!(Program::compile("new.blob == new.blob").unwrap().eval("create", &i), Ok(true));
        // Reading a field in place costs nothing for its size: a large op passes a rule that doesn't read it.
        let mut big = BTreeMap::new();
        big.insert("blob".into(), Val::Bytes(vec![0; 4 << 20]));
        big.insert("sig".into(), Val::Bytes(vec![1; 64]));
        let big = Input::new(4, String::new(), big);
        let p = Program::compile("has(new.sig) && size(new.sig) == 64 && has(new.blob) && 'blob' in changed").unwrap();
        assert_eq!(p.eval("create", &big), Ok(true));
        // Building a list out of it costs what it copies.
        assert!(Program::compile("[new.blob] != []").unwrap().eval("create", &big).is_err());
    }

    #[test]
    fn bytecode_round_trips_and_is_checked() {
        let p = Program::compile("has(new.signature) && size(new.work) > 0 ? role in [4, 5] : op == 'delete'").unwrap();
        let b = p.to_bytes();
        assert_eq!(Program::from_bytes(&b).unwrap(), p);
        assert_eq!(&b[..2], &IR_VERSION.to_be_bytes());
        // Another version, a truncated program, a jump backwards, trailing bytes: refused.
        let mut other = b.clone();
        other[1] = 9;
        assert!(matches!(Program::from_bytes(&other), Err(CelError::Bytecode(m)) if m.contains("version")));
        assert!(Program::from_bytes(&b[..b.len() - 1]).is_err());
        let mut extra = b.clone();
        extra.push(0);
        assert!(Program::from_bytes(&extra).is_err());
        let back =
            Program { version: IR_VERSION, consts: vec![Val::Bool(true)], code: vec![Ins::Const(0), Ins::Jump(0)] };
        assert!(matches!(Program::from_bytes(&back.to_bytes()), Err(CelError::Bytecode(_))));
        // Code whose stack doesn't add up is refused when it loads.
        let under = Program { version: IR_VERSION, consts: vec![], code: vec![Ins::Not] };
        assert!(matches!(Program::from_bytes(&under.to_bytes()), Err(CelError::Bytecode(_))));
        let two = Program { version: IR_VERSION, consts: vec![Val::Int(1)], code: vec![Ins::Const(0), Ins::Const(0)] };
        assert!(matches!(Program::from_bytes(&two.to_bytes()), Err(CelError::Bytecode(_))));
        // The same source compiles to the same bytes: the server and devices run the same program.
        assert_eq!(
            Program::compile("role == 4").unwrap().to_bytes(),
            Program::compile("role == 4").unwrap().to_bytes()
        );
    }
}
