//! Rule expressions (CEL, design §14.1 Rules) and their bytecode: any source compiles or is refused cleanly, any
//! bytes load as a program or are refused cleanly, and whatever loads runs to an answer or a refusal within its
//! budget. A program's bytes load back to the same program, which gives the same answers.
#![no_main]

use std::collections::BTreeMap;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use teisync_schema::cel::{Input, Program, Val};

/// One op of every value type, as a rule sees it.
static INPUTS: LazyLock<[Input; 2]> = LazyLock::new(|| {
    let new = BTreeMap::from([
        ("work".to_owned(), Val::Str("brakes".into())),
        ("empty".to_owned(), Val::Str(String::new())),
        ("signature".to_owned(), Val::Bytes(vec![7; 64])),
        ("n".to_owned(), Val::Int(i64::MAX)),
        ("neg".to_owned(), Val::Int(i64::MIN)),
        ("x".to_owned(), Val::Double(f64::NAN)),
        ("ok".to_owned(), Val::Bool(true)),
        ("none".to_owned(), Val::Null),
        ("tags".to_owned(), Val::List(vec![Val::Str("a".into()), Val::Int(1), Val::List(vec![Val::Null])])),
        ("meta".to_owned(), Val::Map(BTreeMap::from([("k".to_owned(), Val::Double(0.5))]))),
    ]);
    [Input::new(4, "0123456789abcdef0123456789abcdef".into(), new), Input::new(1, String::new(), BTreeMap::new())]
});

const OPS: [&str; 4] = ["create", "update", "delete", ""];

/// Runs `p` on every input and op, twice: the same answer each time (no state, no randomness).
fn answers(p: &Program) -> Vec<String> {
    let mut out = Vec::new();
    for input in INPUTS.iter() {
        for op in OPS {
            let a = format!("{:?}", p.eval(op, input));
            assert_eq!(format!("{:?}", p.eval(op, input)), a, "a rule answers the same twice");
            out.push(a);
        }
    }
    out
}

/// A loaded program writes bytes that load to a program writing the same bytes and giving the same answers.
fn round_trips(p: &Program) {
    let bytes = p.to_bytes();
    let again = Program::from_bytes(&bytes).expect("a program's own bytes load");
    assert_eq!(again.to_bytes(), bytes);
    assert_eq!(again.reads_role(), p.reads_role());
    assert_eq!(answers(&again), answers(p));
    let _ = p.to_string();
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else { return };
    if which % 2 == 0 {
        let Ok(source) = std::str::from_utf8(rest) else { return };
        if let Ok(p) = Program::compile(source) {
            round_trips(&p);
        }
    } else if let Ok(p) = Program::from_bytes(rest) {
        // `from_bytes` checks what it loads (ranges, forward jumps, stack depth) so that any program it takes runs
        // without a panic: bytecode that didn't come from `compile`.
        round_trips(&p);
    }
});
