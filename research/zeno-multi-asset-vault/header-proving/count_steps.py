"""Lets a copy of the interpreter wasmi 2.0.6 count its steps by function, for `steps`.

    count_steps.py <copy of the crate wasmi>

A step is one of the interpreter's own operators, and what a proof of a call costs follows from their number. Often one
does the work of several of the module's operators, so neither the gas nor wasmi's fuel tells it.
"""
from pathlib import Path
import sys

LOOP = "src/engine/executor/handler/dispatch/backend/loop.rs"
ENTER = "src/engine/executor/handler/exec.rs"
CHANGES = {
    LOOP: ("""                                OpCode::$camel_case => {
""", """                                OpCode::$camel_case => {
                                    crate::steps::step(stringify!($camel_case).starts_with("Return"));
"""),
    ENTER: ("""        let crate::ir::decode::CallInternal { params, func } = unsafe { args.decode_op() };
""", """        let crate::ir::decode::CallInternal { params, func } = unsafe { args.decode_op() };
        crate::steps::enter(usize::from(func));
"""),
}
COUNT = """
/// How often each function ran, and the steps in it.
pub mod steps {
    use alloc::vec::Vec;
    use core::mem::take;

    #[derive(Clone, Copy, Debug, Default)]
    pub struct Function {
        pub at: usize,
        pub calls: u64,
        pub steps: u64,
    }

    struct Count {
        functions: Vec<Function>,
        running: Vec<usize>,
    }

    static COUNT: spin::Mutex<Count> = spin::Mutex::new(Count { functions: Vec::new(), running: Vec::new() });

    impl Count {
        fn enter(&mut self, at: usize) {
            let place = self.functions.iter().position(|function| function.at == at);
            let place = place.unwrap_or_else(|| {
                self.functions.push(Function { at, ..Function::default() });
                self.functions.len() - 1
            });
            self.functions[place].calls += 1;
            self.running.push(place);
        }
    }

    pub(crate) fn enter(at: usize) {
        COUNT.lock().enter(at);
    }

    /// The function that the host calls has the place 0.
    pub(crate) fn step(ends: bool) {
        let mut count = COUNT.lock();
        if count.running.is_empty() {
            count.enter(0);
        }
        let place = *count.running.last().expect("a function that runs");
        count.functions[place].steps += 1;
        if ends {
            count.running.pop();
        }
    }

    /// What has run since the last time.
    pub fn counted() -> Vec<Function> {
        take(&mut COUNT.lock().functions)
    }
}
"""


def main(crate):
    for name, (old, new) in CHANGES.items():
        path = Path(crate) / name
        text = path.read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise SystemExit(f"{name} is another one")
        path.write_text(text.replace(old, new), encoding="utf-8")
    with (Path(crate) / "src/lib.rs").open("a", encoding="utf-8") as library:
        library.write(COUNT)


if __name__ == "__main__":
    main(sys.argv[1])
