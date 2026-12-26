//! Runs one call of a Zeno contract again, as the proof of a domain's batch would: from the root of the domain's state,
//! the contract's module, the call's frame and a proof of every value that the call needs.
//!
//! Zeno has no such program in a release yet. This one does the parts that cost the most, to measure them. It hashes the
//! module and compares it with the state's, runs it in the interpreter that Zeno has chosen, checks the proof of each
//! value and works out the root that the call leads to. It leaves out what the runtime checks besides: the deposit, the
//! outbox, the events, the charges for them and the new value of the quota, which it takes as given.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "recorded")]
extern crate std;

#[cfg(feature = "recorded")]
pub mod recorded;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use sha3::{Digest, Sha3_256};
use state_tree::{Hash, Tree};
use wasmi::{
    Caller, CompilationMode, Config, Engine, Error, Linker, Memory, Module, Store, TypedFunc,
};

/// The most frames and bytes of the interpreter's stack, twice what the gas table lets a contract use.
const FRAMES: usize = 1_024;
const STACK: usize = 16 << 20;
const LONGEST_KEY: usize = 256;
const CODE_HASH: [u8; 2] = [0, 1];
const QUOTA: [u8; 2] = [0, 5];
/// The length of a value that is not there.
pub const ABSENT: u32 = u32::MAX;

/// The gas table's prices of what the host does for a contract.
#[derive(Clone, Copy, Debug)]
pub struct Prices {
    /// A page of memory at the start.
    pub page: u64,
    /// A read, and each 32 bytes of what it finds.
    pub read: u64,
    pub read_word: u64,
    /// The first time that a call asks for a key.
    pub witness: u64,
}

pub struct Call<'a> {
    pub prices: Prices,
    pub contract: Hash,
    pub frame: &'a [u8],
    pub budget: u64,
    /// For each key of the state: its path, the value's length or `ABSENT`, the value, the proof's length, the proof.
    pub proofs: &'a [u8],
    /// The quota's new value, if the call changes it.
    pub quota: Option<&'a [u8]>,
}

pub struct Outcome {
    /// What the interpreter's part of the call used.
    pub gas: u64,
    /// What the contract hands to the runtime.
    pub result: Vec<u8>,
    /// The root of the state after the call.
    pub root: Hash,
}

struct Host {
    prices: Prices,
    contract: Hash,
    values: BTreeMap<Hash, Option<Vec<u8>>>,
    witnessed: BTreeSet<Hash>,
    own: Option<Own>,
}

/// What the host uses of the instance.
#[derive(Clone, Copy)]
struct Own {
    memory: Memory,
    gas: TypedFunc<(), i64>,
    set_gas: TypedFunc<i64, ()>,
}

/// The path of a contract's key in the state.
pub fn path(contract: &Hash, key: &[u8]) -> Hash {
    let mut hash = Sha3_256::new();
    hash.update(contract);
    hash.update(key);
    hash.finalize().into()
}

fn charge(caller: &mut Caller<'_, Host>, own: Own, cost: u64) -> Result<(), Error> {
    let left = own.gas.call(&mut *caller, ())?;
    let rest = left.checked_sub_unsigned(cost).filter(|rest| *rest >= 0);
    let rest = rest.ok_or_else(|| Error::new("out of gas"))?;
    own.set_gas.call(caller, rest)
}

fn read(
    mut caller: Caller<'_, Host>,
    key: u32,
    key_len: u32,
    out: u32,
    out_len: u32,
) -> Result<i64, Error> {
    let own = caller.data().own.expect("an instance");
    let prices = caller.data().prices;
    charge(&mut caller, own, prices.read)?;
    let mut name = [0; LONGEST_KEY];
    let name = name
        .get_mut(..key_len as usize)
        .ok_or_else(|| Error::new("a long key"))?;
    own.memory.read(&caller, key as usize, name)?;
    let path = path(&caller.data().contract, name);
    if caller.data_mut().witnessed.insert(path) {
        charge(&mut caller, own, prices.witness)?;
    }
    let value = caller.data().values.get(&path);
    let Some(value) = value.expect("a proof of the value").clone() else {
        return Ok(-1);
    };
    charge(
        &mut caller,
        own,
        prices.read_word * value.len().div_ceil(32) as u64,
    )?;
    if value.len() > out_len as usize {
        return Ok(-2);
    }
    own.memory.write(&mut caller, out as usize, &value)?;
    Ok(value.len() as i64)
}

fn config(lazy: bool) -> Config {
    let mut config = Config::default();
    config
        .wasm_mutable_global(true)
        .wasm_sign_extension(false)
        .wasm_saturating_float_to_int(false)
        .wasm_multi_value(false)
        .wasm_multi_memory(false)
        .wasm_bulk_memory(false)
        .wasm_reference_types(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .wasm_custom_page_sizes(false)
        .wasm_wide_arithmetic(false)
        .floats(false)
        .consume_fuel(false)
        .allow_start_fn(false)
        .compilation_mode(if lazy {
            CompilationMode::LazyTranslation
        } else {
            CompilationMode::Eager
        })
        .set_max_recursion_depth(FRAMES)
        .set_max_stack_height(STACK);
    config
}

/// A contract's module, ready to run. A batch prepares each module once, for all of its calls.
pub struct Prepared {
    engine: Engine,
    module: Module,
    hash: Hash,
}

impl Prepared {
    /// `module` has the counters of gas that Zeno puts into it. With `lazy` the interpreter translates a function when
    /// something calls it first, and otherwise all of them at once.
    pub fn new(module: &[u8], lazy: bool) -> Self {
        let engine = Engine::new(&config(lazy));
        Self {
            module: Module::new(&engine, module).expect("a module"),
            engine,
            hash: Sha3_256::digest(module).into(),
        }
    }
}

/// Runs the module. Everything that can go wrong in a call ends the program, since only calls that succeed are here.
fn interpret(
    prepared: &Prepared,
    call: &Call,
    values: BTreeMap<Hash, Option<Vec<u8>>>,
) -> (u64, Vec<u8>) {
    let Prepared { engine, module, .. } = prepared;
    let host = Host {
        prices: call.prices,
        contract: call.contract,
        values,
        witnessed: BTreeSet::new(),
        own: None,
    };
    let mut store = Store::new(engine, host);
    let mut linker = Linker::new(engine);
    linker
        .func_wrap("env", "storage_read", read)
        .expect("a new name");
    let stop =
        |_: i32, _: i32, _: i32| -> Result<(), Error> { Err(Error::new("the contract gave up")) };
    linker.func_wrap("env", "abort", stop).expect("a new name");
    let instance = linker
        .instantiate_and_start(&mut store, module)
        .expect("an instance");
    let own = Own {
        memory: instance.get_memory(&store, "memory").expect("its memory"),
        gas: instance
            .get_typed_func(&store, "__zenon_gas_get")
            .expect("its counter of gas"),
        set_gas: instance
            .get_typed_func(&store, "__zenon_gas_set")
            .expect("its counter of gas"),
    };
    store.data_mut().own = Some(own);
    let start = call.budget - call.prices.page * own.memory.size(&store);
    own.set_gas
        .call(&mut store, start as i64)
        .expect("gas to set");
    own.memory
        .write(&mut store, 0, call.frame)
        .expect("room for the frame");
    let run = instance
        .get_typed_func::<(i32, i32), i64>(&store, "run")
        .expect("its entry");
    let returned = run
        .call(&mut store, (0, call.frame.len() as i32))
        .expect("a call that ends well");
    let returned = u64::try_from(returned).expect("a call that succeeds");
    let mut result = alloc::vec![0; returned as u32 as usize];
    own.memory
        .read(&store, (returned >> 32) as usize, &mut result)
        .expect("its result");
    let left = own.gas.call(&mut store, ()).expect("the gas that is left");
    (call.budget - left as u64, result)
}

/// Splits off a part that its length in four bytes precedes, or nothing for `ABSENT`.
fn part<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = bytes.split_first_chunk().expect("a length");
    let length = u32::from_be_bytes(*length);
    let (part, rest) = rest.split_at(if length == ABSENT { 0 } else { length as usize });
    *bytes = rest;
    (length != ABSENT).then_some(part)
}

/// What the contract writes: a result begins with its version, the input's number and the list of the writes.
pub fn writes<'a>(result: &'a [u8], contract: &Hash) -> Vec<(Hash, Option<&'a [u8]>)> {
    let (count, mut rest) = result[10..].split_first_chunk().expect("a count");
    let count = u32::from_be_bytes(*count);
    let entries = (0..count).map(|_| {
        let key = part(&mut rest).expect("a key");
        (path(contract, key), part(&mut rest))
    });
    entries.collect()
}

/// Runs the call on the state with this root.
pub fn run(prepared: &Prepared, root: Hash, call: &Call) -> Outcome {
    let mut tree = Tree::closed(root);
    let mut values = BTreeMap::new();
    let mut rest = call.proofs;
    while let Some((path, more)) = rest.split_first_chunk() {
        rest = more;
        let (value, proof) = (part(&mut rest), part(&mut rest).expect("a proof"));
        tree.open(path, value, proof).expect("a proof of the value");
        values.insert(*path, value.map(<[u8]>::to_vec));
    }
    let deployed = values.get(&path(&call.contract, &CODE_HASH));
    let deployed = deployed.expect("a proof of the module's hash").as_deref();
    assert_eq!(deployed, Some(&prepared.hash[..]), "another module");
    let (gas, result) = interpret(prepared, call, values);
    let mut changed = writes(&result, &call.contract);
    if let Some(quota) = call.quota {
        changed.push((path(&call.contract, &QUOTA), Some(quota)));
    }
    let changed = changed.iter().map(|(path, value)| (path, *value));
    tree.apply(changed).expect("proofs of what the call writes");
    Outcome {
        gas,
        result,
        root: tree.root(),
    }
}
