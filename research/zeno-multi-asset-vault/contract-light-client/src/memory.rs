//! Copying and filling memory.
//!
//! The compiler calls these for every value that it moves. Its own versions are
//! made for long stretches and take 3 KB of the module, which every call pays
//! for. The contract mostly moves some thirty to three hundred bytes.
//!
//! The crate has the attribute `no_builtins`, or the compiler would turn these
//! loops into calls of themselves.

use core::ffi::c_void;

/// # Safety
///
/// As for C's `memcpy`: both stretches are the caller's and do not overlap.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
unsafe extern "C" fn memcpy(to: *mut c_void, from: *const c_void, length: usize) -> *mut c_void {
    let (target, from) = (to.cast::<u8>(), from.cast::<u8>());
    let mut at = 0;
    // SAFETY: `at` stays below `length`.
    unsafe {
        while at + 8 <= length {
            let part = from.add(at).cast::<u64>().read_unaligned();
            target.add(at).cast::<u64>().write_unaligned(part);
            at += 8;
        }
        while at < length {
            target.add(at).write(from.add(at).read());
            at += 1;
        }
    }
    to
}

/// # Safety
///
/// As for C's `memmove`: both stretches are the caller's and may overlap.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
unsafe extern "C" fn memmove(to: *mut c_void, from: *const c_void, length: usize) -> *mut c_void {
    let (target, from) = (to.cast::<u8>(), from.cast::<u8>());
    // SAFETY: the bytes ahead are read before they are written.
    unsafe {
        if target.cast_const() < from {
            for at in 0..length {
                target.add(at).write(from.add(at).read());
            }
        } else {
            for at in (0..length).rev() {
                target.add(at).write(from.add(at).read());
            }
        }
    }
    to
}

/// # Safety
///
/// As for C's `memset`: the stretch is the caller's.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
unsafe extern "C" fn memset(to: *mut c_void, byte: i32, length: usize) -> *mut c_void {
    let target = to.cast::<u8>();
    let word = u64::from(byte as u8) * 0x0101_0101_0101_0101;
    let mut at = 0;
    // SAFETY: `at` stays below `length`.
    unsafe {
        while at + 8 <= length {
            target.add(at).cast::<u64>().write_unaligned(word);
            at += 8;
        }
        while at < length {
            target.add(at).write(byte as u8);
            at += 1;
        }
    }
    to
}

#[cfg(test)]
mod tests {
    use core::ptr::from_ref;

    /// Every length and place that the word by word loops tell apart, with the
    /// stretches apart and over each other in both directions.
    #[test]
    fn they_copy_and_fill_as_slices_do() {
        let bytes: [u8; 64] = core::array::from_fn(|at| at as u8 + 1);
        for length in 0..=24 {
            for from in 0..=16 {
                for to in 0..=16 {
                    let (mut copied, mut moved, mut filled) = ([0; 64], bytes, bytes);
                    // SAFETY: both stretches lie in the arrays, and `copied` is
                    // another one than `bytes`.
                    unsafe {
                        let source = from_ref(&bytes).cast::<u8>().add(from).cast();
                        super::memcpy(copied.as_mut_ptr().add(to).cast(), source, length);
                        let start = moved.as_mut_ptr();
                        super::memmove(start.add(to).cast(), start.add(from).cast(), length);
                        super::memset(filled.as_mut_ptr().add(to).cast(), 0x1a5, length);
                    }
                    let mut expected = [0; 64];
                    expected[to..to + length].copy_from_slice(&bytes[from..from + length]);
                    assert_eq!(copied, expected);
                    let mut expected = bytes;
                    expected.copy_within(from..from + length, to);
                    assert_eq!(moved, expected);
                    let mut expected = bytes;
                    expected[to..to + length].fill(0xa5);
                    assert_eq!(filled, expected);
                }
            }
        }
    }
}
