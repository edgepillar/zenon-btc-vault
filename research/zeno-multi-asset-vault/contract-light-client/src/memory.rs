//! Copying, filling and comparing memory.
//!
//! The compiler calls these for every value that it moves. Its own versions are
//! made for long stretches and take 3 KB of the module, which every call pays
//! for. The contract mostly moves some thirty to three hundred bytes, or compares
//! thirty-two. The interpreter works for the gas counter in each turn of a loop, so
//! the loops take as much as they can in one. The end comes first, in one piece that
//! may reach into the last turn's, so no single bytes remain.
//!
//! The crate has the attribute `no_builtins`, or the compiler would turn these
//! loops into calls of themselves.

use core::ffi::c_void;

/// # Safety
///
/// Both stretches are the caller's, and have eight bytes.
#[inline(always)]
unsafe fn copy_8(target: *mut u8, from: *const u8) {
    // SAFETY: as the caller has promised.
    unsafe {
        let part = from.cast::<u64>().read_unaligned();
        target.cast::<u64>().write_unaligned(part);
    }
}

/// # Safety
///
/// Both stretches are the caller's, and have 32 bytes.
#[inline(always)]
unsafe fn copy_32(target: *mut u8, from: *const u8) {
    // SAFETY: as the caller has promised.
    unsafe {
        copy_8(target, from);
        copy_8(target.add(8), from.add(8));
        copy_8(target.add(16), from.add(16));
        copy_8(target.add(24), from.add(24));
    }
}

/// # Safety
///
/// As for C's `memcpy`: both stretches are the caller's and do not overlap.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
unsafe extern "C" fn memcpy(to: *mut c_void, from: *const c_void, length: usize) -> *mut c_void {
    let (mut target, mut from, mut left) = (to.cast::<u8>(), from.cast::<u8>(), length);
    // SAFETY: `left` bytes of both stretches are still to come.
    unsafe {
        if left >= 32 {
            copy_32(target.add(left - 32), from.add(left - 32));
            if left > 32 {
                loop {
                    copy_32(target, from);
                    (target, from, left) = (target.add(32), from.add(32), left - 32);
                    if left <= 32 {
                        break;
                    }
                }
            }
        } else if left >= 8 {
            copy_8(target.add(left - 8), from.add(left - 8));
            while left > 8 {
                copy_8(target, from);
                (target, from, left) = (target.add(8), from.add(8), left - 8);
            }
        } else if left >= 4 {
            let end = from.add(left - 4).cast::<u32>().read_unaligned();
            let start = from.cast::<u32>().read_unaligned();
            target.add(left - 4).cast::<u32>().write_unaligned(end);
            target.cast::<u32>().write_unaligned(start);
        } else {
            while left > 0 {
                left -= 1;
                target.add(left).write(from.add(left).read());
            }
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
    let (mut target, mut left) = (to.cast::<u8>(), length);
    let word = u64::from(byte as u8) * 0x0101_0101_0101_0101;
    // SAFETY: `left` bytes of the stretch are still to come.
    unsafe {
        if left >= 8 {
            target.add(left - 8).cast::<u64>().write_unaligned(word);
            while left > 8 {
                target.cast::<u64>().write_unaligned(word);
                (target, left) = (target.add(8), left - 8);
            }
        } else {
            while left > 0 {
                left -= 1;
                target.add(left).write(byte as u8);
            }
        }
    }
    to
}

/// # Safety
///
/// As for C's `memcmp`: both stretches are the caller's.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
unsafe extern "C" fn memcmp(one: *const c_void, other: *const c_void, length: usize) -> i32 {
    let (one, other) = (one.cast::<u8>(), other.cast::<u8>());
    let mut at = 0;
    // SAFETY: `at` stays below `length`.
    unsafe {
        while at + 8 <= length
            && one.add(at).cast::<u64>().read_unaligned()
                == other.add(at).cast::<u64>().read_unaligned()
        {
            at += 8;
        }
        while at < length {
            let difference = i32::from(one.add(at).read()) - i32::from(other.add(at).read());
            if difference != 0 {
                return difference;
            }
            at += 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use core::ptr::from_ref;

    /// Every place of a difference, and none, in stretches of every length up to
    /// three words.
    #[test]
    fn it_compares_as_slices_do() {
        let bytes: [u8; 32] = core::array::from_fn(|at| 3 * at as u8 + 7);
        for length in 0..=24 {
            for differs in 0..=length {
                for step in [1, 0x80, 0xff] {
                    let mut other = bytes;
                    other[differs] = other[differs].wrapping_add(step);
                    let (one, other) = (from_ref(&bytes).cast(), from_ref(&other).cast());
                    // SAFETY: `length` is below the arrays' lengths.
                    let found = [(one, other), (other, one)]
                        .map(|(one, other)| unsafe { super::memcmp(one, other, length) }.cmp(&0));
                    let (one, other) = (bytes[differs], bytes[differs].wrapping_add(step));
                    let expected = [one.cmp(&other), other.cmp(&one)];
                    let same = [core::cmp::Ordering::Equal; 2];
                    assert_eq!(found, if differs < length { expected } else { same });
                }
            }
        }
    }

    /// Every length and place that the word by word loops tell apart, with the
    /// stretches apart and over each other in both directions.
    #[test]
    fn they_copy_and_fill_as_slices_do() {
        let bytes: [u8; 64] = core::array::from_fn(|at| at as u8 + 1);
        for length in 0..=48 {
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
