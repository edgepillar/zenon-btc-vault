//! Memory for one call. Nothing is given back, since the module starts afresh in
//! every call.

use core::alloc::{GlobalAlloc, Layout};
use core::arch::wasm32::{memory_grow, memory_size};
use core::cell::Cell;

const PAGE: usize = 65_536;

/// The first free byte, and the end of the memory. Both are zero at first.
struct Heap {
    next: Cell<usize>,
    end: Cell<usize>,
}

// SAFETY: a module runs on one thread.
unsafe impl Sync for Heap {}

#[global_allocator]
static HEAP: Heap = Heap {
    next: Cell::new(0),
    end: Cell::new(0),
};

unsafe extern "C" {
    /// The end of the module's own data, where the linker puts it.
    static __heap_base: u8;
}

// SAFETY: every block lies above the one before it, in memory that nothing else
// uses.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if self.end.get() == 0 {
            self.next.set(&raw const __heap_base as usize);
            self.end.set(memory_size::<0>() * PAGE);
        }
        let start = self.next.get().next_multiple_of(layout.align());
        let next = start + layout.size();
        if next > self.end.get() {
            let pages = (next - self.end.get()).div_ceil(PAGE);
            if memory_grow::<0>(pages) == usize::MAX {
                return core::ptr::null_mut();
            }
            self.end.set(self.end.get() + pages * PAGE);
        }
        self.next.set(next);
        start as *mut u8
    }

    /// The memory starts as zeros, and no part of it is used twice.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the same as for `alloc`.
        unsafe { self.alloc(layout) }
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}
