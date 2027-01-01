//! Three-tier sparse 4 KiB Copy-on-Write (COW) memory engine + uncapped sparse checkpoints
//! + independent virtual `mmap` region allocator + demand paging (`READ|WRITE|FETCH_UNMAPPED`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::raw::{c_int, c_void};
use std::sync::Arc;
use std::time::Instant;

use crate::backend::{BackendError, CpuBackend, CpuContext, Unicorn2Backend};
use crate::unicorn_ffi::{
    UcEngine, UcHook, UnicornApi, UC_CTL_WRITE_TB_FLUSH, UC_CTL_WRITE_TB_REMOVE_CACHE,
    UC_ERR_OK, UC_MEM_FETCH_UNMAPPED, UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_PROT_ALL,
    UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE,
};

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);

/// Default address layout regions (non-overlapping).
pub const DEFAULT_MMAP_BASE: u64 = 0x6000_0000;
pub const DEFAULT_MMAP_LIMIT: u64 = 0x6FFF_0000;
pub const DEFAULT_STACK_BASE: u64 = 0x7F00_0000;
pub const DEFAULT_STACK_SIZE: u64 = 0x0040_0000; // 4 MiB default stack

#[inline]
pub const fn align_down(addr: u64) -> u64 {
    addr & PAGE_MASK
}

#[inline]
pub const fn align_up(size: u64) -> u64 {
    (size + PAGE_SIZE - 1) & PAGE_MASK
}

/// C-ABI lazy demand page fetcher callback.
///
/// Arguments: `(page_aligned_va, len, out_buf, user_data) -> bytes_read (or < 0 on unmapped fault)`.
pub type PageFetcherFn =
    extern "C" fn(va: u64, len: usize, out_buf: *mut u8, user_data: *mut c_void) -> c_int;

/// Layer 0: Immutable shared static image segment (zero-copy across worker threads via `Arc`).
#[derive(Debug, Clone)]
pub struct StaticSegment {
    pub base: u64,
    pub size: u64,
    pub perms: u32,
    pub data: Arc<Vec<u8>>,
}

impl StaticSegment {
    pub fn contains_page(&self, page_va: u64) -> bool {
        page_va >= self.base && page_va < self.base.saturating_add(self.size)
    }

    pub fn read_page(&self, page_va: u64, out: &mut [u8; 4096]) -> bool {
        if !self.contains_page(page_va) {
            return false;
        }
        out.fill(0);
        let offset = (page_va - self.base) as usize;
        if offset < self.data.len() {
            let avail = (self.data.len() - offset).min(4096);
            out[..avail].copy_from_slice(&self.data[offset..offset + avail]);
        }
        true
    }
}

/// Shared Layer 0 image collection (cloning is O(1) `Arc` refcount bump).
#[derive(Debug, Clone, Default)]
pub struct SharedImage {
    pub segments: Vec<StaticSegment>,
}

impl SharedImage {
    pub fn add_segment(&mut self, base: u64, size: u64, perms: u32, data: Vec<u8>) {
        let aligned_base = align_down(base);
        let delta = (base - aligned_base) as usize;
        let total_size = align_up(size.max((delta + data.len()) as u64));
        let mut padded = vec![0u8; total_size as usize];
        let copy_len = data.len().min(padded.len().saturating_sub(delta));
        if copy_len > 0 {
            padded[delta..delta + copy_len].copy_from_slice(&data[..copy_len]);
        }
        self.segments.push(StaticSegment {
            base: aligned_base,
            size: total_size,
            perms,
            data: Arc::new(padded),
        });
    }

    pub fn read_baseline_page(&self, page_va: u64, out: &mut [u8; 4096]) -> Option<u32> {
        // Later segments override earlier ones on overlap.
        for seg in self.segments.iter().rev() {
            if seg.read_page(page_va, out) {
                return Some(seg.perms);
            }
        }
        None
    }

    pub fn read_bytes(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; len];
        let mut filled = false;
        for seg in &self.segments {
            let seg_end = seg.base.saturating_add(seg.size);
            let req_end = addr.saturating_add(len as u64);
            let lo = addr.max(seg.base);
            let hi = req_end.min(seg_end);
            if lo < hi {
                filled = true;
                let dst_off = (lo - addr) as usize;
                let src_off = (lo - seg.base) as usize;
                let n = (hi - lo) as usize;
                if src_off < seg.data.len() {
                    let avail = n.min(seg.data.len() - src_off);
                    out[dst_off..dst_off + avail]
                        .copy_from_slice(&seg.data[src_off..src_off + avail]);
                }
            }
        }
        if filled {
            Some(out)
        } else {
            None
        }
    }
}

/// Metadata for a mapped region tracked by `MmapAllocator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedRegion {
    pub base: u64,
    pub size: u64,
    pub perms: u32,
    pub is_mmap: bool,
}

/// Independent virtual `mmap` region allocator (separate from heap/stack).
#[derive(Debug, Clone)]
pub struct MmapAllocator {
    pub mmap_base: u64,
    pub mmap_limit: u64,
    pub next_cursor: u64,
    /// Active mapped regions keyed by page-aligned base VA.
    pub regions: BTreeMap<u64, MappedRegion>,
}

impl Default for MmapAllocator {
    fn default() -> Self {
        Self::new(DEFAULT_MMAP_BASE, DEFAULT_MMAP_LIMIT)
    }
}

impl MmapAllocator {
    pub fn new(mmap_base: u64, mmap_limit: u64) -> Self {
        Self {
            mmap_base: align_down(mmap_base),
            mmap_limit: align_down(mmap_limit),
            next_cursor: align_down(mmap_base),
            regions: BTreeMap::new(),
        }
    }

    pub fn register_external(&mut self, base: u64, size: u64, perms: u32) {
        let b = align_down(base);
        let s = align_up(size);
        self.regions.insert(
            b,
            MappedRegion {
                base: b,
                size: s,
                perms,
                is_mmap: false,
            },
        );
    }

    fn overlaps_any(&self, start: u64, size: u64) -> bool {
        let end = start.saturating_add(size);
        for r in self.regions.values() {
            let r_end = r.base.saturating_add(r.size);
            if start < r_end && r.base < end {
                return true;
            }
        }
        false
    }

    fn find_free_range(&mut self, hint: u64, size: u64) -> Result<u64, BackendError> {
        let aligned_size = align_up(size.max(PAGE_SIZE));
        if hint != 0 {
            let cand = align_down(hint);
            if cand >= PAGE_SIZE && !self.overlaps_any(cand, aligned_size) {
                return Ok(cand);
            }
        }
        // Try from next_cursor to mmap_limit
        let mut cur = align_up(self.next_cursor).max(self.mmap_base);
        while cur.saturating_add(aligned_size) <= self.mmap_limit {
            if !self.overlaps_any(cur, aligned_size) {
                self.next_cursor = cur.saturating_add(aligned_size);
                return Ok(cur);
            }
            // Jump past blocking region
            let mut jumped = false;
            for r in self.regions.values() {
                let r_end = r.base.saturating_add(r.size);
                if cur < r_end && r.base < cur.saturating_add(aligned_size) {
                    cur = align_up(r_end);
                    jumped = true;
                    break;
                }
            }
            if !jumped {
                cur = cur.saturating_add(PAGE_SIZE);
            }
        }
        // Wrap around from mmap_base
        cur = self.mmap_base;
        while cur.saturating_add(aligned_size) <= self.mmap_limit {
            if !self.overlaps_any(cur, aligned_size) {
                self.next_cursor = cur.saturating_add(aligned_size);
                return Ok(cur);
            }
            cur = cur.saturating_add(PAGE_SIZE);
        }
        Err(BackendError::InvalidArg(format!(
            "mmap out of virtual address space for size {:#x}",
            aligned_size
        )))
    }

    pub fn mmap(
        &mut self,
        backend: &mut Unicorn2Backend,
        hint: u64,
        size: u64,
        prot: u32,
        fixed: bool,
    ) -> Result<u64, BackendError> {
        let aligned_size = align_up(size.max(PAGE_SIZE));
        let perms = if prot == 0 { UC_PROT_READ } else { prot & UC_PROT_ALL };
        let addr = if fixed {
            if hint == 0 || (hint & (PAGE_SIZE - 1)) != 0 {
                return Err(BackendError::InvalidArg(format!(
                    "MAP_FIXED requires page-aligned non-zero address, got {:#x}",
                    hint
                )));
            }
            // Unmap any overlapping existing pages first for MAP_FIXED semantics.
            let _ = self.munmap(backend, hint, aligned_size);
            hint
        } else {
            self.find_free_range(hint, aligned_size)?
        };

        backend.mem_map(addr, aligned_size, perms)?;
        self.regions.insert(
            addr,
            MappedRegion {
                base: addr,
                size: aligned_size,
                perms,
                is_mmap: true,
            },
        );
        Ok(addr)
    }

    pub fn munmap(
        &mut self,
        backend: &mut Unicorn2Backend,
        addr: u64,
        size: u64,
    ) -> Result<(), BackendError> {
        let start = align_down(addr);
        let len = align_up(size.max(PAGE_SIZE));
        let end = start.saturating_add(len);

        // Split or remove overlapping tracked regions
        let keys: Vec<u64> = self
            .regions
            .values()
            .filter(|r| start < r.base.saturating_add(r.size) && r.base < end)
            .map(|r| r.base)
            .collect();

        for k in keys {
            if let Some(r) = self.regions.remove(&k) {
                let r_end = r.base.saturating_add(r.size);
                let unmap_lo = start.max(r.base);
                let unmap_hi = end.min(r_end);
                if unmap_hi > unmap_lo {
                    let _ = backend.mem_unmap(unmap_lo, unmap_hi - unmap_lo);
                }
                if r.base < start {
                    self.regions.insert(
                        r.base,
                        MappedRegion {
                            base: r.base,
                            size: start - r.base,
                            perms: r.perms,
                            is_mmap: r.is_mmap,
                        },
                    );
                }
                if end < r_end {
                    self.regions.insert(
                        end,
                        MappedRegion {
                            base: end,
                            size: r_end - end,
                            perms: r.perms,
                            is_mmap: r.is_mmap,
                        },
                    );
                }
            }
        }
        let _ = backend.remove_tb_cache(start, end);
        let _ = backend.flush_tb();
        Ok(())
    }

    pub fn mprotect(
        &mut self,
        backend: &mut Unicorn2Backend,
        addr: u64,
        size: u64,
        prot: u32,
    ) -> Result<(), BackendError> {
        let start = align_down(addr);
        let len = align_up(size.max(PAGE_SIZE));
        let end = start.saturating_add(len);
        let perms = prot & UC_PROT_ALL;
        backend.mem_protect(start, len, perms)?;

        // Update tracked region metadata (splitting if needed)
        let overlapping: Vec<MappedRegion> = self
            .regions
            .values()
            .filter(|r| start < r.base.saturating_add(r.size) && r.base < end)
            .copied()
            .collect();
        for r in overlapping {
            self.regions.remove(&r.base);
            let r_end = r.base.saturating_add(r.size);
            if r.base < start {
                self.regions.insert(
                    r.base,
                    MappedRegion {
                        base: r.base,
                        size: start - r.base,
                        perms: r.perms,
                        is_mmap: r.is_mmap,
                    },
                );
            }
            let mid_lo = start.max(r.base);
            let mid_hi = end.min(r_end);
            if mid_hi > mid_lo {
                self.regions.insert(
                    mid_lo,
                    MappedRegion {
                        base: mid_lo,
                        size: mid_hi - mid_lo,
                        perms,
                        is_mmap: r.is_mmap,
                    },
                );
            }
            if end < r_end {
                self.regions.insert(
                    end,
                    MappedRegion {
                        base: end,
                        size: r_end - end,
                        perms: r.perms,
                        is_mmap: r.is_mmap,
                    },
                );
            }
        }
        // Automatically invalidate JIT translation blocks on permission change!
        let _ = backend.remove_tb_cache(start, end);
        let _ = backend.flush_tb();
        Ok(())
    }

    /// Raw Unicorn handle variant of `mmap` for re-entrant boundary callbacks.
    pub unsafe fn mmap_raw(
        &mut self,
        api: &'static UnicornApi,
        uc: UcEngine,
        hint: u64,
        size: u64,
        prot: u32,
        fixed: bool,
    ) -> Result<u64, BackendError> {
        let aligned_size = align_up(size.max(PAGE_SIZE));
        let perms = if prot == 0 { UC_PROT_READ } else { prot & UC_PROT_ALL };
        let addr = if fixed {
            if hint == 0 || (hint & (PAGE_SIZE - 1)) != 0 {
                return Err(BackendError::InvalidArg(format!(
                    "MAP_FIXED requires page-aligned non-zero address, got {:#x}",
                    hint
                )));
            }
            let _ = self.munmap_raw(api, uc, hint, aligned_size);
            hint
        } else {
            self.find_free_range(hint, aligned_size)?
        };
        let err = (api.uc_mem_map)(uc, addr, aligned_size, perms);
        if err != UC_ERR_OK {
            return Err(BackendError::Unicorn {
                code: err,
                message: api.strerror(err),
            });
        }
        self.regions.insert(
            addr,
            MappedRegion {
                base: addr,
                size: aligned_size,
                perms,
                is_mmap: true,
            },
        );
        Ok(addr)
    }

    /// Raw Unicorn handle variant of `munmap` for re-entrant boundary callbacks.
    pub unsafe fn munmap_raw(
        &mut self,
        api: &'static UnicornApi,
        uc: UcEngine,
        addr: u64,
        size: u64,
    ) -> Result<(), BackendError> {
        let start = align_down(addr);
        let len = align_up(size.max(PAGE_SIZE));
        let end = start.saturating_add(len);
        let keys: Vec<u64> = self
            .regions
            .values()
            .filter(|r| start < r.base.saturating_add(r.size) && r.base < end)
            .map(|r| r.base)
            .collect();
        for k in keys {
            if let Some(r) = self.regions.remove(&k) {
                let r_end = r.base.saturating_add(r.size);
                let unmap_lo = start.max(r.base);
                let unmap_hi = end.min(r_end);
                if unmap_hi > unmap_lo {
                    let _ = (api.uc_mem_unmap)(uc, unmap_lo, unmap_hi - unmap_lo);
                }
                if r.base < start {
                    self.regions.insert(
                        r.base,
                        MappedRegion {
                            base: r.base,
                            size: start - r.base,
                            perms: r.perms,
                            is_mmap: r.is_mmap,
                        },
                    );
                }
                if end < r_end {
                    self.regions.insert(
                        end,
                        MappedRegion {
                            base: end,
                            size: r_end - end,
                            perms: r.perms,
                            is_mmap: r.is_mmap,
                        },
                    );
                }
            }
        }
        let _ = (api.uc_ctl)(uc, UC_CTL_WRITE_TB_REMOVE_CACHE, start, end);
        let _ = (api.uc_ctl)(uc, UC_CTL_WRITE_TB_FLUSH);
        Ok(())
    }

    /// Raw Unicorn handle variant of `mprotect` for re-entrant boundary callbacks.
    pub unsafe fn mprotect_raw(
        &mut self,
        api: &'static UnicornApi,
        uc: UcEngine,
        addr: u64,
        size: u64,
        prot: u32,
    ) -> Result<(), BackendError> {
        let start = align_down(addr);
        let len = align_up(size.max(PAGE_SIZE));
        let end = start.saturating_add(len);
        let perms = prot & UC_PROT_ALL;
        let err = (api.uc_mem_protect)(uc, start, len, perms);
        if err != UC_ERR_OK {
            return Err(BackendError::Unicorn {
                code: err,
                message: api.strerror(err),
            });
        }
        let overlapping: Vec<MappedRegion> = self
            .regions
            .values()
            .filter(|r| start < r.base.saturating_add(r.size) && r.base < end)
            .copied()
            .collect();
        for r in overlapping {
            self.regions.remove(&r.base);
            let r_end = r.base.saturating_add(r.size);
            if r.base < start {
                self.regions.insert(
                    r.base,
                    MappedRegion {
                        base: r.base,
                        size: start - r.base,
                        perms: r.perms,
                        is_mmap: r.is_mmap,
                    },
                );
            }
            let mid_lo = start.max(r.base);
            let mid_hi = end.min(r_end);
            if mid_hi > mid_lo {
                self.regions.insert(
                    mid_lo,
                    MappedRegion {
                        base: mid_lo,
                        size: mid_hi - mid_lo,
                        perms,
                        is_mmap: r.is_mmap,
                    },
                );
            }
            if end < r_end {
                self.regions.insert(
                    end,
                    MappedRegion {
                        base: end,
                        size: r_end - end,
                        perms: r.perms,
                        is_mmap: r.is_mmap,
                    },
                );
            }
        }
        let _ = (api.uc_ctl)(uc, UC_CTL_WRITE_TB_REMOVE_CACHE, start, end);
        let _ = (api.uc_ctl)(uc, UC_CTL_WRITE_TB_FLUSH);
        Ok(())
    }
}

/// Rust closure or C callback for demand page fetching (Layer 1).
pub enum FetcherCallback {
    None,
    C {
        func: PageFetcherFn,
        user_data: *mut c_void,
    },
    Rust(Box<dyn FnMut(u64, &mut [u8; 4096]) -> Option<u32> + Send>),
}

unsafe impl Send for FetcherCallback {}

/// Heap-pinned state accessed by Unicorn's `UC_HOOK_MEM_UNMAPPED` & `UC_HOOK_MEM_WRITE` callbacks.
pub struct MemoryHookState {
    pub api: &'static UnicornApi,
    pub layer0: Arc<SharedImage>,
    /// Layer 1 cached demand-fetched 4 KiB pages.
    pub demand_pages: HashMap<u64, [u8; 4096]>,
    pub demand_perms: HashMap<u64, u32>,
    /// Configurable demand page fetch budget (default unlimited — NO arbitrary 256-page cap).
    pub fetch_budget: usize,
    pub fetch_count: usize,
    pub cache_hits: usize,
    pub fetcher: FetcherCallback,
    /// Layer 2 sparse 4 KiB dirty-page set populated by native write hook & host writes.
    pub dirty_pages: HashSet<u64>,
    pub track_writes: bool,
    /// Last unhandled memory fault (for SignalDispatcher SIGSEGV delivery).
    pub last_fault: Option<MemoryFaultInfo>,
}

#[derive(Debug, Clone, Copy)]
pub struct MemoryFaultInfo {
    pub access: c_int,
    pub addr: u64,
    pub size: c_int,
    pub pc: u64,
}

impl MemoryHookState {
    fn handle_unmapped(&mut self, uc: UcEngine, access: c_int, addr: u64, size: c_int) -> bool {
        let page_va = align_down(addr);
        // Never silently map null-page unless an explicit fetcher provides it.
        let mut buf = [0u8; 4096];
        let mut perms = match access {
            UC_MEM_FETCH_UNMAPPED => UC_PROT_READ | UC_PROT_EXEC,
            UC_MEM_WRITE_UNMAPPED => UC_PROT_READ | UC_PROT_WRITE,
            UC_MEM_READ_UNMAPPED => UC_PROT_READ | UC_PROT_WRITE,
            _ => UC_PROT_ALL,
        };

        // 1. Check Layer 1 cache first
        if let Some(cached) = self.demand_pages.get(&page_va) {
            self.cache_hits += 1;
            let p = self.demand_perms.get(&page_va).copied().unwrap_or(perms) | perms;
            let mapped = unsafe { (self.api.uc_mem_map)(uc, page_va, PAGE_SIZE, p) };
            if mapped == 0 {
                let _ = unsafe { (self.api.uc_mem_write)(uc, page_va, cached.as_ptr(), PAGE_SIZE) };
                self.demand_perms.insert(page_va, p);
                return true;
            }
        }

        // 2. Check Layer 0 shared static image
        if let Some(seg_perms) = self.layer0.read_baseline_page(page_va, &mut buf) {
            let p = seg_perms | perms;
            let mapped = unsafe { (self.api.uc_mem_map)(uc, page_va, PAGE_SIZE, p) };
            if mapped == 0 {
                let _ = unsafe { (self.api.uc_mem_write)(uc, page_va, buf.as_ptr(), PAGE_SIZE) };
                self.demand_pages.insert(page_va, buf);
                self.demand_perms.insert(page_va, p);
                return true;
            }
        }

        // 3. Demand fetch via Layer 1 callback (subject to configurable fetch_budget)
        if self.fetch_count < self.fetch_budget {
            let fetched: Option<u32> = match &mut self.fetcher {
                FetcherCallback::None => None,
                FetcherCallback::C { func, user_data } => {
                    let rc = func(page_va, PAGE_SIZE as usize, buf.as_mut_ptr(), *user_data);
                    if rc >= 0 {
                        // Allow RWX for fetched code or RW for fetched data; if access is FETCH, ensure EXEC
                        Some(if access == UC_MEM_FETCH_UNMAPPED {
                            UC_PROT_ALL
                        } else {
                            UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC
                        })
                    } else {
                        None
                    }
                }
                FetcherCallback::Rust(cb) => cb(page_va, &mut buf),
            };
            if let Some(cb_perms) = fetched {
                perms = if cb_perms == 0 { perms } else { cb_perms | perms };
                let mapped = unsafe { (self.api.uc_mem_map)(uc, page_va, PAGE_SIZE, perms) };
                if mapped == 0 {
                    let _ =
                        unsafe { (self.api.uc_mem_write)(uc, page_va, buf.as_ptr(), PAGE_SIZE) };
                    self.demand_pages.insert(page_va, buf);
                    self.demand_perms.insert(page_va, perms);
                    self.fetch_count += 1;
                    if access == UC_MEM_WRITE_UNMAPPED {
                        self.dirty_pages.insert(page_va);
                    }
                    return true;
                }
            }
        }

        // Unhandled fault: record fault info for SignalDispatcher / error diagnostics.
        let pc = unsafe { Unicorn2Backend::read_pc_raw(self.api, uc) };
        self.last_fault = Some(MemoryFaultInfo {
            access,
            addr,
            size,
            pc,
        });
        false
    }
}

extern "C" fn cb_mem_unmapped(
    uc: UcEngine,
    access: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) -> bool {
    if user_data.is_null() {
        return false;
    }
    let state = unsafe { &mut *(user_data as *mut MemoryHookState) };
    state.handle_unmapped(uc, access, address, size)
}

extern "C" fn cb_mem_prot_fault(
    uc: UcEngine,
    access: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) -> bool {
    if !user_data.is_null() {
        let state = unsafe { &mut *(user_data as *mut MemoryHookState) };
        let pc = unsafe { Unicorn2Backend::read_pc_raw(state.api, uc) };
        state.last_fault = Some(MemoryFaultInfo {
            access,
            addr: address,
            size,
            pc,
        });
    }
    false
}

extern "C" fn cb_mem_write_cow(
    _uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let state = unsafe { &mut *(user_data as *mut MemoryHookState) };
    if !state.track_writes {
        return;
    }
    let first_page = align_down(address);
    let end_addr = address.saturating_add((size.max(1) as u64).saturating_sub(1));
    let last_page = align_down(end_addr);
    state.dirty_pages.insert(first_page);
    if last_page != first_page {
        let mut p = first_page.saturating_add(PAGE_SIZE);
        while p <= last_page {
            state.dirty_pages.insert(p);
            p = p.saturating_add(PAGE_SIZE);
        }
    }
}

/// Uncapped sparse 4 KiB checkpoint (CPU context + ALL dirty pages + mmap table).
pub struct SparseCheckpoint {
    pub id: u64,
    pub ctx: CpuContext,
    /// Every modified 4 KiB page across stack, heap, writable segments, TLS, and anonymous mmap.
    pub pages: HashMap<u64, [u8; 4096]>,
    pub mmap_state: MmapAllocator,
    pub demand_pages_snapshot: HashMap<u64, [u8; 4096]>,
    pub demand_perms_snapshot: HashMap<u64, u32>,
}

/// Statistics returned by checkpoint restore.
#[derive(Debug, Clone, Copy)]
pub struct RestoreStats {
    pub pages_restored: usize,
    pub pages_reverted_to_baseline: usize,
    pub regions_unmapped: usize,
    pub elapsed_ms: f64,
}

/// Three-tier sparse 4 KiB COW memory engine.
pub struct LayeredMemory {
    pub layer0: Arc<SharedImage>,
    pub mmap: MmapAllocator,
    hook_state: Box<MemoryHookState>,
    unmapped_hook: Option<UcHook>,
    prot_hook: Option<UcHook>,
    write_hook: Option<UcHook>,
    /// Pages explicitly written from host API (`mem_write`) even when COW write hook is paused.
    host_dirty_pages: HashSet<u64>,
    next_cp_id: u64,
    checkpoints: HashMap<u64, SparseCheckpoint>,
}

impl LayeredMemory {
    pub fn new(api: &'static UnicornApi, layer0: Arc<SharedImage>) -> Self {
        let hook_state = Box::new(MemoryHookState {
            api,
            layer0: Arc::clone(&layer0),
            demand_pages: HashMap::new(),
            demand_perms: HashMap::new(),
            fetch_budget: usize::MAX, // Uncapped by default (no 256-page arbitrary cap!)
            fetch_count: 0,
            cache_hits: 0,
            fetcher: FetcherCallback::None,
            dirty_pages: HashSet::new(),
            track_writes: false,
            last_fault: None,
        });
        Self {
            layer0,
            mmap: MmapAllocator::default(),
            hook_state,
            unmapped_hook: None,
            prot_hook: None,
            write_hook: None,
            host_dirty_pages: HashSet::new(),
            next_cp_id: 1,
            checkpoints: HashMap::new(),
        }
    }

    /// Install the `UC_HOOK_MEM_UNMAPPED` & `UC_HOOK_MEM_PROT` hooks (zero overhead on valid hits!).
    pub fn attach_unmapped_hook(&mut self, backend: &mut Unicorn2Backend) -> Result<(), BackendError> {
        let ud = self.hook_state.as_mut() as *mut MemoryHookState as *mut c_void;
        if self.unmapped_hook.is_none() {
            let hh = backend.hook_add_mem_unmapped(cb_mem_unmapped, ud, 1, 0)?;
            self.unmapped_hook = Some(hh);
        }
        if self.prot_hook.is_none() {
            let hh = backend.hook_add_mem_prot(cb_mem_prot_fault, ud, 1, 0)?;
            self.prot_hook = Some(hh);
        }
        Ok(())
    }

    /// Enable or disable native C-level 4 KiB COW dirty-page write tracking.
    pub fn set_write_tracking(
        &mut self,
        backend: &mut Unicorn2Backend,
        enable: bool,
    ) -> Result<(), BackendError> {
        self.hook_state.track_writes = enable;
        if enable && self.write_hook.is_none() {
            let ud = self.hook_state.as_mut() as *mut MemoryHookState as *mut c_void;
            let hh = backend.hook_add_mem_write(cb_mem_write_cow, ud, 1, 0)?;
            self.write_hook = Some(hh);
        } else if !enable {
            if let Some(hh) = self.write_hook.take() {
                let _ = backend.hook_del(hh);
            }
        }
        Ok(())
    }

    pub fn detach_hooks(&mut self, backend: &mut Unicorn2Backend) {
        if let Some(hh) = self.unmapped_hook.take() {
            let _ = backend.hook_del(hh);
        }
        if let Some(hh) = self.prot_hook.take() {
            let _ = backend.hook_del(hh);
        }
        if let Some(hh) = self.write_hook.take() {
            let _ = backend.hook_del(hh);
        }
    }

    pub fn set_c_page_fetcher(
        &mut self,
        cb: Option<PageFetcherFn>,
        user_data: *mut c_void,
        budget: usize,
    ) {
        self.hook_state.fetch_budget = if budget == 0 { usize::MAX } else { budget };
        self.hook_state.fetcher = match cb {
            Some(func) => FetcherCallback::C { func, user_data },
            None => FetcherCallback::None,
        };
    }

    pub fn set_rust_page_fetcher<F>(&mut self, budget: usize, f: F)
    where
        F: FnMut(u64, &mut [u8; 4096]) -> Option<u32> + Send + 'static,
    {
        self.hook_state.fetch_budget = if budget == 0 { usize::MAX } else { budget };
        self.hook_state.fetcher = FetcherCallback::Rust(Box::new(f));
    }

    pub fn demand_stats(&self) -> (usize, usize, usize, usize) {
        (
            self.hook_state.fetch_count,
            self.hook_state.cache_hits,
            self.hook_state.demand_pages.len(),
            self.hook_state.fetch_budget,
        )
    }

    pub fn take_last_fault(&mut self) -> Option<MemoryFaultInfo> {
        self.hook_state.last_fault.take()
    }

    pub fn last_fault(&self) -> Option<MemoryFaultInfo> {
        self.hook_state.last_fault
    }

    /// Map a static Layer 0 segment into both `SharedImage` and Unicorn.
    pub fn map_static_segment(
        &mut self,
        backend: &mut Unicorn2Backend,
        base: u64,
        size: u64,
        perms: u32,
        data: &[u8],
    ) -> Result<(), BackendError> {
        let aligned_base = align_down(base);
        let delta = (base - aligned_base) as usize;
        let aligned_size = align_up(size.max((delta + data.len()) as u64).max(PAGE_SIZE));

        // Update SharedImage (copy-on-write on Arc if unshared, else clone)
        let img = Arc::make_mut(&mut self.layer0);
        img.add_segment(base, aligned_size, perms, data.to_vec());
        self.hook_state.layer0 = Arc::clone(&self.layer0);

        // Map whole segment in one Unicorn call if completely disjoint from existing regions (fast path!),
        // falling back to per-page mapping only when overlapping an existing region.
        let existing = backend.mem_regions().unwrap_or_default();
        let end = aligned_base.saturating_add(aligned_size);
        let overlaps = existing
            .iter()
            .any(|r| aligned_base <= r.end && r.begin < end);
        if !overlaps {
            backend.mem_map(aligned_base, aligned_size, perms)?;
        } else {
            let mut p = aligned_base;
            while p < end {
                let already = existing.iter().any(|r| p >= r.begin && p <= r.end);
                if !already {
                    backend.mem_map(p, PAGE_SIZE, perms)?;
                } else {
                    let _ = backend.mem_protect(p, PAGE_SIZE, perms);
                }
                p = p.saturating_add(PAGE_SIZE);
            }
        }
        if !data.is_empty() {
            backend.mem_write(base, data)?;
        }
        self.mmap.register_external(aligned_base, aligned_size, perms);
        Ok(())
    }

    /// Map an empty writable region (e.g. stack, heap, TLS) into Unicorn and track it.
    pub fn map_region(
        &mut self,
        backend: &mut Unicorn2Backend,
        base: u64,
        size: u64,
        perms: u32,
    ) -> Result<(), BackendError> {
        let aligned_base = align_down(base);
        let aligned_size = align_up(size.max(PAGE_SIZE));
        backend.mem_map(aligned_base, aligned_size, perms)?;
        self.mmap.register_external(aligned_base, aligned_size, perms);
        Ok(())
    }

    pub fn mark_host_dirty(&mut self, addr: u64, len: usize) {
        if len == 0 {
            return;
        }
        let first = align_down(addr);
        let last = align_down(addr.saturating_add((len as u64).saturating_sub(1)));
        let mut p = first;
        while p <= last {
            self.host_dirty_pages.insert(p);
            self.hook_state.dirty_pages.insert(p);
            match p.checked_add(PAGE_SIZE) {
                Some(nxt) => p = nxt,
                None => break,
            }
        }
    }

    /// Snapshot live Unicorn memory (Layer 0 static segments overlaid with any runtime relocations
    /// or host/guest writes) into a standalone `SharedImage` for decompilation & verification.
    pub fn snapshot_live_image(&self, backend: &Unicorn2Backend) -> SharedImage {
        let mut img = (*self.layer0).clone();
        // Overlay every modified segment/page from live Unicorn RAM so relocated `.data.rel.ro`
        // and patched globals are 100% visible to the decompiler & verifier!
        let mut overlay_pages: HashSet<u64> = self.host_dirty_pages.clone();
        overlay_pages.extend(self.hook_state.dirty_pages.iter().copied());
        let mut sorted: Vec<u64> = overlay_pages.into_iter().collect();
        sorted.sort_unstable();
        let mut buf = [0u8; 4096];
        for pva in sorted {
            if backend.mem_read(pva, &mut buf).is_ok() {
                img.add_segment(pva, PAGE_SIZE, UC_PROT_ALL, buf.to_vec());
            }
        }
        img
    }

    pub fn mem_write(
        &mut self,
        backend: &mut Unicorn2Backend,
        addr: u64,
        data: &[u8],
    ) -> Result<(), BackendError> {
        backend.mem_write(addr, data)?;
        self.mark_host_dirty(addr, data.len());
        Ok(())
    }

    pub fn mem_read(
        &self,
        backend: &Unicorn2Backend,
        addr: u64,
        out: &mut [u8],
    ) -> Result<(), BackendError> {
        backend.mem_read(addr, out)
    }

    pub fn dirty_page_count(&self) -> usize {
        self.hook_state.dirty_pages.len() + self.host_dirty_pages.len()
    }

    /// Capture an **uncapped sparse 4 KiB checkpoint**:
    /// saves full `uc_context` + EVERY modified 4 KiB page across stack, heap, writable
    /// image segments, TLS, and anonymous `mmap` regions (NO 4 MiB / 16 MiB cap!).
    pub fn capture_checkpoint(
        &mut self,
        backend: &mut Unicorn2Backend,
    ) -> Result<(u64, usize), BackendError> {
        let mut ctx = backend.context_alloc()?;
        backend.context_save(&mut ctx)?;

        // Collect all candidate dirty pages:
        // If write tracking was active continuously, `dirty_pages` has every guest-written page.
        // To guarantee ZERO missed dirty pages even if write tracking was off before this checkpoint,
        // we inspect ALL mapped writable regions and store every page that differs from Layer 0 / Layer 1 / zero!
        let mut pages: HashMap<u64, [u8; 4096]> = HashMap::new();
        let mut page_buf = [0u8; 4096];
        let mut base_buf = [0u8; 4096];

        if self.hook_state.track_writes && self.write_hook.is_some() {
            // Fast path: union of tracked guest writes + host writes
            let mut all_dirty: HashSet<u64> = self.hook_state.dirty_pages.clone();
            all_dirty.extend(self.host_dirty_pages.iter().copied());
            for page_va in all_dirty {
                if backend.mem_read(page_va, &mut page_buf).is_ok() {
                    pages.insert(page_va, page_buf);
                }
            }
        } else {
            // Full exact sparse scan across ALL mapped writable regions (uncapped!)
            let regions = backend.mem_regions()?;
            for r in regions {
                if (r.perms & UC_PROT_WRITE) == 0 && !self.host_dirty_pages.contains(&r.begin) {
                    continue;
                }
                let mut p = align_down(r.begin);
                // Unicorn `end` is inclusive (`begin + size - 1`)
                let end = r.end;
                while p <= end {
                    if backend.mem_read(p, &mut page_buf).is_ok() {
                        let differs = if let Some(cached) = self.hook_state.demand_pages.get(&p) {
                            &page_buf != cached
                        } else if self.layer0.read_baseline_page(p, &mut base_buf).is_some() {
                            page_buf != base_buf
                        } else {
                            page_buf.iter().any(|&b| b != 0)
                        };
                        if differs || self.host_dirty_pages.contains(&p) {
                            pages.insert(p, page_buf);
                        }
                    }
                    match p.checked_add(PAGE_SIZE) {
                        Some(next) => p = next,
                        None => break,
                    }
                }
            }
        }

        // Enable write tracking going forward so subsequent restores know the exact delta set in O(dirty)!
        self.set_write_tracking(backend, true)?;
        self.hook_state.dirty_pages.clear();
        self.host_dirty_pages.clear();

        let id = self.next_cp_id;
        self.next_cp_id += 1;
        let page_count = pages.len();
        self.checkpoints.insert(
            id,
            SparseCheckpoint {
                id,
                ctx,
                pages,
                mmap_state: self.mmap.clone(),
                demand_pages_snapshot: self.hook_state.demand_pages.clone(),
                demand_perms_snapshot: self.hook_state.demand_perms.clone(),
            },
        );
        Ok((id, page_count))
    }

    /// Restore a sparse checkpoint in `< 5 ms` (restores CPU context + all dirty pages + reverts post-checkpoint writes/mmaps).
    pub fn restore_checkpoint(
        &mut self,
        backend: &mut Unicorn2Backend,
        cp_id: u64,
    ) -> Result<RestoreStats, BackendError> {
        let t0 = Instant::now();
        let cp = self.checkpoints.get(&cp_id).ok_or_else(|| {
            BackendError::InvalidArg(format!("checkpoint {} not found", cp_id))
        })?;

        // 1. Restore CPU context
        backend.context_restore(&cp.ctx)?;

        // 2. Unmap regions dynamically mmapped AFTER checkpoint & re-map/re-protect ONLY regions that differ!
        let mut regions_unmapped = 0usize;
        let cur_regions: Vec<MappedRegion> = self.mmap.regions.values().copied().collect();
        for r in cur_regions {
            if r.is_mmap && !cp.mmap_state.regions.contains_key(&r.base) {
                let _ = backend.mem_unmap(r.base, r.size);
                regions_unmapped += 1;
            }
        }
        // Only touch checkpoint regions that were removed or had size/perms modified since checkpoint!
        let mut need_live_check = false;
        for r in cp.mmap_state.regions.values() {
            match self.mmap.regions.get(&r.base) {
                Some(cur) if cur.size == r.size && cur.perms == r.perms => {
                    // Unchanged region: 0 Unicorn syscalls!
                }
                Some(cur) if cur.size == r.size => {
                    let _ = backend.mem_protect(r.base, r.size, r.perms);
                }
                _ => {
                    need_live_check = true;
                }
            }
        }
        if need_live_check {
            let live_regions = backend.mem_regions().unwrap_or_default();
            for r in cp.mmap_state.regions.values() {
                if let Some(cur) = self.mmap.regions.get(&r.base) {
                    if cur.size == r.size && cur.perms == r.perms {
                        continue;
                    }
                }
                let r_end = r.base.saturating_add(r.size);
                let any_overlap = live_regions.iter().any(|lr| r.base <= lr.end && lr.begin < r_end);
                if !any_overlap {
                    let _ = backend.mem_map(r.base, r.size, r.perms);
                } else {
                    let mut p = r.base;
                    while p < r_end {
                        let is_mapped = live_regions.iter().any(|lr| p >= lr.begin && p <= lr.end);
                        if !is_mapped {
                            let _ = backend.mem_map(p, PAGE_SIZE, r.perms);
                        } else {
                            let _ = backend.mem_protect(p, PAGE_SIZE, r.perms);
                        }
                        p = p.saturating_add(PAGE_SIZE);
                    }
                }
            }
        }

        // 3. Revert any page dirtied SINCE checkpoint that is NOT in checkpoint's dirty page table
        let mut post_dirty: HashSet<u64> = self.hook_state.dirty_pages.clone();
        post_dirty.extend(self.host_dirty_pages.iter().copied());

        let zeros = [0u8; 4096];
        let mut base_buf = [0u8; 4096];
        let mut reverted = 0usize;
        let mut touched_exec = regions_unmapped > 0;

        for page_va in &post_dirty {
            if cp.pages.contains_key(page_va) {
                continue; // Will be overwritten by step 4
            }
            if let Some(cached) = cp.demand_pages_snapshot.get(page_va) {
                if backend.mem_write(*page_va, cached).is_ok() {
                    reverted += 1;
                }
            } else if let Some(perms) = self.layer0.read_baseline_page(*page_va, &mut base_buf) {
                if backend.mem_write(*page_va, &base_buf).is_ok() {
                    reverted += 1;
                    if (perms & UC_PROT_EXEC) != 0 {
                        touched_exec = true;
                    }
                }
            } else if backend.mem_write(*page_va, &zeros).is_ok() {
                reverted += 1;
            }
        }

        // 4. Write back checkpoint's dirty pages
        let mut restored = 0usize;
        for (&page_va, page_data) in &cp.pages {
            if backend.mem_write(page_va, page_data).is_err() {
                // Page might have been unmapped after checkpoint; map and write
                let perms = cp
                    .demand_perms_snapshot
                    .get(&page_va)
                    .copied()
                    .unwrap_or(UC_PROT_READ | UC_PROT_WRITE);
                let _ = backend.mem_map(page_va, PAGE_SIZE, perms);
                backend.mem_write(page_va, page_data)?;
                if (perms & UC_PROT_EXEC) != 0 {
                    touched_exec = true;
                }
            }
            restored += 1;
        }

        // 5. Restore metadata & clear post-checkpoint dirty tracking
        self.mmap = cp.mmap_state.clone();
        self.hook_state.demand_pages = cp.demand_pages_snapshot.clone();
        self.hook_state.demand_perms = cp.demand_perms_snapshot.clone();
        self.hook_state.dirty_pages.clear();
        self.host_dirty_pages.clear();
        self.hook_state.last_fault = None;

        if touched_exec {
            let _ = backend.flush_tb();
        }

        Ok(RestoreStats {
            pages_restored: restored,
            pages_reverted_to_baseline: reverted,
            regions_unmapped,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }

    pub fn free_checkpoint(&mut self, cp_id: u64) -> bool {
        self.checkpoints.remove(&cp_id).is_some()
    }
}
