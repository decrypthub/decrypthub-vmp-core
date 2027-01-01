#define DH_DYNARMIC_EXPORTS
#include "dh_dynarmic.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <unordered_map>

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/A64/config.h>
#include <dynarmic/interface/exclusive_monitor.h>

namespace {

constexpr uint64_t kPageSize = 4096;
constexpr uint64_t kPageMask = ~(kPageSize - 1);

struct PageSlot {
    std::array<uint8_t, kPageSize> bytes{};
    uint32_t perms = 7;
};

struct DynEngineState;

class BridgeCallbacks final : public Dynarmic::A64::UserCallbacks {
public:
    explicit BridgeCallbacks(DynEngineState &owner) : owner_(owner) {}

    std::uint8_t MemoryRead8(Dynarmic::A64::VAddr vaddr) override;
    std::uint16_t MemoryRead16(Dynarmic::A64::VAddr vaddr) override;
    std::uint32_t MemoryRead32(Dynarmic::A64::VAddr vaddr) override;
    std::uint64_t MemoryRead64(Dynarmic::A64::VAddr vaddr) override;
    Dynarmic::A64::Vector MemoryRead128(Dynarmic::A64::VAddr vaddr) override;

    std::optional<std::uint32_t> MemoryReadCode(Dynarmic::A64::VAddr vaddr) override;

    void MemoryWrite8(Dynarmic::A64::VAddr vaddr, std::uint8_t value) override;
    void MemoryWrite16(Dynarmic::A64::VAddr vaddr, std::uint16_t value) override;
    void MemoryWrite32(Dynarmic::A64::VAddr vaddr, std::uint32_t value) override;
    void MemoryWrite64(Dynarmic::A64::VAddr vaddr, std::uint64_t value) override;
    void MemoryWrite128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value) override;

    void InterpreterFallback(Dynarmic::A64::VAddr pc, size_t num_instructions) override;
    void CallSVC(std::uint32_t swi) override;
    void ExceptionRaised(Dynarmic::A64::VAddr pc, Dynarmic::A64::Exception exception) override;

    void AddTicks(std::uint64_t ticks) override;
    std::uint64_t GetTicksRemaining() override;
    std::uint64_t GetCNTPCT() override;

private:
    DynEngineState &owner_;
};

struct DynEngineState {
    std::unordered_map<uint64_t, PageSlot> pages;
    uint64_t tpidr_el0 = 0;
    uint64_t tpidrro_el0 = 0;
    uint64_t until_pc = 0;
    uint64_t ticks_left = 0;
    uint64_t total_executed = 0;
    uint64_t cntpct = 0;
    int last_error = 0;

    dh_dyn_svc_cb svc_cb = nullptr;
    dh_dyn_unmapped_cb unmapped_cb = nullptr;
    void *cb_user_data = nullptr;

    Dynarmic::ExclusiveMonitor monitor{1};
    std::unique_ptr<BridgeCallbacks> callbacks;
    std::unique_ptr<Dynarmic::A64::Jit> jit;

    DynEngineState() {
        callbacks = std::make_unique<BridgeCallbacks>(*this);
        Dynarmic::A64::UserConfig cfg{};
        cfg.callbacks = callbacks.get();
        cfg.global_monitor = &monitor;
        cfg.processor_id = 0;
        cfg.tpidr_el0 = &tpidr_el0;
        cfg.tpidrro_el0 = &tpidrro_el0;
        cfg.enable_cycle_counting = true;
        jit = std::make_unique<Dynarmic::A64::Jit>(cfg);
    }

    bool read_bytes(uint64_t addr, uint8_t *out, size_t len) {
        size_t done = 0;
        while (done < len) {
            uint64_t cur = addr + done;
            uint64_t pva = cur & kPageMask;
            size_t off = static_cast<size_t>(cur - pva);
            size_t chunk = std::min(len - done, static_cast<size_t>(kPageSize - off));
            auto it = pages.find(pva);
            if (it == pages.end()) {
                if (unmapped_cb && unmapped_cb(cb_user_data, 0, cur, static_cast<uint32_t>(chunk)) == 1) {
                    it = pages.find(pva);
                }
                if (it == pages.end()) {
                    return false;
                }
            }
            std::memcpy(out + done, it->second.bytes.data() + off, chunk);
            done += chunk;
        }
        return true;
    }

    bool write_bytes(uint64_t addr, const uint8_t *data, size_t len) {
        size_t done = 0;
        while (done < len) {
            uint64_t cur = addr + done;
            uint64_t pva = cur & kPageMask;
            size_t off = static_cast<size_t>(cur - pva);
            size_t chunk = std::min(len - done, static_cast<size_t>(kPageSize - off));
            auto it = pages.find(pva);
            if (it == pages.end()) {
                if (unmapped_cb && unmapped_cb(cb_user_data, 1, cur, static_cast<uint32_t>(chunk)) == 1) {
                    it = pages.find(pva);
                }
                if (it == pages.end()) {
                    return false;
                }
            }
            std::memcpy(it->second.bytes.data() + off, data + done, chunk);
            done += chunk;
        }
        return true;
    }
};

template <typename T>
static T read_le(DynEngineState &st, uint64_t vaddr) {
    T v{};
    if (!st.read_bytes(vaddr, reinterpret_cast<uint8_t *>(&v), sizeof(T))) {
        st.last_error = -11;
        st.jit->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
    }
    return v;
}

template <typename T>
static void write_le(DynEngineState &st, uint64_t vaddr, T value) {
    if (!st.write_bytes(vaddr, reinterpret_cast<const uint8_t *>(&value), sizeof(T))) {
        st.last_error = -12;
        st.jit->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
    }
}

std::uint8_t BridgeCallbacks::MemoryRead8(Dynarmic::A64::VAddr vaddr) { return read_le<uint8_t>(owner_, vaddr); }
std::uint16_t BridgeCallbacks::MemoryRead16(Dynarmic::A64::VAddr vaddr) { return read_le<uint16_t>(owner_, vaddr); }
std::uint32_t BridgeCallbacks::MemoryRead32(Dynarmic::A64::VAddr vaddr) { return read_le<uint32_t>(owner_, vaddr); }
std::uint64_t BridgeCallbacks::MemoryRead64(Dynarmic::A64::VAddr vaddr) { return read_le<uint64_t>(owner_, vaddr); }

Dynarmic::A64::Vector BridgeCallbacks::MemoryRead128(Dynarmic::A64::VAddr vaddr) {
    Dynarmic::A64::Vector vec{};
    if (!owner_.read_bytes(vaddr, reinterpret_cast<uint8_t *>(vec.data()), 16)) {
        owner_.last_error = -11;
        owner_.jit->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
    }
    return vec;
}

std::optional<std::uint32_t> BridgeCallbacks::MemoryReadCode(Dynarmic::A64::VAddr vaddr) {
    if (owner_.until_pc != 0 && vaddr == owner_.until_pc) {
        // Returning `std::nullopt` triggers clean stop at `until_pc` without executing it.
        owner_.jit->HaltExecution(Dynarmic::HaltReason::UserDefined1);
        return std::nullopt;
    }
    uint32_t insn = 0;
    if (!owner_.read_bytes(vaddr, reinterpret_cast<uint8_t *>(&insn), 4)) {
        owner_.last_error = -13;
        owner_.jit->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
        return std::nullopt;
    }
    return insn;
}

void BridgeCallbacks::MemoryWrite8(Dynarmic::A64::VAddr vaddr, std::uint8_t value) { write_le<uint8_t>(owner_, vaddr, value); }
void BridgeCallbacks::MemoryWrite16(Dynarmic::A64::VAddr vaddr, std::uint16_t value) { write_le<uint16_t>(owner_, vaddr, value); }
void BridgeCallbacks::MemoryWrite32(Dynarmic::A64::VAddr vaddr, std::uint32_t value) { write_le<uint32_t>(owner_, vaddr, value); }
void BridgeCallbacks::MemoryWrite64(Dynarmic::A64::VAddr vaddr, std::uint64_t value) { write_le<uint64_t>(owner_, vaddr, value); }

void BridgeCallbacks::MemoryWrite128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value) {
    if (!owner_.write_bytes(vaddr, reinterpret_cast<const uint8_t *>(value.data()), 16)) {
        owner_.last_error = -12;
        owner_.jit->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
    }
}

void BridgeCallbacks::InterpreterFallback(Dynarmic::A64::VAddr /*pc*/, size_t /*num_instructions*/) {
    owner_.last_error = -20;
    owner_.jit->HaltExecution(Dynarmic::HaltReason::UserDefined2);
}

void BridgeCallbacks::CallSVC(std::uint32_t swi) {
    if (owner_.svc_cb) {
        int rc = owner_.svc_cb(owner_.cb_user_data, swi);
        if (rc != 0) {
            owner_.jit->HaltExecution(Dynarmic::HaltReason::UserDefined1);
        }
    } else {
        owner_.last_error = -21;
        owner_.jit->HaltExecution(Dynarmic::HaltReason::UserDefined2);
    }
}

void BridgeCallbacks::ExceptionRaised(Dynarmic::A64::VAddr pc, Dynarmic::A64::Exception exception) {
    if (exception == Dynarmic::A64::Exception::NoExecuteFault && owner_.until_pc != 0 && pc == owner_.until_pc) {
        // Expected clean stop triggered when MemoryReadCode hit `until_pc`.
        owner_.jit->HaltExecution(Dynarmic::HaltReason::UserDefined1);
        return;
    }
    owner_.last_error = -22;
    owner_.jit->HaltExecution(Dynarmic::HaltReason::UserDefined2);
}

void BridgeCallbacks::AddTicks(std::uint64_t ticks) {
    owner_.total_executed += ticks;
    owner_.cntpct += ticks;
    if (ticks >= owner_.ticks_left) {
        owner_.ticks_left = 0;
    } else {
        owner_.ticks_left -= ticks;
    }
}

std::uint64_t BridgeCallbacks::GetTicksRemaining() { return owner_.ticks_left; }
std::uint64_t BridgeCallbacks::GetCNTPCT() { return owner_.cntpct; }

static DynEngineState *as_state(void *eng) { return static_cast<DynEngineState *>(eng); }

} // namespace

extern "C" {

DH_DYN_API uint32_t dh_dyn_version(void) { return DH_DYNARMIC_ABI_VERSION; }

DH_DYN_API void *dh_dyn_open(uint32_t /*flags*/) {
    try {
        return new DynEngineState();
    } catch (...) {
        return nullptr;
    }
}

DH_DYN_API void dh_dyn_close(void *eng) { delete as_state(eng); }

DH_DYN_API int dh_dyn_map(void *eng, uint64_t base, uint64_t size, uint32_t perms) {
    auto *st = as_state(eng);
    if (!st || size == 0) return -1;
    uint64_t lo = base & kPageMask;
    uint64_t hi = (base + size + kPageSize - 1) & kPageMask;
    for (uint64_t p = lo; p < hi; p += kPageSize) {
        auto &slot = st->pages[p];
        slot.perms = perms;
    }
    return 0;
}

DH_DYN_API int dh_dyn_unmap(void *eng, uint64_t base, uint64_t size) {
    auto *st = as_state(eng);
    if (!st || size == 0) return -1;
    uint64_t lo = base & kPageMask;
    uint64_t hi = (base + size + kPageSize - 1) & kPageMask;
    for (uint64_t p = lo; p < hi; p += kPageSize) {
        st->pages.erase(p);
    }
    st->jit->InvalidateCacheRange(lo, static_cast<size_t>(hi - lo));
    return 0;
}

DH_DYN_API int dh_dyn_protect(void *eng, uint64_t base, uint64_t size, uint32_t perms) {
    auto *st = as_state(eng);
    if (!st || size == 0) return -1;
    uint64_t lo = base & kPageMask;
    uint64_t hi = (base + size + kPageSize - 1) & kPageMask;
    for (uint64_t p = lo; p < hi; p += kPageSize) {
        auto it = st->pages.find(p);
        if (it != st->pages.end()) {
            it->second.perms = perms;
        }
    }
    return 0;
}

DH_DYN_API int dh_dyn_mem_read(void *eng, uint64_t addr, uint8_t *out, size_t len) {
    auto *st = as_state(eng);
    if (!st || (!out && len > 0)) return -1;
    return st->read_bytes(addr, out, len) ? 0 : -2;
}

DH_DYN_API int dh_dyn_mem_write(void *eng, uint64_t addr, const uint8_t *data, size_t len) {
    auto *st = as_state(eng);
    if (!st || (!data && len > 0)) return -1;
    if (!st->write_bytes(addr, data, len)) return -2;
    st->jit->InvalidateCacheRange(addr, len);
    return 0;
}

DH_DYN_API int dh_dyn_reg_read(void *eng, int reg_id, uint64_t *out_val) {
    auto *st = as_state(eng);
    if (!st || !out_val) return -1;
    if (reg_id >= 199 && reg_id <= 227) {
        *out_val = st->jit->GetRegister(static_cast<size_t>(reg_id - 199));
        return 0;
    }
    switch (reg_id) {
        case 1: *out_val = st->jit->GetRegister(29); return 0;
        case 2: *out_val = st->jit->GetRegister(30); return 0;
        case 3: *out_val = static_cast<uint64_t>(st->jit->GetPstate()); return 0;
        case 4: *out_val = st->jit->GetSP(); return 0;
        case 260: *out_val = st->jit->GetPC(); return 0;
        case 262: *out_val = st->tpidr_el0; return 0;
        case 263: *out_val = st->tpidrro_el0; return 0;
        default: return -3;
    }
}

DH_DYN_API int dh_dyn_reg_write(void *eng, int reg_id, uint64_t val) {
    auto *st = as_state(eng);
    if (!st) return -1;
    if (reg_id >= 199 && reg_id <= 227) {
        st->jit->SetRegister(static_cast<size_t>(reg_id - 199), val);
        return 0;
    }
    switch (reg_id) {
        case 1: st->jit->SetRegister(29, val); return 0;
        case 2: st->jit->SetRegister(30, val); return 0;
        case 3: st->jit->SetPstate(static_cast<uint32_t>(val)); return 0;
        case 4: st->jit->SetSP(val); return 0;
        case 260: st->jit->SetPC(val); return 0;
        case 262: st->tpidr_el0 = val; return 0;
        case 263: st->tpidrro_el0 = val; return 0;
        default: return -3;
    }
}

DH_DYN_API int dh_dyn_read_gprs(void *eng, uint64_t *out_35) {
    auto *st = as_state(eng);
    if (!st || !out_35) return -1;
    auto regs = st->jit->GetRegisters();
    for (size_t i = 0; i < 31; ++i) {
        out_35[i] = regs[i];
    }
    out_35[31] = st->jit->GetSP();
    out_35[32] = st->jit->GetPC();
    out_35[33] = static_cast<uint64_t>(st->jit->GetPstate());
    out_35[34] = st->tpidr_el0;
    return 0;
}

DH_DYN_API int dh_dyn_write_gprs(void *eng, const uint64_t *in_35) {
    auto *st = as_state(eng);
    if (!st || !in_35) return -1;
    std::array<uint64_t, 31> regs{};
    for (size_t i = 0; i < 31; ++i) {
        regs[i] = in_35[i];
    }
    st->jit->SetRegisters(regs);
    st->jit->SetSP(in_35[31]);
    st->jit->SetPC(in_35[32]);
    st->jit->SetPstate(static_cast<uint32_t>(in_35[33]));
    st->tpidr_el0 = in_35[34];
    return 0;
}

DH_DYN_API int dh_dyn_run(
    void *eng,
    uint64_t begin,
    uint64_t until,
    uint64_t max_insns,
    uint64_t *out_executed
) {
    auto *st = as_state(eng);
    if (!st) return -1;
    st->until_pc = until;
    st->ticks_left = (max_insns == 0) ? 1000000000ULL : max_insns;
    st->total_executed = 0;
    st->last_error = 0;
    st->jit->SetPC(begin);
    st->jit->ClearHalt(static_cast<Dynarmic::HaltReason>(0xFFFFFFFFu));
    (void)st->jit->Run();
    if (out_executed) {
        *out_executed = st->total_executed;
    }
    return st->last_error;
}

DH_DYN_API int dh_dyn_stop(void *eng) {
    auto *st = as_state(eng);
    if (!st) return -1;
    st->jit->HaltExecution(Dynarmic::HaltReason::UserDefined1);
    return 0;
}

DH_DYN_API int dh_dyn_clear_cache(void *eng, uint64_t begin, uint64_t end) {
    auto *st = as_state(eng);
    if (!st) return -1;
    if (begin == 0 && end == UINT64_MAX) {
        st->jit->ClearCache();
    } else if (end > begin) {
        st->jit->InvalidateCacheRange(begin, static_cast<size_t>(end - begin));
    }
    return 0;
}

DH_DYN_API int dh_dyn_set_callbacks(
    void *eng,
    dh_dyn_svc_cb svc_cb,
    dh_dyn_unmapped_cb unmapped_cb,
    void *user_data
) {
    auto *st = as_state(eng);
    if (!st) return -1;
    st->svc_cb = svc_cb;
    st->unmapped_cb = unmapped_cb;
    st->cb_user_data = user_data;
    return 0;
}

} // extern "C"
