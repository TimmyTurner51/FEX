// SPDX-License-Identifier: MIT
#pragma once
#include <atomic>
#include <chrono>
#include "Interface/Context/Context.h"
#include "Utils/crc32.h"
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/Utils/WritePriorityMutex.h>

#include <FEXCore/fextl/map.h>
#include <FEXCore/fextl/memory_resource.h>
#include <FEXCore/fextl/robin_map.h>
#include <FEXCore/fextl/robin_set.h>
#include <FEXCore/fextl/vector.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <stddef.h>
#include <utility>
#include <mutex>

namespace FEXCore {
struct LookupCacheBaseLockToken {
protected:
  // Protected constructor - only derived classes can construct
  LookupCacheBaseLockToken() = default;
};

struct LookupCacheWriteLockToken : public LookupCacheBaseLockToken {
private:
  // Only constructible by GuestToHostMap
  friend struct GuestToHostMap;
  /* iOS-Madeira ml452 (#74): manual RAII instead of lock_guard so a token
   * constructed while this thread ALREADY write-owns the mutex no-ops (the
   * fault-handler re-entry chain: outer swap holds L'-write → nested compile
   * → nested swap re-acquires — the write→write self-park that stalled
   * ml449/ml451 runs).  Pairing is per-token: unlock iff this token locked. */
  /* ml453: nested-aware acquire DISABLED — the ml452 grant let the nested
   * emission reach its buffer-full branch, whose ClearCodeCache swap loops
   * against the outer emission's state: 196k tail refusals + 65k AV retries
   * in 2 minutes, phys to 4085MB (jetsam kill).  The self-park it replaced is
   * the lesser harm until the re-entry path (ra=0x1369f718c, task #69) gets a
   * nested-safe buffer-full strategy. */
  LookupCacheWriteLockToken(FEXCore::Utils::WritePriorityMutex::Mutex& Mutex)
    : LockRef {Mutex}
    , Locked {(Mutex.lock(), true)} {}
  FEXCore::Utils::WritePriorityMutex::Mutex& LockRef;
  bool Locked;

public:
  ~LookupCacheWriteLockToken() {
    if (Locked) {
      LockRef.unlock();
    }
  }
  LookupCacheWriteLockToken(const LookupCacheWriteLockToken&) = delete;
  LookupCacheWriteLockToken& operator=(const LookupCacheWriteLockToken&) = delete;
};

struct LookupCacheReadLockToken : public LookupCacheBaseLockToken {
private:
  // Only constructible by GuestToHostMap
  friend struct GuestToHostMap;
  LookupCacheReadLockToken(FEXCore::Utils::WritePriorityMutex::Mutex& Mutex)
    : Lock {Mutex} {}
  std::shared_lock<FEXCore::Utils::WritePriorityMutex::Mutex> Lock;
};

struct GuestToHostMap {
  FEXCore::Utils::WritePriorityMutex::Mutex Lock {};

  [[nodiscard]]
  LookupCacheWriteLockToken AcquireWriteLock() {
    return LookupCacheWriteLockToken {Lock};
  }

  [[nodiscard]]
  LookupCacheReadLockToken AcquireReadLock() {
    return LookupCacheReadLockToken {Lock};
  }

  struct BlockLinkTag {
    uint64_t GuestDestination;
    FEXCore::Context::ExitFunctionLinkData* HostLink;

    bool operator<(const BlockLinkTag& other) const {
      if (GuestDestination < other.GuestDestination) {
        return true;
      } else if (GuestDestination == other.GuestDestination) {
        return HostLink < other.HostLink;
      } else {
        return false;
      }
    }
  };

  // Use a monotonic buffer resource to allocate both the std::pmr::map and its members.
  // This allows us to quickly clear the block link map by clearing the monotonic allocator.
  // If we had allocated the block link map without the MBR, then clearing the map would require slowly
  // walking each block member and destructing objects.
  //
  // This makes `BlockLinks` look like a raw pointer that could memory leak, but since it is backed by the MBR, it won't.
  fextl::pmr::named_monotonic_page_buffer_resource BlockLinks_mbr;
  using BlockLinksMapType = std::pmr::map<BlockLinkTag, FEXCore::Context::BlockDelinkerFunc>;
  fextl::unique_ptr<std::pmr::polymorphic_allocator<std::byte>> BlockLinks_pma;
  BlockLinksMapType* BlockLinks;

  struct BlockEntry {
    uint64_t HostCode;
    fextl::vector<uint64_t> CodePages;
    uint32_t GuestCRC {};
    uint32_t GuestCRCLen {};
    uint64_t Epoch {};
  };

  std::atomic<uint64_t> AddEpoch {0};

  fextl::robin_map<uint64_t, BlockEntry> BlockList;
  fextl::robin_map<uint64_t, BlockEntry> Stash;
  // Pool stub slots (reusable slots carved from dedicated 4 MB arenas so
  // frequently rewritten trampoline stubs stop growing the main CodeBuffer
  // and triggering full cache wipes).
  struct PoolSlot {
    uint8_t* Host;
    uint32_t Capacity;
    uint32_t EntryOffset;
    uint64_t Seq;
  };
#ifdef FEX_IOS_HOST
  // Double-buffered rotating slots (2 per RIP) keep the newest copy intact while
  // overwriting the older slot, cutting stub arena footprint by 1/3 on iOS where
  // the split JIT pool shares tail space with CodeBuffer rollovers and late PEs.
  //
  // The arenas are carved from the same FEX EC_CODE region the 128 MB code
  // buffers come from, so this cap is a BUDGET, not a target: FH6's stub set is
  // ~1.6M RIPs (~800 MB of slots) and no cap holds it all. At 84 (336 MB) the
  // arenas left the tail with 3 MB free and every later 4 MB carve was refused
  // (265k `[jit-pool] TAIL REFUSED` lines in one 6-minute run). At 40 (160 MB)
  // the refusals stopped but ~1M slots spilled into the code buffer and the
  // footprint went from 4.3 GB/3.0 GB swap to 5.4 GB/4.4 GB swap. 64 (256 MB)
  // keeps most of the slot capacity and still leaves the tail real room.
  // FEX_MAX_POOL_ARENAS lowers it further at run time.
  static constexpr uint32_t PoolSlotsPerEntry = 2;
  static constexpr uint32_t MaxPoolArenas = 64;
  static uint32_t GetMaxPoolArenas() {
    static const uint32_t Cap = []() -> uint32_t {
      if (const char* Env = std::getenv("FEX_MAX_POOL_ARENAS"); Env && *Env) {
        unsigned long V = std::strtoul(Env, nullptr, 10);
        if (V >= 8 && V <= MaxPoolArenas) {
          return static_cast<uint32_t>(V);
        }
      }
      return MaxPoolArenas;
    }();
    return Cap;
  }
  static std::atomic<uint32_t>& GetGlobalLivePoolArenas() {
    static std::atomic<uint32_t> Live {0};
    return Live;
  }
#else
  static constexpr uint32_t PoolSlotsPerEntry = 3;
  static constexpr uint32_t MaxPoolArenas = 96;
  static constexpr uint32_t GetMaxPoolArenas() {
    return MaxPoolArenas;
  }
#endif
  // ml#### 9.61 A/B switch. Off by default so the shipped behaviour is unchanged
  // and one device run can flip it. FEX_POOL_RETAIN=1 retains pooled stubs across
  // a rollover; the prediction that would falsify it is in the doc: real_compiles
  // per window falls, the fresh-slot fraction drops below 1.00, and the arena
  // count stops climbing.
  static bool PoolRetainEnabled() {
    static const bool On = []() -> bool {
      if (const char* Env = std::getenv("FEX_POOL_RETAIN"); Env && *Env) {
        return !(Env[0] == '0' && Env[1] == '\0');
      }
      return false;
    }();
    return On;
  }
  static std::atomic<uint64_t>& GetRetainedStubs() {
    static std::atomic<uint64_t> Retained {0};
    return Retained;
  }
  static std::atomic<uint64_t>& GetRetainedArenas() {
    static std::atomic<uint64_t> Retained {0};
    return Retained;
  }
  /* ml#### 9.68: retention is BOUNDED, and the bound is the whole point.
   *
   * An adopted arena is never returned to region C, which is what makes it worth
   * keeping; it is also what starved the image loader. Measured on device: with
   * the entire live set retained (64 arenas, ~150 MB of stubs) the JIT pool could
   * not fit a 917 KB image and the game froze at 10 presented frames, while the
   * same build with retention off presented 6603. The image loader carves from
   * the same region the arenas come from, so the retained set has to be a fixed
   * budget rather than everything that happens to still be mapped.
   *
   * 16 arenas = 64 MB by default: enough to keep a useful hot window of stubs
   * across a rollover, small enough that the image loader still has the room the
   * unbounded version ate. FEX_POOL_RETAIN_ARENAS overrides it. */
  static uint32_t GetRetainArenaBudget() {
    static const uint32_t Budget = []() -> uint32_t {
      if (const char* Env = std::getenv("FEX_POOL_RETAIN_ARENAS"); Env && *Env) {
        unsigned long V = std::strtoul(Env, nullptr, 10);
        if (V <= MaxPoolArenas) {
          return static_cast<uint32_t>(V);
        }
      }
      return 16;
    }();
    return Budget;
  }
  struct PoolSlotSet {
    std::array<PoolSlot, PoolSlotsPerEntry> Slots {};
    uint8_t Count {};
  };
  fextl::robin_map<uint64_t, PoolSlotSet> PoolSlots;
  uint64_t PoolSlotSeq {};

  static constexpr size_t PoolArenaSize = 4 * 1024 * 1024;
  std::array<std::atomic<uintptr_t>, MaxPoolArenas> PoolArenaBase {};
  std::atomic<uint32_t> PoolArenaCount {};
  fextl::vector<uint8_t*> OwnedPoolArenas;
  uint8_t* PoolArenaCursor {};
  uint8_t* PoolArenaEnd {};

  struct PoolSlotDiag {
    bool NewRip {};
    bool SawCount1 {};
    bool CapMiss {};
    bool OffMiss {};
  };

  bool InPoolArena(uintptr_t Address) const {
    const uint32_t N = PoolArenaCount.load(std::memory_order_acquire);
    for (uint32_t i = 0; i < N; ++i) {
      if (Address - PoolArenaBase[i].load(std::memory_order_relaxed) < PoolArenaSize) {
        return true;
      }
    }
    return false;
  }

  /* ml#### 9.61: carry pooled stubs across a code-buffer rollover.
   *
   * A rollover does not clear this map, it ABANDONS it: the new generation's
   * CodeBuffer constructs a brand-new empty GuestToHostMap and
   * ChangeGuestToHostMapping only repoints Shared at it. So every translation
   * dies with the old generation, including pooled stubs whose host code lives
   * in arenas that are still mapped and still valid -- those arenas are only
   * freed in ~GuestToHostMap(). Handing the entries and the arenas to the new
   * generation turns a recompile into a lookup.
   *
   * Only pooled stubs qualify. LoadIntoPoolSlot's relocation whitelist proves
   * they hold no code-buffer-relative host pointers: named symbol literals
   * resolve to long-lived runtime addresses, NAMED_THUNK_MOVE resolves through
   * CTX.ThunkHandler (context lifetime), guest-RIP literals carry GUEST
   * addresses and are confined to the block, and CRC constants are guest data.
   * An ordinary block can reference its own code buffer and must not migrate.
   *
   * Ownership moves with the entries, so exactly one map frees the arenas: the
   * adopted ones are pushed into this map's OwnedPoolArenas and REMOVED from the
   * source's vector. Only that prefix is removed -- whatever is left stays with
   * the source and its destructor frees it as usual, which is how the budget is
   * enforced without adding a free path (see GetRetainArenaBudget).
   *
   * The live-arena counter is deliberately NOT touched -- the arenas never
   * stopped being live, only their owner changed. Decrementing here would corrupt
   * the budget and eventually make AddPoolArena refuse a genuine request.
   *
   * BlockLinks are deliberately NOT moved: they are allocated from the source
   * map's PMR arena and would dangle. A pooled stub is an entry point reached
   * from the lookup cache, so it needs no inbound links to be found.
   *
   * Returns the number of entries adopted. */
  size_t AdoptPooledStubsFrom(GuestToHostMap& Src) {
    if (Src.PoolSlots.empty() || Src.OwnedPoolArenas.empty()) {
      return 0;
    }

    // 0. How many arenas may this map still own? It is freshly constructed, so
    // normally the whole budget; the OwnedPoolArenas term keeps the bound true
    // even if a caller adopts into a map that has already carved arenas.
    const size_t Budget = GetRetainArenaBudget();
    size_t Room = OwnedPoolArenas.size() < Budget ? Budget - OwnedPoolArenas.size() : 0;
    const uint32_t Count = PoolArenaCount.load(std::memory_order_relaxed);
    const size_t IndexRoom = Count < MaxPoolArenas ? MaxPoolArenas - Count : 0;
    if (IndexRoom < Room) {
      Room = IndexRoom;
    }

    // 1. Adopt the NEWEST arenas that fit. Newest, because those hold the stubs
    // the guest has been running most recently, which are the ones a rollover
    // would otherwise cost a recompile of. Adopting a prefix instead would keep
    // cold code and throw the hot window away.
    const size_t Candidates = Src.OwnedPoolArenas.size();
    const size_t Adopt = Candidates < Room ? Candidates : Room;
    if (Adopt == 0) {
      // Budget already spent: adopt nothing and let the source free its arenas
      // normally. Declining is what keeps the retained set from growing.
      return 0;
    }
    const size_t First = Candidates - Adopt;
    for (size_t i = First; i < Candidates; ++i) {
      uint8_t* Arena = Src.OwnedPoolArenas[i];
      const uint32_t N = PoolArenaCount.load(std::memory_order_relaxed);
      if (N >= MaxPoolArenas) {
        break;
      }
      PoolArenaBase[N].store(reinterpret_cast<uintptr_t>(Arena), std::memory_order_relaxed);
      PoolArenaCount.store(N + 1, std::memory_order_release);
      OwnedPoolArenas.push_back(Arena);
      /* ml#### 9.73: NO GetGlobalLivePoolArenas() change here, deliberately.
       * Every arena is counted once when AddPoolArena(Arena, true) allocates it
       * and once by ~GuestToHostMap() when it is finally freed. Adoption only
       * moves ownership between maps -- the arena is exactly as live afterwards --
       * so incrementing here would count it twice and make ArenaCap (Core.cpp)
       * refuse real allocations. check-retention-patch.py pins this. The 9.73
       * defect was in the TELEMETRY, which printed a cumulative adoption sum
       * where the live count belongs, so the bound could not be observed. */
    }

    // 2. Resume carving where the source stopped, so an adopted arena's free
    // tail keeps being used instead of being stranded. Only if the cursor really
    // is inside an adopted arena: the abandoned prefix's tail must never be
    // written, because its arena is about to be freed by the source.
    if (Src.PoolArenaCursor && InPoolArena(reinterpret_cast<uintptr_t>(Src.PoolArenaCursor))) {
      PoolArenaCursor = Src.PoolArenaCursor;
      PoolArenaEnd = Src.PoolArenaEnd;
      Src.PoolArenaCursor = nullptr;
      Src.PoolArenaEnd = nullptr;
    }
    if (Src.PoolSlotSeq > PoolSlotSeq) {
      PoolSlotSeq = Src.PoolSlotSeq;
    }

    // 3. The source must not free what it no longer owns -- and must still free
    // what it does. Removing the adopted suffix leaves the rest behind.
    Src.OwnedPoolArenas.erase(Src.OwnedPoolArenas.begin(),
                              Src.OwnedPoolArenas.begin() + First);

    // 4. Migrate the slot sets and the block entries they stand for. The entry is
    // migrated only if its host code really is inside an adopted arena, which
    // excludes anything that spilled into the code buffer.
    size_t Moved = 0;
    for (auto& Entry : Src.PoolSlots) {
      const auto It = Src.BlockList.find(Entry.first);
      if (It == Src.BlockList.end() || !InPoolArena(It->second.HostCode)) {
        continue;
      }
      BlockList.insert_or_assign(Entry.first, It->second);
      PoolSlots.insert_or_assign(Entry.first, Entry.second);
      ++Moved;
    }
    return Moved;
  }

  bool AddPoolArena(uint8_t* Base, bool Owned = false) {
    const uint32_t N = PoolArenaCount.load(std::memory_order_relaxed);
    if (N >= MaxPoolArenas) {
      return false;
    }
    PoolArenaBase[N].store(reinterpret_cast<uintptr_t>(Base), std::memory_order_relaxed);
    PoolArenaCount.store(N + 1, std::memory_order_release);
    if (Owned) {
      OwnedPoolArenas.push_back(Base);
#ifdef FEX_IOS_HOST
      GetGlobalLivePoolArenas().fetch_add(1, std::memory_order_relaxed);
#endif
    }
    PoolArenaCursor = Base;
    PoolArenaEnd = Base + PoolArenaSize;
    return true;
  }

  // Returns the slot to write the copy into, or null with NeedArena set when a new arena is needed.
  uint8_t* GetPoolSlot(uint64_t Rip, uint32_t Size, uint32_t EntryOffset, bool* NeedArena, bool* Reused, PoolSlotDiag* Diag = nullptr) {
    auto& Set = PoolSlots[Rip];
    if (Diag) {
      if (Set.Count == 0) {
        Diag->NewRip = true;
      } else if (Set.Count == 1) {
        Diag->SawCount1 = true;
      }
    }
    PoolSlot* Oldest = nullptr;
    if (Set.Count == PoolSlotsPerEntry) {
      Oldest = &Set.Slots[0];
      for (auto& S : Set.Slots) {
        if (S.Seq < Oldest->Seq) {
          Oldest = &S;
        }
      }
      if (Oldest->Capacity >= Size && Oldest->EntryOffset == EntryOffset) {
        Oldest->Seq = ++PoolSlotSeq;
        Stash.erase(Rip);
        *Reused = true;
        return Oldest->Host;
      }
      if (Diag) {
        if (Oldest->Capacity < Size) {
          Diag->CapMiss = true;
        } else {
          Diag->OffMiss = true;
        }
      }
    }
    // A new slot. A replaced slot is abandoned with its code intact, so pointers into it stay valid.
    // Pack to 256-byte floor / 16-byte alignment so compact stubs reuse slots
    // without capacity misses while fitting comfortably inside the arena budget.
    const uint32_t Capacity = (std::max<uint32_t>(Size, 256U) + 15U) & ~15U;
    if (!PoolArenaCursor || PoolArenaCursor + Capacity > PoolArenaEnd) {
      *NeedArena = true;
      return nullptr;
    }
    uint8_t* Host = PoolArenaCursor;
    PoolArenaCursor += Capacity;
    PoolSlot* Dest = Set.Count < PoolSlotsPerEntry ? &Set.Slots[Set.Count++] : Oldest;
    *Dest = PoolSlot {Host, Capacity, EntryOffset, ++PoolSlotSeq};
    return Host;
  }

  fextl::map<uint64_t, fextl::vector<uint64_t>> CodePages;

  GuestToHostMap();
  ~GuestToHostMap();

  // Adds to Guest -> Host code mapping, epoch-tagged (see EraseMappingsOnly).
  // May replace an existing mapping for the address.
  const BlockEntry& AddBlockMapping(uint64_t Address, const fextl::vector<uint64_t>& CodePages, void* HostCode, const LookupCacheWriteLockToken&) {
    // If replacing an existing mapping directly (e.g. async SMC recompile raced ahead of
    // the background worker), unlink any incoming BlockLinks to the superseded HostCode.
    if (BlockList.find(Address) != BlockList.end()) {
      auto lower = BlockLinks->lower_bound({Address, nullptr});
      auto upper = BlockLinks->upper_bound({Address, reinterpret_cast<FEXCore::Context::ExitFunctionLinkData*>(UINTPTR_MAX)});
      for (auto lit = lower; lit != upper; lit = BlockLinks->erase(lit)) {
        lit->second(lit->first.HostLink);
      }
    }
    const uint64_t Room = 0x1000ULL - (Address & 0xFFFULL);
    const uint32_t Len = Room < 32 ? 0U : static_cast<uint32_t>(Room < 255 ? Room : 255);
    const uint32_t CRC = Len ? FEXCore::Utils::crc32(reinterpret_cast<const uint8_t*>(Address), Len) : 0U;
    const uint64_t Epoch = AddEpoch.fetch_add(1, std::memory_order_release) + 1;
    return BlockList.insert_or_assign(Address, BlockEntry {(uintptr_t)HostCode, CodePages, CRC, Len, Epoch}).first->second;
  }

  bool EraseMappingOnly(uint64_t Address) {
    auto lk = AcquireWriteLock();
    return EraseMappingOnlyLocked(Address);
  }

  // One write lock for a whole batch. The SMC worker drains queued RIPs in runs, and every acquisition
  // of this lock parks the readers of WritePriorityMutex, so batching keeps readers moving.
  // Entries whose BlockEntry.Epoch > Epochs[i] were already recompiled after the SMC trap was queued
  // and must not be erased.
  void EraseMappingsOnly(const uint64_t* Addresses, const uint64_t* Epochs, size_t Count) {
    auto lk = AcquireWriteLock();
    for (size_t i = 0; i < Count; ++i) {
      auto it = BlockList.find(Addresses[i]);
      if (it == BlockList.end() || it->second.Epoch > Epochs[i]) {
        continue;
      }
      EraseMappingOnlyLocked(Addresses[i]);
    }
  }

  // Caller holds the write lock.
  bool EraseMappingOnlyLocked(uint64_t Address) {
    auto lower = BlockLinks->lower_bound({Address, nullptr});
    auto upper = BlockLinks->upper_bound({Address, reinterpret_cast<FEXCore::Context::ExitFunctionLinkData*>(UINTPTR_MAX)});
    for (auto it = lower; it != upper; it = BlockLinks->erase(it)) {
      it->second(it->first.HostLink);
    }
    auto it = BlockList.find(Address);
    if (it == BlockList.end()) {
      return false;
    }
    Stash.insert_or_assign(Address, std::move(it->second));
    BlockList.erase(it);
    return true;
  }

  // 1 = restored original host, -1 = still rewritten (caller compiles), 0 = no stash.
  int TryReuseAfterSMC(uint64_t Address, const BlockEntry** OutEntry, const LookupCacheWriteLockToken&) {
    auto st = Stash.find(Address);
    if (st == Stash.end()) {
      return 0;
    }
    const uint32_t Len = st->second.GuestCRCLen;
    if (!Len) {
      return 0;
    }
    const uint32_t CRC = FEXCore::Utils::crc32(reinterpret_cast<const uint8_t*>(Address), Len);
    if (CRC != st->second.GuestCRC) {
      return -1;
    }
    st->second.Epoch = AddEpoch.fetch_add(1, std::memory_order_release) + 1;
    auto& Restored = BlockList.insert_or_assign(Address, std::move(st->second)).first->second;
    Stash.erase(st);
    *OutEntry = &Restored;
    return 1;
  }

  // Caller holds any lock on this map (base, read or write token).
  const BlockEntry* FindBlock(uint64_t Address, const LookupCacheBaseLockToken&) {
    auto HostCode = BlockList.find(Address);
    if (HostCode == BlockList.end()) {
      return nullptr;
    }
    return &HostCode->second;
  }

  const BlockEntry* FindBlock(uint64_t Address, const LookupCacheReadLockToken&) {
    auto HostCode = BlockList.find(Address);
    if (HostCode == BlockList.end()) {
      return nullptr;
    }
    return &HostCode->second;
  }

  bool Erase(uint64_t Address, const LookupCacheWriteLockToken&) {
    // Sever any links to this block
    auto lower = BlockLinks->lower_bound({Address, nullptr});
    auto upper = BlockLinks->upper_bound({Address, reinterpret_cast<FEXCore::Context::ExitFunctionLinkData*>(UINTPTR_MAX)});
    for (auto it = lower; it != upper; it = BlockLinks->erase(it)) {
      it->second(it->first.HostLink);
    }

    // Remove from BlockList and Stash so range invalidations cannot leave stale stashed entries
    Stash.erase(Address);
    return BlockList.erase(Address) != 0;
  }

  bool InvalidateRange(uint64_t Start, uint64_t Length) {
    auto lk = AcquireWriteLock();

    auto lower = CodePages.lower_bound(Start >> 12);
    auto upper = CodePages.upper_bound((Start + Length - 1) >> 12);
    if (lower == upper) {
      return false;
    }

    for (auto it = lower; it != upper; it++) {
      for (const auto& Entry : it->second) {
        Erase(Entry, lk);
      }
    }
    CodePages.erase(lower, upper);
    return true;
  }

  // Erases every block entry whose guest address falls inside [Start, Start + Length), even when
  // the reverse page bookkeeping (CodePages) is out of sync with the forward block list.
  void EraseEntriesInRange(uint64_t Start, uint64_t Length, const LookupCacheWriteLockToken& lk) {
    fextl::vector<uint64_t> Entries;
    if (Length < BlockList.size()) {
      for (uint64_t Address = Start; Address - Start < Length; ++Address) {
        if (BlockList.find(Address) != BlockList.end()) {
          Entries.push_back(Address);
        }
      }
    } else {
      for (const auto& [Address, Entry] : BlockList) {
        if (Address >= Start && Address - Start < Length) {
          Entries.push_back(Address);
        }
      }
    }
    for (const auto Address : Entries) {
      Erase(Address, lk);
    }
  }

  void AddBlockLink(uint64_t GuestDestination, FEXCore::Context::ExitFunctionLinkData* HostLink,
                    const FEXCore::Context::BlockDelinkerFunc& delinker, const LookupCacheWriteLockToken&) {
    BlockLinks->insert({{GuestDestination, HostLink}, delinker});
  }

  bool AddBlockExecutableRange(const std::ranges::input_range auto& Addresses, uint64_t Start, uint64_t Length, const LookupCacheWriteLockToken&) {
    bool rv = false;

    for (auto CurrentPage = Start >> 12, EndPage = (Start + Length - 1) >> 12; CurrentPage <= EndPage; CurrentPage++) {
      auto& CodePage = CodePages[CurrentPage];
      rv |= CodePage.empty();
      CodePage.insert(CodePage.end(), Addresses.begin(), Addresses.end());
    }

    return rv;
  }

  void ClearCache(const LookupCacheWriteLockToken&);
};

class LookupCache {
public:
  struct LookupCacheEntry {
    uintptr_t HostCode;
    uintptr_t GuestCode;
  };

  LookupCache(FEXCore::Context::ContextImpl* CTX);
  ~LookupCache();

  // Swaps out the underlying GuestToHostMap and clears all associated caches.
  // This interface requires the previous CodeBuffer to be provided despite not using it. This ensures the shared write lock is still valid.
  void ChangeGuestToHostMapping([[maybe_unused]] CPU::CodeBuffer& Prev, GuestToHostMap& NewMap, const LookupCacheWriteLockToken& lk) {
    ClearThreadLocalCaches(lk);
#ifdef FEX_IOS_HOST
    /* ml#### 9.61: the rollover abandons this map rather than clearing it, so the
     * pooled stubs die with the generation unless they are handed to the new one.
     * Their arenas outlive the map (freed only in ~GuestToHostMap), and
     * LoadIntoPoolSlot's relocation whitelist guarantees they hold no code-buffer
     * pointers, so this is safe to do. Off unless FEX_POOL_RETAIN=1. */
    /* fh6-fex 0004: a chained rollover shares ONE map between generations, so Prev's map and
     * NewMap can now be the same object. Adopting from itself would move each pool arena's
     * ownership onto the very map that already owns it, double-counting the budget. There is
     * nothing to hand over when there is no old generation. */
    if (GuestToHostMap::PoolRetainEnabled() && Shared && Shared != &NewMap) {
      /* ml#### 9.68: bounded. AdoptPooledStubsFrom keeps at most
       * GetRetainArenaBudget() arenas, so a run can no longer hand the image
       * loader a region with no room left in it. */
      const size_t ArenasBefore = NewMap.OwnedPoolArenas.size();
      const size_t Moved = NewMap.AdoptPooledStubsFrom(*Shared);
      if (Moved) {
        const size_t Adopted = NewMap.OwnedPoolArenas.size() - ArenasBefore;
        GuestToHostMap::GetRetainedStubs().fetch_add(Moved, std::memory_order_relaxed);
        GuestToHostMap::GetRetainedArenas().fetch_add(Adopted, std::memory_order_relaxed);
      }
    }
#endif
    Shared = &NewMap;
  }

  uintptr_t FindBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, bool ValidateCRC = false) {
    // Try L1, no lock needed
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[Address & L1PointerMask];
    if (!ValidateCRC && L1Entry.GuestCode == Address) {
      return L1Entry.HostCode;
    }

    // L2 and L3 need to be locked
    uintptr_t HostPtr {};
    {
      std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
        Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheReadLockTime : nullptr);
      auto lk = Shared->AcquireReadLock();
      LockTime.reset();

      if (!ValidateCRC && !DisableL2Cache()) {
        // Try L2
        const auto PageIndex = (Address & (VirtualMemSize - 1)) >> 12;
        const auto PageOffset = Address & (0x0FFF);

        const auto Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
        auto LocalPagePointer = Pointers[PageIndex];

        // Do we a page pointer for this address?
        if (LocalPagePointer) {
          // Find there pointer for the address in the blocks
          auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);

          if (BlockPointers[PageOffset].GuestCode == Address) {
            L1Entry.GuestCode = Address;
            L1Entry.HostCode = BlockPointers[PageOffset].HostCode;
            HostPtr = L1Entry.HostCode;
          }
        }
      }

      if (!HostPtr) {
        // Try L3
        auto Entry = Shared->FindBlock(Address, lk);
        if (Entry) {
          // Under async SMC invalidation, another thread (or BlockLink) can query L3
          // before the background SMC worker erases a modified RIP. Validate the stored
          // guest-byte CRC whenever available so stale blocks are never returned or linked.
          const bool CrcOk = Entry->GuestCRCLen != 0
            ? (FEXCore::Utils::crc32(reinterpret_cast<const uint8_t*>(Address), Entry->GuestCRCLen) == Entry->GuestCRC)
            : !ValidateCRC;
          if (CrcOk) {
            CacheBlockMapping(Address, *Entry, false, lk);
            HostPtr = Entry->HostCode;
          }
        }
      }
    }

    /* ml1431: count on every L2/L3 hit. The instrument used to be gated on
     * DynamicL1Cache() as well, which conflated two decisions: whether to
     * RESIZE the table (a policy, off by default here) and whether to MEASURE
     * how often L1 misses (always interesting). The gate made [l1-miss] print
     * nothing at all in the one configuration that works on this target, so
     * the miss rate and shape could only be observed with the flag that also
     * exits Wine. Resizing stays gated below; only the counting is unconditional. */
    if (HostPtr && (DynamicL1Cache() || Ml1431Shape())) {
      UpdateDynamicL1Stats(Thread, Address, ValidateCRC);
    }

    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedCacheMissCount, 1);

    return HostPtr;
  }

  /* ml1431: opt-in so the measurement can never change the shipped fast path.
   * FEX_L1SHAPE=1 turns on miss counting without enabling the resize policy
   * that DynamicL1Cache() controls, which is the whole point: count in the
   * configuration that works, instead of having to enable the flag that exits
   * Wine. Read once; absent means off and the call site is unchanged. */
  static bool Ml1431Shape() {
    static const bool Enabled = [] {
      const char* V = getenv("FEX_L1SHAPE");
      return V && V[0] != '0';
    }();
    return Enabled;
  }

  void UpdateDynamicL1Stats(FEXCore::Core::InternalThreadState* Thread, uint64_t MissAddress, bool ValidateCRC = false) {
    // If host pointer was found in L2 or L3, then add it to the counter.
    // Keeping track not L1 misses, but specifically L2/L3 hits.
    ++L2L3CacheHits;
#ifdef FEX_IOS_HOST
    {   /* ml1124: process-wide L1-miss rate (every 2^20 misses, with the time) */
      static std::atomic<uint64_t> IosL1Misses {0};
      static std::atomic<int64_t> IosL1LastNs {0};
      /* ml1339: WHICH RIPs miss L1, and does the miss repeat for one RIP.
       *
       * The 2026-11-27 run measured ~8-9M L1 misses/s sustained for minutes --
       * 1.7e9 in one session against ~13K real compiles -- while [CB_SUMMARY]
       * showed L1ptr == cacheL1 (so the emitted probe is not reading a stale
       * pointer) and hottest_rip concentrated ~all CompileBlock traffic on ONE
       * guest RIP. Two readings fit that and need opposite fixes:
       *
       *   - one RIP dominating: the block is put in L1 by CacheBlockMapping on
       *     every L3 hit yet missed again on the next entry, so something
       *     between entries invalidates/bypasses it (SMC per-RIP CRC path,
       *     code-buffer remap, or an entry path that skips L1);
       *   - two or more RIPs dominating: L1 is indexed by
       *     (RIP >> 4) & (CurrentL1Entries - 1), so guest addresses 2 MB apart
       *     with the table at its 128K-entry cap share a slot and evict each
       *     other forever. On a 184 MB binary that is easy to hit.
       *
       * Print the top few missing RIPs with the rate. Diagnostic only; the
       * counts are plain racy increments on the same 2^20 cadence as the rate.
       *
       * ml1431: this used to be four slots replaced round-robin by whichever
       * distinct RIP was seen next (IosRipSeq & 3). With millions of distinct
       * misses between prints that keeps the four MOST RECENTLY SEEN misses,
       * not the hottest: the storm-era lines read top miss_rip[0]=...x65
       * against 1,048,576 misses in the window, and a 4-entry live set cannot
       * do better whatever the workload does. It could never answer the
       * question it was built for, which is whether ONE RIP holds the storm
       * (a bypassing entry path) or many do (2 MB congruence / resize churn).
       *
       * A direct-mapped counter bank answers it in one array index: if a single
       * RIP holds most of the misses, its bucket holds most of the count and
       * that is visible at once. Collisions only blur dominance when two RIPs
       * are 1 KiB apart ((Rip >> 4) & 63), which is harmless for deciding
       * "one vs many", and it costs one compare and one increment per miss. */
      struct RipBucket { std::atomic<uint64_t> Rip; std::atomic<uint64_t> N; };
      static RipBucket Buckets[64] {};
      {
        const uint64_t Key = (MissAddress >> 4) & 63;
        /* ml1431b: count EVERY miss into its bucket, unconditionally. The first
         * version reset a bucket whenever a different RIP claimed it, which
         * reproduced the original defect in miniature: with a wide spread of
         * distinct misses every bucket restarted at 1 and the report read
         * "top bucket holds 0.0%" no matter what the workload did.
         *
         * Accumulating per bucket is what makes the question answerable. There
         * are 64 buckets, so uniform traffic puts ~1.6% in each; if one RIP
         * holds most of the misses its bucket holds most of the count, and the
         * RIP stored alongside identifies it (the stored RIP is the most recent
         * claimant, i.e. display only -- the COUNT is the evidence). */
        Buckets[Key].N.fetch_add(1, std::memory_order_relaxed);
        Buckets[Key].Rip.store(MissAddress, std::memory_order_relaxed);
      }
      /* The two largest buckets IN THE WINDOW, scanned only when a line is printed.
       *
       * ml1431c: the buckets accumulate for the whole session, but the line divides
       * by ONE window (2^20), so the reported share was cumulative/window and could
       * not be a percentage at all: on device it read 3036.9%, i.e. N0 ~= 31.8M
       * against a 1,048,576 window. That also invalidated the verdict next to it --
       * the dominance test was `N0 > 524288`, which a cumulative counter passes
       * trivially after a few minutes whatever the workload does, so "ONE RIP
       * dominates: the block re-enters through a path that skips L1" was asserted,
       * not measured, and it steers the fix at the wrong subsystem.
       *
       * So keep the previous snapshot and report the DELTA since the last print.
       * The denominator is the summed delta rather than 2^20 exactly (concurrent
       * misses race the tick); the sum is what the buckets actually saw in the
       * window, which makes the shares self-consistent and <=100% by construction.
       * The stored RIP is still the most recent claimant, i.e. display only. */
      static uint64_t Prev[64] {};
      auto TopBuckets = [](uint64_t& R0, uint64_t& N0, uint64_t& R1, uint64_t& N1,
                           uint64_t& WindowTotal, uint64_t& WindowMisses) {
        R0 = N0 = R1 = N1 = 0;
        WindowTotal = 0;
        unsigned i = 0;
        for (auto& B : Buckets) {
          const uint64_t N = B.N.load(std::memory_order_relaxed);
          const uint64_t D = N - Prev[i];
          Prev[i] = N;
          ++i;
          WindowTotal += D;
          if (D == 0) continue;
          if (D > N0) {
            R1 = R0; N1 = N0;
            R0 = B.Rip.load(std::memory_order_relaxed); N0 = D;
          } else if (D > N1) {
            R1 = B.Rip.load(std::memory_order_relaxed); N1 = D;
          }
        }
        WindowMisses = WindowTotal;
      };
      const uint64_t M = IosL1Misses.fetch_add(1, std::memory_order_relaxed) + 1;
      /* ml1340: how many of these misses were forced past L1 by ValidateCRC.
       *
       * FindBlock's L1 probe is `if (!ValidateCRC && L1Entry.GuestCode ==
       * Address)`, and ValidateCRC is only true when this exact RIP was just
       * SMC-invalidated (LastSMCInvalidateRIP == RIP, cleared after one use).
       * ml1339 measured 99.998% of all misses on ONE RIP that is written back
       * to L1 on every L3 hit -- so if most of those misses arrive with
       * ValidateCRC set, something re-invalidates that RIP between every entry
       * (a write to a writable page that also holds its code, which
       * FEX_SMCCHECKS=full turns into a per-RIP revalidation) and the fix is
       * chunk-granular invalidation, not a bigger L1. If it is zero, the block
       * is entering through a path that skips L1 and SMC is not involved. */
      static std::atomic<uint64_t> IosL1MissesCRC {0};
      if (ValidateCRC) {
        IosL1MissesCRC.fetch_add(1, std::memory_order_relaxed);
      }
      if ((M & 0xfffff) == 0) {
        const int64_t Now = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
        const int64_t Last = IosL1LastNs.exchange(Now, std::memory_order_relaxed);
        if (Last) {
          uint64_t R0, N0, R1, N1, WindowTotal, WindowMisses;
          TopBuckets(R0, N0, R1, N1, WindowTotal, WindowMisses);
          /* ml1431c: `0x{:x}x{}` printed as `0x7071410000x31844199` -- address and
           * count run together with no separator, so it cannot be read off the log.
           * The count goes in parentheses, and the share below is that count over
           * the window, so both are directly checkable against each other. */
          LogMan::Msg::EFmt("[l1-miss] ml1124 {} L1 misses total, {:.0f}/s over the last 2^20; "
                            "top miss_rip[0]=0x{:x} ({}) miss_rip[1]=0x{:x} ({}) crc={}",
                            M, 1048576.0 * 1e9 / double(Now - Last), R0, N0, R1, N1,
                            IosL1MissesCRC.load(std::memory_order_relaxed));
          /* ml1431: say outright whether one RIP explains the window. The threshold
           * is half the misses the buckets actually saw this window, which is what
           * "one RIP dominates" means; below it, say so rather than guessing. */
          const double Share = WindowMisses ? 100.0 * double(N0) / double(WindowMisses) : 0.0;
          LogMan::Msg::EFmt("[l1-miss] ml1431 top bucket holds {:.1f}% of {} window misses ({})",
                            Share, WindowMisses,
                            N0 > WindowMisses / 2
                                ? "ONE RIP dominates: the block re-enters through a path that skips L1"
                                : "no single RIP dominates (uniform over 64 buckets would be 1.6%): suspect many-RIP aliasing or resize churn");
        }
      }
    }
#endif

#ifdef FEX_IOS_HOST
    /* ml1059: this runs on EVERY L1 miss, and system_clock::now() is a call through a
     * GetProcAddress'd kernelbase pointer. On iOS such a pointer names the image's
     * non-executable backing, so each call is an exec fault -> Mach exception ->
     * redirect to the pool copy: measured as the exception thread pinned at 32-54%
     * CPU and the hottest guest threads stalling a kernel round trip per lookup miss
     * (>= 1.38M redirects at this one pc in a 10-minute run). The heuristic only
     * needs a coarse rate, so look at the clock once per 256 hits; the hit COUNT
     * stays exact. */
    if (L2L3CacheHits & 0xff) return;
#endif
    const auto CurrentTime = std::chrono::system_clock::now();
    const auto Period = CurrentTime - LastPeriod;
    if (Period >= SamplePeriod) {
      // If larger than the sample period then check if we need to increase L1 cache size.
      const double AveragePerSecond = static_cast<double>(L2L3CacheHits) /
                                      static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(Period).count()) * 1000.0;

      if (DynamicL1Cache() && AveragePerSecond >= DynamicL1CacheIncreaseCountHeuristic()) {
        if (CurrentL1Entries < MAX_L1_ENTRIES) {
          /* iOS-Madeira ml1401: recommit and zero the grown range.
           *
           * The shrink branch below decommits everything from CurrentL1Entries
           * up to MAX_L1_ENTRIES and never recommits it. Growing again then
           * doubles CurrentL1Entries over a range that is still
           * MEM_RESERVE/PAGE_NOACCESS: AddL1Entry writes there from host C++
           * and faults, and until it does, the entries it is about to use are
           * not the zeroes the lookup path assumes. That is the same defect the
           * DroidDeck FH6 build ships as fex/0003-l1-recommit-on-grow.patch,
           * where it is described as a hard hang when Forza Horizon 6 enters
           * the world; on iOS the table is capped at 128K entries, so it reaches
           * the shrink/regrow cycle sooner, not later.
           *
           * VirtualDontNeed(..., true) decommits and recommits, which leaves the
           * whole doubled range committed, readable and zero. */
          FEXCore::Allocator::VirtualDontNeed(reinterpret_cast<void*>(L1Pointer),
                                              (CurrentL1Entries << 1) * sizeof(LookupCacheEntry), true);

          CurrentL1Entries <<= 1;
          L1PointerMask = CurrentL1Entries - 1;

          // Update the thread's L1 pointer mask to increase how much cache it uses.
          // Since we're in C-code, this is safe to update here.
          Thread->CurrentFrame->State.L1Mask = GetScaledL1PointerMask();
        }
      } else if (DynamicL1Cache() && AveragePerSecond < DynamicL1CacheDecreaseCountHeuristic()) {
        if (CurrentL1Entries > MIN_L1_ENTRIES) {
          CurrentL1Entries >>= 1;
          L1PointerMask = CurrentL1Entries - 1;

          // Madvise the entries that we are dropping. Gives the memory back to the OS.
          LookupCacheEntry* FirstZeroL1Entry = &reinterpret_cast<LookupCacheEntry*>(L1Pointer)[CurrentL1Entries];
          size_t ZeroMemorySize = (MAX_L1_ENTRIES - CurrentL1Entries) * sizeof(LookupCacheEntry);
          FEXCore::Allocator::VirtualDontNeed(FirstZeroL1Entry, ZeroMemorySize, false);

          // Update the thread's L1 pointer mask to increase how much cache it uses.
          // Since we're in C-code, this is safe to update here.
          Thread->CurrentFrame->State.L1Mask = GetScaledL1PointerMask();
        }
      }

      // Update Last period to start again.
      LastPeriod = CurrentTime;
      L2L3CacheHits = 0;
    }
  }

  GuestToHostMap* Shared = nullptr;

  // Appends a list of Block {Address} to CodePages [Start, Start + Length)
  // Returns true if new pages are marked as containing code
  bool AddBlockExecutableRange(FEXCore::Core::InternalThreadState* Thread, const fextl::set<uint64_t>& Addresses, uint64_t Start, uint64_t Length) {
    std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
      Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheWriteLockTime : nullptr);
    auto lk = Shared->AcquireWriteLock();
    LockTime.reset();

    return Shared->AddBlockExecutableRange(Addresses, Start, Length, lk);
  }

  // Adds to Guest -> Host code mapping
  void AddBlockMapping(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, const fextl::vector<uint64_t>& CodePages, void* HostCode) {
    std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
      Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheWriteLockTime : nullptr);
    auto lk = Shared->AcquireWriteLock();
    LockTime.reset();

    const auto& Entry = Shared->AddBlockMapping(Address, CodePages, HostCode, lk);

    // hbl2add: LoopTop checks L2 before spilling to C++ FindBlock. Filling L2
    // here avoids an immediate miss+spill on the very next entry to this block.
    CacheBlockMapping(Address, Entry, false, lk);
  }

  void CacheBlockMappingLocked(uint64_t Address, const GuestToHostMap::BlockEntry& Entry, const LookupCacheBaseLockToken& lk) {
    // hbl2add: LoopTop checks L2 before spilling to C++ FindBlock. Filling L2
    // here avoids an immediate miss+spill on the very next entry to this block.
    // hbl2add: LoopTop checks L2 before spilling to C++ FindBlock. Filling L2
    // here avoids an immediate miss+spill on the very next entry to this block.
    CacheBlockMapping(Address, Entry, false, lk);
  }

  int TryReuseAfterSMC(uint64_t Address, uint64_t* OutHost) {
    auto lk = Shared->AcquireWriteLock();
    const GuestToHostMap::BlockEntry* Restored = nullptr;
    const int Res = Shared->TryReuseAfterSMC(Address, &Restored, lk);
    if (Res == 1 && Restored) {
      CacheBlockMapping(Address, *Restored, false, lk);
      *OutHost = Restored->HostCode;
    }
    return Res;
  }

  // Owning thread only. Clears this thread's L1/L2 for Address without the shared write lock.
  void InvalidateLocalCache(uint64_t Address) {
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[Address & L1PointerMask];
    if (L1Entry.GuestCode == Address) {
      L1Entry.GuestCode = 0;
    }
    if (L2Enabled && PagePointer) {
      uint64_t Addr = Address & (VirtualMemSize - 1);
      const uint64_t PageOffset = Addr & 0x0FFF;
      Addr >>= 12;
      auto* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      const uint64_t LocalPagePointer = Pointers[Addr];
      if (LocalPagePointer) {
        auto* BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);
        BlockPointers[PageOffset].GuestCode = 0;
        BlockPointers[PageOffset].HostCode = 0;
      }
    }
  }

  GuestToHostMap* GetSharedMap() const {
    return Shared;
  }

  // Invalidates L1/L2 for a given guest block
  void InvalidateCache(uint64_t Address, const LookupCacheWriteLockToken& lk) {
    // Do L1
#if defined(_WIN32)
    // A dynamic L1 changes size, and an entry stays at the index the size of its time gave it: check
    // the index under every size up to the current one. Missed, the entry came back to life when the
    // cache returned to that size and sent the address to its old translation (HotSpot, rewriting
    // code it runs, failed one launch in three). Entries past the current size were decommitted when
    // the cache shrank.
    for (size_t Entries = DynamicL1Cache() ? MIN_L1_ENTRIES : L1PointerMask + 1; Entries <= L1PointerMask + 1; Entries <<= 1) {
      auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[Address & (Entries - 1)];
#else
    {
      auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[Address & L1PointerMask];
#endif
      if (L1Entry.GuestCode == Address) {
        L1Entry.GuestCode = 0;
        // Leave L1Entry.HostCode as is, so that concurrent lookups won't read a null pointer
        // This is a soft guarantee for cross thread invalidation, as atomics are not used
        // and it hasn't been thoroughly tested
      }
    }

    if (!DisableL2Cache()) {
      // Do full map
      Address = Address & (VirtualMemSize - 1);
      uint64_t PageOffset = Address & (0x0FFF);
      Address >>= 12;

      uintptr_t* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      uint64_t LocalPagePointer = Pointers[Address];
      if (!LocalPagePointer) {
        // Page for this code didn't even exist, nothing to do
        return;
      }

      // Page exists, just set the offset to zero
      auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);
      BlockPointers[PageOffset].GuestCode = 0;
      BlockPointers[PageOffset].HostCode = 0;
    }
  }

  // Invalidates all L1/L2 entries for all guest block that intersect the given range
  bool InvalidateCacheRange(uint64_t Start, uint64_t Length) {
    auto lk = Shared->AcquireWriteLock();

    auto lower = CachedCodePages.lower_bound(Start >> 12);
    auto upper = CachedCodePages.upper_bound((Start + Length - 1) >> 12);

    for (auto it = lower; it != upper; it++) {
      for (const auto& Entry : it->second) {
        InvalidateCache(Entry, lk);
      }
    }
    bool ret = upper != lower;
    CachedCodePages.erase(lower, upper);
    return ret;
  }

  // Invalidates one entry even when it has no executable-page bookkeeping. This is needed for
  // stale boundary entries that cannot be reached through the page-based range index.
  bool InvalidateBlock(uint64_t Address) {
    auto lk = Shared->AcquireWriteLock();
    const bool Removed = Shared->Erase(Address, lk);
    InvalidateCache(Address, lk);
    return Removed;
  }

  // Drops this thread's L1/L2 entry for one block; the shared map is handled by the caller.
  void InvalidateCachedBlock(uint64_t Address) {
    auto lk = Shared->AcquireWriteLock();
    InvalidateCache(Address, lk);
  }

  // Protection-change callbacks can precede writes, leaving an entry without reverse page
  // bookkeeping. Sweep the concrete lookup layers when execution is about to resume after such a
  // write.
  void InvalidateUntrackedRange(uint64_t Start, uint64_t Length) {
    auto lk = Shared->AcquireWriteLock();
    Shared->EraseEntriesInRange(Start, Length, lk);

    const uint64_t End = Start + Length;
    auto* L1Entries = reinterpret_cast<LookupCacheEntry*>(L1Pointer);
    if (Length < CurrentL1Entries) {
      // L1 is direct-mapped by guest address, so only these slots can hold the range.
      for (uint64_t Address = Start; Address != End; ++Address) {
        auto& L1Entry = L1Entries[Address & L1PointerMask];
        if (L1Entry.GuestCode == Address) {
          L1Entry.GuestCode = 0;
        }
      }
    } else {
      for (size_t i = 0; i < CurrentL1Entries; ++i) {
        const uint64_t Address = L1Entries[i].GuestCode;
        if (Address >= Start && Address < End) {
          L1Entries[i].GuestCode = 0;
        }
      }
    }

    if (!DisableL2Cache()) {
      auto* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      const uint64_t FirstPage = Start >> 12;
      const uint64_t LastPage = (End - 1) >> 12;
      for (uint64_t Page = FirstPage; Page <= LastPage; ++Page) {
        const uint64_t PageIndex = Page & ((VirtualMemSize >> 12) - 1);
        if (const uintptr_t LocalPagePointer = Pointers[PageIndex]) {
          auto* Entries = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);
          const size_t FirstOffset = Page == FirstPage ? Start & 0xfff : 0;
          const size_t LastOffset = Page == LastPage ? ((End - 1) & 0xfff) + 1 : 0x1000;
          memset(Entries + FirstOffset, 0, (LastOffset - FirstOffset) * sizeof(LookupCacheEntry));
        }
      }
    }
  }

  void AddBlockLink(uint64_t GuestDestination, FEXCore::Context::ExitFunctionLinkData* HostLink,
                    const FEXCore::Context::BlockDelinkerFunc& delinker, const LookupCacheWriteLockToken& lk) {
    Shared->AddBlockLink(GuestDestination, HostLink, delinker, lk);
  }

  void ClearCache(const LookupCacheWriteLockToken&);
  void ClearL2Cache(const LookupCacheBaseLockToken&);
  void ClearThreadLocalCaches(const LookupCacheWriteLockToken&);

  uintptr_t GetL1Pointer() const {
    return L1Pointer;
  }
  uintptr_t GetScaledL1PointerMask() const {
    return L1PointerMask << FEXCore::ilog2(sizeof(LookupCache::LookupCacheEntry));
  }
  uintptr_t GetPagePointer() const {
    // ml606: publish NULL when there is no L2 region. The JIT never loads
    // Pointers.L2Pointer in this mode (Dispatcher.cpp:279), so a null here is
    // inert — and if anything ever does dereference it, it faults at 0 rather
    // than wandering into whatever now lives at the old address.
    return L2Enabled ? PagePointer : 0;
  }
  uintptr_t GetVirtualMemorySize() const {
    return VirtualMemSize;
  }

  // This needs to be taken before reads or writes to L2, L3, CodePages,
  // and before writes to L1. Concurrent access from a thread that this LookupCache doesn't belong to
  // may only happen during cross thread invalidation (::Erase).
  // All other operations must be done from the owning thread.
  // Some care is taken so that L1 lookups can be done without locks, and even tearing is unlikely to lead to a crash.
  // This approach has not been fully vetted yet.
  // Also note that L1 lookups might be inlined in the JIT Dispatcher and/or block ends.
  auto AcquireWriteLock() {
    return Shared->AcquireWriteLock();
  }

private:
  void CacheBlockMapping(uint64_t Address, const GuestToHostMap::BlockEntry& Entry, bool L1Only, const LookupCacheBaseLockToken& lk) {
    for (const auto& CodePage : Entry.CodePages) {
      CachedCodePages[CodePage >> 12].insert(Address);
    }

    // Do L1
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[Address & L1PointerMask];
    L1Entry.GuestCode = Address;
    L1Entry.HostCode = Entry.HostCode;

    if (!DisableL2Cache() && !L1Only) {
      // Do ful map
      auto FullAddress = Address;
      Address = Address & (VirtualMemSize - 1);

      uint64_t PageOffset = Address & (0x0FFF);
      Address >>= 12;

      uintptr_t* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      uint64_t LocalPagePointer = Pointers[Address];
      if (!LocalPagePointer) {
        // We don't have a page pointer for this address
        // Allocate one now if we can
        uintptr_t NewPageBacking = AllocateBackingForPage();
        if (!NewPageBacking) {
          // Couldn't allocate, clear L2 and retry
          ClearL2Cache(lk);
          CacheBlockMapping(FullAddress, Entry, false, lk);
          return;
        }
        Pointers[Address] = NewPageBacking;
        LocalPagePointer = NewPageBacking;
      }

      // Add the new pointer to the page block
      auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);

      // This silently replaces existing mappings
      BlockPointers[PageOffset].GuestCode = FullAddress;
      BlockPointers[PageOffset].HostCode = Entry.HostCode;
    }
  }

  uintptr_t AllocateBackingForPage() {
    uintptr_t NewBase = AllocateOffset;
    uintptr_t NewEnd = AllocateOffset + SIZE_PER_PAGE;

    if (NewEnd >= CODE_SIZE) {
      // We ran out of block backing space. Need to clear the block cache and tell the JIT cores to clear their caches as well
      // Tell whatever is calling this that it needs to do it.
      return 0;
    }

    AllocateOffset = NewEnd;
    return PageMemory + NewBase;
  }

  // Maps from a page index to all blocks in the page that have at some point been fetched into L1/L2
  fextl::map<uint64_t, fextl::robin_set<uint64_t>> CachedCodePages;

  uintptr_t PagePointer;
  uintptr_t PageMemory;
  uintptr_t L1Pointer;
  uintptr_t L1PointerMask;

  size_t TotalCacheSize;

  // iOS-Madeira ml606: L1-ONLY LAYOUT when the L2 cache is disabled.
  //
  // The full layout is [L2 page table][CODE_SIZE arena][L1] contiguous — on iOS
  // 16MB + 32MB + 2MB = 50MB per guest thread, and FEX_IOS_HOST COMMITS it all
  // up front (the auto-commit-on-AV path doesn't work here). DisableL2Cache
  // defaults to TRUE and Dispatcher.cpp:279 emits `b(&NoBlock)` instead of any
  // L2 lookup when it is set, so on the shipping config those 48MB per thread
  // were allocated, committed and scrubbed but never read. ml605 had ~100 live
  // caches when it was jetsam-killed at 4080/4096MB with fex=1234MB dirty.
  //
  // L2Enabled is snapshotted ONCE here. Do not re-consult the config later:
  // Dispatcher and each LookupCache would otherwise sample it independently and
  // could disagree, which would emit an L2 lookup against an L1-only allocation.
  //
  // AllocationBase/AllocationSize describe what was ACTUALLY mapped, so the
  // destructor and the clear paths stay correct in both layouts rather than
  // operating on PagePointer/TotalCacheSize which only describe the full one.
  bool L2Enabled;
  uintptr_t AllocationBase;
  size_t AllocationSize;

  // Start with 8k entries in L1 to give 128KB of L1 cache to each thread.
  // Max out at 1 million entries to give each thread 16MB of L1 cache maximum.
  constexpr static size_t MIN_L1_ENTRIES = 8 * 1024;        // Must be a power of 2
#ifdef FEX_IOS_HOST
  /* iOS-Madeira ml363: cap the dynamic-L1 growth ceiling at 128K entries (2MB)
   * instead of 1M (16MB). A hot thread's L1 inserts hash-scatter across the
   * whole array, so a few thousand cached blocks dirty nearly every 16KB page
   * of whatever the ceiling allows — ml362 [phys-map] measured ~29MB dirty
   * per thread cache with ~40 guest threads ≈ 1GB against the 4096MB jetsam
   * limit, even with construction memsets removed (zero-scrub stale=0 on all
   * 42 threads). 2MB bounds that at ~80MB fleet-wide; hot threads fall back
   * to L2 more often (hit rate was 77% at the 8K MINIMUM, so the ceiling cut
   * is expected to cost little). Also shrinks each per-thread allocation by
   * 14MB ([TI-IC] lookupcache-alloc size drops 0x6000000 → 0x5200000, which
   * doubles as the deploy marker). */
  constexpr static size_t MAX_L1_ENTRIES = 128 * 1024; // Must be a power of 2
#else
  constexpr static size_t MAX_L1_ENTRIES = 1 * 1024 * 1024; // Must be a power of 2
#endif

#ifdef FEX_IOS_HOST
  /* iOS-Madeira: halve the per-thread block-backing arena — it's committed
   * upfront on iOS (see LookupCache.cpp) and 128MB × ~19 threads was OOM-ing
   * the process. 64MB still backs 1024 guest code pages per thread; on
   * overflow AllocateBackingForPage returns 0 → clean ClearCodeCache.
   *
   * ml387: halved again 64→32MB — VA, not footprint, is now the wall: the
   * guest band hit 38MB free with ~50 live lookupcaches at 82MB each
   * (0x5200000). 32MB still backs 512 guest code pages per thread; overflow
   * remains a clean ClearCodeCache. New [TI-IC] lookupcache-alloc marker:
   * 0x3200000. */
  constexpr static size_t CODE_SIZE = 32 * 1024 * 1024;
#else
  constexpr static size_t CODE_SIZE = 128 * 1024 * 1024;
#endif
  constexpr static size_t SIZE_PER_PAGE = FEXCore::Utils::FEX_PAGE_SIZE * sizeof(LookupCacheEntry);
  constexpr static size_t MAX_L1_SIZE = MAX_L1_ENTRIES * sizeof(LookupCacheEntry);

  size_t AllocateOffset {};

  FEXCore::Context::ContextImpl* ctx;
  uint64_t VirtualMemSize {};

  size_t CurrentL1Entries = MIN_L1_ENTRIES;
  uint64_t L2L3CacheHits {};
  std::chrono::time_point<std::chrono::system_clock> LastPeriod {};
  constexpr static std::chrono::seconds SamplePeriod {1};
  FEX_CONFIG_OPT(DynamicL1CacheIncreaseCountHeuristic, DYNAMICL1CACHEINCREASECOUNTHEURISTIC);
  FEX_CONFIG_OPT(DynamicL1CacheDecreaseCountHeuristic, DYNAMICL1CACHEDECREASECOUNTHEURISTIC);

  FEX_CONFIG_OPT(DynamicL1Cache, DYNAMICL1CACHE);
  FEX_CONFIG_OPT(DisableL2Cache, DISABLEL2CACHE);
};
} // namespace FEXCore
