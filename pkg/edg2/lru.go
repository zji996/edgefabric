package edg2

import (
	"container/list"
	"sync"
)

// Chunk claim states returned by LRU.ClaimBatch.
const (
	ChunkLiteral uint8 = iota // newly claimed; caller must send literal and settle
	ChunkInFrame              // repeat of an earlier literal in the same frame; ref only, not recipe-eligible
	ChunkHeld                 // confirmed held by the decoder; ref or recipe-eligible
)

// DefaultRecipeBytes caps the recipe LRU on both encoder and decoder. At ~32
// chunks (~512 B + 128 B entry overhead) per recipe, 8 MiB covers roughly 4 GiB
// of chunk history.
const (
	DefaultRecipeBytes = 8 << 20
	RecipeEntryBytes   = 128 // recipeEntry/lruEntry struct, list.Element, map slot
)

// LRUStats summarizes the current utilization and lifetime hit/miss metrics of an LRU.
type LRUStats struct {
	Entries   int
	UsedBytes int64
	Capacity  int64
	Hits      int64
	Misses    int64
	Evictions int64
}

// HitRate returns hits / (hits + misses), or 0 when no lookups have occurred.
func (s LRUStats) HitRate() float64 {
	total := s.Hits + s.Misses
	if total == 0 {
		return 0
	}
	return float64(s.Hits) / float64(total)
}

// IndexLRU is the encoder-side byte-bounded index LRU (keys and sizes only, value is nil).
type IndexLRU = LRU

// ChunkCache is the decoder-side byte-bounded chunk cache (keys, sizes, and immutable chunk bytes).
type ChunkCache = LRU

// LRU is a byte-bounded LRU keyed by 128-bit truncated SHA-256 digests. The
// encoder keeps sizes only (value nil); the decoder keeps the immutable chunk bytes.
type LRU struct {
	mu        sync.Mutex
	capacity  int64
	used      int64
	order     *list.List
	items     map[Key16]*list.Element
	hits      int64
	misses    int64
	evictions int64
}

type lruEntry struct {
	key   Key16
	size  int64
	value []byte // immutable once inserted; safe to read outside mu after snapshot
	// Encoder only: frames carrying the chunk that have no answer yet, and
	// whether the decoder has read one of them.
	pending int32
	held    bool
}

// NewLRU creates a byte-bounded LRU with the given byte capacity.
func NewLRU(capacity int64) *LRU {
	return &LRU{
		capacity: capacity,
		order:    list.New(),
		items:    make(map[Key16]*list.Element),
	}
}

// NewIndexLRU creates an encoder-side index LRU bounded by indexBytes.
func NewIndexLRU(indexBytes int64) *IndexLRU { return NewLRU(indexBytes) }

// NewChunkCache creates a decoder-side chunk cache bounded by cacheBytes.
func NewChunkCache(cacheBytes int64) *ChunkCache { return NewLRU(cacheBytes) }

// Capacity returns the configured byte budget of the LRU.
func (c *LRU) Capacity() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.capacity
}

// Put records key; value may be nil when only presence/size matters.
// Entries inserted via Put are marked held immediately.
func (c *LRU) Put(key Key16, size int, value []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.order.MoveToFront(el)
		el.Value.(*lruEntry).held = true
		return
	}
	c.addLocked(&lruEntry{key: key, size: int64(size), value: value, held: true})
}

// Claim is the encoder's single-key lookup: it reports whether the decoder
// holds key. Otherwise one more frame is about to carry the entry, until Settle.
func (c *LRU) Claim(key Key16, size int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.claimLocked(key, size) {
		c.hits++
		return true
	}
	c.misses++
	return false
}

func (c *LRU) claimLocked(key Key16, size int) bool {
	if el, ok := c.items[key]; ok {
		c.order.MoveToFront(el)
		entry := el.Value.(*lruEntry)
		if entry.held {
			return true
		}
		entry.pending++
		return false
	}
	c.addLocked(&lruEntry{key: key, size: int64(size), pending: 1})
	return false
}

// ClaimBatch claims all keys for one frame under a single lock acquisition.
// states must have len(states) == len(keys). It returns the keys that were
// claimed as literals (to be passed to Settle). Repeats of a literal earlier in
// the same frame are marked ChunkInFrame without double-incrementing pending.
func (c *LRU) ClaimBatch(keys []Key16, sizes []int, states []uint8) []Key16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var inFrame map[Key16]struct{}
	var lits []Key16
	for i, key := range keys {
		if inFrame != nil {
			if _, dup := inFrame[key]; dup {
				states[i] = ChunkInFrame
				c.hits++
				continue
			}
		}
		if c.claimLocked(key, sizes[i]) {
			states[i] = ChunkHeld
			c.hits++
			continue
		}
		c.misses++
		if inFrame == nil {
			inFrame = make(map[Key16]struct{})
		}
		inFrame[key] = struct{}{}
		states[i] = ChunkLiteral
		lits = append(lits, key)
	}
	return lits
}

// Settle ends a frame's claims. When read is true (decoder accepted/read the
// frame), its entries are marked held; otherwise each is dropped unless held
// already or still referenced by another in-flight frame.
func (c *LRU) Settle(keys []Key16, read bool) {
	if len(keys) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, key := range keys {
		el, ok := c.items[key]
		if !ok {
			continue
		}
		entry := el.Value.(*lruEntry)
		if entry.pending > 0 {
			entry.pending--
		}
		if read {
			entry.held = true
		} else if !entry.held && entry.pending == 0 {
			c.removeLocked(el)
		}
	}
}

func (c *LRU) addLocked(entry *lruEntry) {
	c.items[entry.key] = c.order.PushFront(entry)
	c.used += entry.size
	for c.used > c.capacity {
		last := c.order.Back()
		if last == nil {
			break
		}
		c.removeLocked(last)
		c.evictions++
	}
}

// Get returns (value, true) and refreshes the entry when present.
func (c *LRU) Get(key Key16) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		c.misses++
		return nil, false
	}
	c.hits++
	c.order.MoveToFront(el)
	return el.Value.(*lruEntry).value, true
}

// Remove deletes key from the LRU if present.
func (c *LRU) Remove(key Key16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.removeLocked(el)
	}
}

func (c *LRU) removeLocked(el *list.Element) {
	entry := el.Value.(*lruEntry)
	c.used -= entry.size
	c.order.Remove(el)
	delete(c.items, entry.key)
}

// Reset clears all entries and releases references to their backing memory.
func (c *LRU) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order.Init()
	c.items = make(map[Key16]*list.Element)
	c.used = 0
}

// Stats returns the current number of entries and accounted bytes.
func (c *LRU) Stats() (entries int, used int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items), c.used
}

// Metrics returns a point-in-time snapshot of utilization and hit/miss counters.
func (c *LRU) Metrics() LRUStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return LRUStats{
		Entries:   len(c.items),
		UsedBytes: c.used,
		Capacity:  c.capacity,
		Hits:      c.hits,
		Misses:    c.misses,
		Evictions: c.evictions,
	}
}

type indexSnapshotEntry struct {
	key  Key16
	size uint32
}

// snapshotIndexLocked returns confirmed-held entries in oldest-to-newest (LRU -> MRU) order.
func (c *LRU) snapshotIndex() []indexSnapshotEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]indexSnapshotEntry, 0, len(c.items))
	for el := c.order.Back(); el != nil; el = el.Prev() {
		entry := el.Value.(*lruEntry)
		if !entry.held {
			continue
		}
		if entry.size <= 0 || entry.size > int64(^uint32(0)) {
			continue
		}
		out = append(out, indexSnapshotEntry{key: entry.key, size: uint32(entry.size)})
	}
	return out
}

type cacheSnapshotEntry struct {
	key   Key16
	value []byte // immutable slice header copied under short lock; payload is never copied
}

// snapshotCache returns slice-header snapshots of all entries with non-empty values
// in oldest-to-newest (LRU -> MRU) order under a short lock (<5ms for 4 GiB cache).
func (c *LRU) snapshotCache() []cacheSnapshotEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]cacheSnapshotEntry, 0, len(c.items))
	for el := c.order.Back(); el != nil; el = el.Prev() {
		entry := el.Value.(*lruEntry)
		if len(entry.value) == 0 {
			continue
		}
		out = append(out, cacheSnapshotEntry{key: entry.key, value: entry.value})
	}
	return out
}

// RecipeLRU is a byte-bounded decoder-side cache of EDG2 recipes. It stores
// only the chunk digest list (never chunk payload bytes), bounded by the total
// digest bytes held plus per-entry metadata overhead.
type RecipeLRU struct {
	mu        sync.Mutex
	capacity  int64
	used      int64
	order     *list.List
	items     map[Key16]*list.Element
	hits      int64
	misses    int64
	evictions int64
}

type recipeEntry struct {
	key    Key16
	size   int64
	hashes []Key16 // immutable once inserted
}

// NewRecipeLRU creates a byte-bounded decoder-side recipe cache.
func NewRecipeLRU(capacity int64) *RecipeLRU {
	return &RecipeLRU{
		capacity: capacity,
		order:    list.New(),
		items:    make(map[Key16]*list.Element),
	}
}

// Capacity returns the configured byte budget of the recipe LRU.
func (c *RecipeLRU) Capacity() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.capacity
}

// Put stores a recipe mapping key -> hashes (immutable slice).
func (c *RecipeLRU) Put(key Key16, hashes []Key16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.order.MoveToFront(el)
		return
	}
	entry := &recipeEntry{
		key:    key,
		size:   int64(RecipeEntryBytes + len(hashes)*len(Key16{})),
		hashes: hashes,
	}
	c.items[key] = c.order.PushFront(entry)
	c.used += entry.size
	for c.used > c.capacity {
		last := c.order.Back()
		if last == nil {
			break
		}
		c.removeLocked(last)
		c.evictions++
	}
}

// Get returns the chunk digest list for key and refreshes its LRU position.
func (c *RecipeLRU) Get(key Key16) ([]Key16, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		c.misses++
		return nil, false
	}
	c.hits++
	c.order.MoveToFront(el)
	return el.Value.(*recipeEntry).hashes, true
}

// Remove evicts key from the recipe cache if present.
func (c *RecipeLRU) Remove(key Key16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.removeLocked(el)
	}
}

func (c *RecipeLRU) removeLocked(el *list.Element) {
	entry := el.Value.(*recipeEntry)
	c.used -= entry.size
	c.order.Remove(el)
	delete(c.items, entry.key)
}

// Reset clears all recipes and releases references to their backing memory.
func (c *RecipeLRU) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order.Init()
	c.items = make(map[Key16]*list.Element)
	c.used = 0
}

// Stats returns the current number of recipes and accounted bytes.
func (c *RecipeLRU) Stats() (entries int, used int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items), c.used
}

// Metrics returns a point-in-time snapshot of utilization and hit/miss counters.
func (c *RecipeLRU) Metrics() LRUStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return LRUStats{
		Entries:   len(c.items),
		UsedBytes: c.used,
		Capacity:  c.capacity,
		Hits:      c.hits,
		Misses:    c.misses,
		Evictions: c.evictions,
	}
}

type recipeSnapshotEntry struct {
	key    Key16
	hashes []Key16 // immutable slice header copied under short lock
}

// snapshotRecipes returns slice-header snapshots of all recipes in oldest-to-newest
// (LRU -> MRU) order under a short lock.
func (c *RecipeLRU) snapshotRecipes() []recipeSnapshotEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]recipeSnapshotEntry, 0, len(c.items))
	for el := c.order.Back(); el != nil; el = el.Prev() {
		entry := el.Value.(*recipeEntry)
		if len(entry.hashes) == 0 {
			continue
		}
		out = append(out, recipeSnapshotEntry{key: entry.key, hashes: entry.hashes})
	}
	return out
}
