package cache

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"MicroDNS/internal/log"
	"MicroDNS/internal/storage"
)

// Entry 缓存条目
type Entry struct {
	Domain    string   // 域名
	QType     uint16   // 查询类型
	Answers   []string // DNS 回答（IP地址等）
	StoredAt  int64    // 存储时的 UnixNano 时间戳
	TTL       uint32   // 上游返回的 TTL（秒）
	Source    string   // 来源（哪个上游服务器）

	// 内部使用
	expireAt int64 // 预计算的过期时间戳 UnixNano
}

// IsExpired 判断缓存是否过期（使用预计算的 expireAt）
func (e *Entry) IsExpired() bool {
	return time.Now().UnixNano() >= e.expireAt
}

// RemainingTTL 返回剩余 TTL（秒），用于返回给客户端
func (e *Entry) RemainingTTL() uint32 {
	remaining := e.expireAt - time.Now().UnixNano()
	if remaining <= 0 {
		return 0
	}
	return uint32(remaining / int64(time.Second))
}

// NewEntry 创建新的缓存条目，自动计算过期时间
func NewEntry(domain string, qtype uint16, answers []string, ttl uint32, source string) *Entry {
	now := time.Now().UnixNano()
	return &Entry{
		Domain:   domain,
		QType:    qtype,
		Answers:  answers,
		StoredAt: now,
		TTL:      ttl,
		Source:   source,
		expireAt: now + int64(ttl)*int64(time.Second),
	}
}

// FromPersistentRecord 从持久化记录创建缓存条目
func FromPersistentRecord(record *storage.CacheRecord) *Entry {
	storedAt := record.StoredAt
	ttlNano := int64(record.TTL) * int64(time.Second)

	e := &Entry{
		Domain:   record.Domain,
		QType:    record.QType,
		Answers:  record.Answers,
		StoredAt: storedAt,
		TTL:      record.TTL,
		expireAt: storedAt + ttlNano,
	}

	// 如果已经过期，返回 nil
	if e.IsExpired() {
		return nil
	}

	return e
}

// ToPersistentRecord 转换为持久化记录
func (e *Entry) ToPersistentRecord() *storage.CacheRecord {
	return &storage.CacheRecord{
		Domain:   e.Domain,
		QType:    e.QType,
		Answers:  e.Answers,
		StoredAt: e.StoredAt,
		TTL:      e.TTL,
	}
}

// MemoryCache 内存缓存（LRU + sync.Map）
// 设计核心：查询路径绝不访问磁盘
type MemoryCache struct {
	mu       sync.RWMutex
	entries  map[string]*Entry
	maxSize  int
	count    int64 // 当前条目数 (atomic)
	hits     int64 // 命中次数 (atomic)
	misses   int64 // 未命中次数 (atomic)

	// 持久化存储（可选）
	store    *storage.Store
	persistCh chan *Entry // 异步写入通道
	stopOnce sync.Once    // 确保 Stop() 只执行一次
	wg       sync.WaitGroup // 等待持久化协程结束
}

// NewMemoryCache 创建内存缓存
func NewMemoryCache(maxSize int, store *storage.Store) *MemoryCache {
	mc := &MemoryCache{
		entries:   make(map[string]*Entry),
		maxSize:   maxSize,
		store:     store,
		persistCh: make(chan *Entry, 1000),
	}

	// 如果启用了持久化缓存，启动时从 Bbolt 加载
	if store != nil {
		mc.loadFromPersistent()
		// 启动异步持久化协程
		mc.wg.Add(1)
		go mc.persistLoop()
	}

	return mc
}

// loadFromPersistent 从持久化存储加载缓存到内存
func (mc *MemoryCache) loadFromPersistent() {
	log.Info("正在从持久化存储加载缓存...")
	records, err := mc.store.CacheLoadAll()
	if err != nil {
		log.Error("加载持久化缓存失败: %v", err)
		return
	}

	loaded := 0
	for _, record := range records {
		entry := FromPersistentRecord(record)
		if entry == nil {
			continue // 已过期
		}
		key := fmt.Sprintf("%s:%d", entry.Domain, entry.QType)
		mc.entries[key] = entry
		loaded++
	}
	atomic.StoreInt64(&mc.count, int64(len(mc.entries)))
	log.Info("从持久化存储加载了 %d 条缓存记录", loaded)
}

// persistLoop 异步持久化循环
func (mc *MemoryCache) persistLoop() {
	defer mc.wg.Done()
	for entry := range mc.persistCh {
		if mc.store == nil {
			continue
		}
		if err := mc.store.CachePut(entry.Domain, entry.QType, entry.Answers, entry.TTL); err != nil {
			log.Error("持久化缓存失败: %v", err)
		}
	}
	// persistCh closed，循环退出
}

// generateKey 生成缓存键
func generateKey(domain string, qtype uint16) string {
	return fmt.Sprintf("%s:%d", domain, qtype)
}

// Get 获取缓存条目
// 查询路径：只走内存，O(1) 复杂度，零磁盘 IO
func (mc *MemoryCache) Get(domain string, qtype uint16) *Entry {
	key := generateKey(domain, qtype)

	mc.mu.RLock()
	entry, exists := mc.entries[key]
	mc.mu.RUnlock()

	if !exists {
		atomic.AddInt64(&mc.misses, 1)
		return nil
	}

	// 检查是否过期
	if entry.IsExpired() {
		mc.mu.Lock()
		delete(mc.entries, key)
		atomic.AddInt64(&mc.count, -1)
		mc.mu.Unlock()
		atomic.AddInt64(&mc.misses, 1)
		return nil
	}

	atomic.AddInt64(&mc.hits, 1)
	return entry
}

// Put 存入缓存（同步写内存，异步写持久化）
func (mc *MemoryCache) Put(domain string, qtype uint16, answers []string, ttl uint32, source string) {
	entry := NewEntry(domain, qtype, answers, ttl, source)
	key := generateKey(domain, qtype)

	mc.mu.Lock()
	// 如果达到最大容量，删除最旧的条目（简化版LRU）
	if len(mc.entries) >= mc.maxSize {
		var oldestKey string
		var oldestTime int64 = time.Now().UnixNano()
		for k, v := range mc.entries {
			if v.StoredAt < oldestTime {
				oldestTime = v.StoredAt
				oldestKey = k
			}
		}
		if oldestKey != "" {
			delete(mc.entries, oldestKey)
			atomic.AddInt64(&mc.count, -1)
		}
	}

	mc.entries[key] = entry
	atomic.AddInt64(&mc.count, 1)
	mc.mu.Unlock()

	// 异步写入持久化缓存（不阻塞查询）
	if mc.store != nil {
		select {
		case mc.persistCh <- entry:
		default:
			// 通道已满，丢弃（不会阻塞查询）
		}
	}
}

// Delete 删除缓存条目
func (mc *MemoryCache) Delete(domain string, qtype uint16) {
	key := generateKey(domain, qtype)
	mc.mu.Lock()
	delete(mc.entries, key)
	mc.mu.Unlock()
}

// Clear 清空缓存
func (mc *MemoryCache) Clear() {
	mc.mu.Lock()
	mc.entries = make(map[string]*Entry)
	atomic.StoreInt64(&mc.count, 0)
	mc.mu.Unlock()

	// 也清空持久化缓存
	if mc.store != nil {
		if err := mc.store.CacheClear(); err != nil {
			log.Error("清空持久化缓存失败: %v", err)
		}
	}
}

// Size 返回当前缓存条目数
func (mc *MemoryCache) Size() int64 {
	return atomic.LoadInt64(&mc.count)
}

// Stats 返回缓存统计
func (mc *MemoryCache) Stats() (hits, misses int64) {
	return atomic.LoadInt64(&mc.hits), atomic.LoadInt64(&mc.misses)
}

// HitRate 返回缓存命中率
func (mc *MemoryCache) HitRate() float64 {
	hits := atomic.LoadInt64(&mc.hits)
	misses := atomic.LoadInt64(&mc.misses)
	total := hits + misses
	if total == 0 {
		return 0
	}
	return float64(hits) / float64(total) * 100.0
}

// GetAllEntries 获取所有未过期条目（用于 Web 面板展示）
func (mc *MemoryCache) GetAllEntries() []*Entry {
	mc.mu.RLock()
	defer mc.mu.RUnlock()

	entries := make([]*Entry, 0, len(mc.entries))
	for _, entry := range mc.entries {
		if !entry.IsExpired() {
			entries = append(entries, entry)
		}
	}
	return entries
}

// Stop 停止缓存（安全，可多次调用）
func (mc *MemoryCache) Stop() {
	mc.stopOnce.Do(func() {
		if mc.persistCh != nil {
			close(mc.persistCh)
			mc.wg.Wait() // 等待持久化协程自然退出
		}
	})
}
