package storage

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"go.etcd.io/bbolt"
)

// StickyIPRecord 永久最优IP记录
// 每个域名只存历史上测速最优的1-2个IP
type StickyIPRecord struct {
	Domain      string `json:"domain"`
	BestIP      string `json:"best_ip"`
	BackupIP    string `json:"backup_ip,omitempty"`
	BestScore   int64  `json:"best_score_ns"`   // 最优IP的评分(纳秒)
	BackupScore int64  `json:"backup_score_ns,omitempty"`
	FirstSeen   int64  `json:"first_seen"`       // 首次发现 (unix秒)
	LastUpdated int64  `json:"last_updated"`     // 最后更新 (unix秒)
	QueryCount  int64  `json:"query_count"`      // 历史查询次数
}

// StickyCache 内存中Sticky IP缓存(加速读取)
type StickyCache struct {
	mu     sync.RWMutex
	store  *Store
	record map[string]*StickyIPRecord // domain -> record
	dirty  map[string]bool            // 待持久化
}

// NewStickyCache 创建Sticky IP缓存
func NewStickyCache(store *Store) *StickyCache {
	sc := &StickyCache{
		store:  store,
		record: make(map[string]*StickyIPRecord),
		dirty:  make(map[string]bool),
	}
	sc.loadAll()
	return sc
}

// loadAll 从bbolt加载所有记录
func (sc *StickyCache) loadAll() {
	records, err := sc.store.LoadAllStickyIPs()
	if err != nil {
		return
	}
	for domain, rec := range records {
		sc.record[domain] = rec
	}
}

// Get 获取域名最优IP（O(1)）
func (sc *StickyCache) Get(domain string) *StickyIPRecord {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.record[domain]
}

// Set 设置域名最优IP
func (sc *StickyCache) Set(domain, bestIP, backupIP string, bestScore, backupScore int64) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	now := time.Now().Unix()
	existing, ok := sc.record[domain]
	if ok {
		existing.LastUpdated = now
		existing.QueryCount++
		// 只有新IP评分更优才更新
		if bestScore < existing.BestScore || existing.BestScore <= 0 {
			existing.BestIP = bestIP
			existing.BestScore = bestScore
		}
		if backupIP != "" && (backupScore < existing.BackupScore || existing.BackupScore <= 0) {
			existing.BackupIP = backupIP
			existing.BackupScore = backupScore
		}
	} else {
		sc.record[domain] = &StickyIPRecord{
			Domain:      domain,
			BestIP:      bestIP,
			BackupIP:    backupIP,
			BestScore:   bestScore,
			BackupScore: backupScore,
			FirstSeen:   now,
			LastUpdated: now,
			QueryCount:  1,
		}
	}
	sc.dirty[domain] = true
}

// Flush 批量持久化脏记录
func (sc *StickyCache) Flush() {
	sc.mu.Lock()
	domains := make([]string, 0, len(sc.dirty))
	for d := range sc.dirty {
		domains = append(domains, d)
	}
	sc.dirty = make(map[string]bool)
	sc.mu.Unlock()

	if sc.store == nil {
		return
	}
	for _, domain := range domains {
		sc.mu.RLock()
		rec := sc.record[domain]
		sc.mu.RUnlock()
		if rec != nil {
			_ = sc.store.SaveStickyIP(rec)
		}
	}
}

// Count 返回记录总数
func (sc *StickyCache) Count() int {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return len(sc.record)
}

// ==================== bbolt持久化操作 ====================

// SaveStickyIP 保存Sticky IP记录
func (s *Store) SaveStickyIP(rec *StickyIPRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("序列化StickyIP记录失败: %w", err)
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("sticky_ips"))
		return b.Put([]byte(rec.Domain), data)
	})
}

// GetStickyIP 获取单个域名记录
func (s *Store) GetStickyIP(domain string) (*StickyIPRecord, error) {
	var rec *StickyIPRecord
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("sticky_ips"))
		data := b.Get([]byte(domain))
		if data == nil {
			return nil
		}
		var r StickyIPRecord
		if err := json.Unmarshal(data, &r); err != nil {
			return fmt.Errorf("解析StickyIP记录失败: %w", err)
		}
		rec = &r
		return nil
	})
	return rec, err
}

// LoadAllStickyIPs 加载所有记录
func (s *Store) LoadAllStickyIPs() (map[string]*StickyIPRecord, error) {
	records := make(map[string]*StickyIPRecord)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("sticky_ips"))
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var r StickyIPRecord
			if err := json.Unmarshal(v, &r); err != nil {
				continue
			}
			records[string(k)] = &r
		}
		return nil
	})
	return records, err
}

// DeleteStickyIP 删除记录
func (s *Store) DeleteStickyIP(domain string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("sticky_ips"))
		return b.Delete([]byte(domain))
	})
}
