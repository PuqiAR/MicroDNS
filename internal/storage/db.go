package storage

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"MicroDNS/internal/config"
)

// UpstreamScore 上游评分记录
type UpstreamScore struct {
	Name       string  `json:"name"`
	AvgLatency int64   `json:"avg_latency_ms"` // 平均延迟(ms)
	QueryCount int64   `json:"query_count"`
	PolluteCnt int64   `json:"pollute_count"`
	CleanRate  float64 `json:"clean_rate"` // 清洁率 0-1
	LastUpdate int64   `json:"last_update"`
}

// HotDomain 热域名记录
type HotDomain struct {
	Domain     string            `json:"domain"`
	VisitCount int64             `json:"visit_count"`
	LastAccess int64             `json:"last_access"`
	IPs        map[string]int64  `json:"ips"` // IP -> 上次测速延迟(ms)
	Source     string            `json:"source"` // 最佳来源上游
}

// Store 封装 Bbolt 数据库操作
type Store struct {
	db      *bbolt.DB
	mu      sync.RWMutex
	cfg     *config.Config
	closed  bool
}

// CacheRecord 持久化缓存记录
type CacheRecord struct {
	Domain    string   `json:"domain"`
	QType     uint16   `json:"qtype"`
	Answers   []string `json:"answers"`
	StoredAt  int64    `json:"stored_at"` // UnixNano
	TTL       uint32   `json:"ttl"`
}

// NewStore 创建新的存储实例
func NewStore(cfg *config.Config) (*Store, error) {
	dataDir := cfg.General.DataDir
	dbPath := fmt.Sprintf("%s/microdns.db", dataDir)

	db, err := bbolt.Open(dbPath, 0600, &bbolt.Options{
		Timeout: 3 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败: %w", err)
	}

	s := &Store{
		db:  db,
		cfg: cfg,
	}

	// 初始化存储桶
	if err := s.initBuckets(); err != nil {
		db.Close()
		return nil, fmt.Errorf("初始化存储桶失败: %w", err)
	}

	return s, nil
}

func (s *Store) initBuckets() error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		buckets := []string{
			"cache",        // DNS 缓存
			"upstream",     // 上游服务器配置
			"upstream_scores", // 上游评分
			"hot_domains",  // 热域名
			"sticky_ips",   // 永久最优IP记录
			"rules",        // DNS 规则
			"hosts",        // Hosts 记录
			"blocklist",    // 屏蔽域名列表
			"gfwlist",      // GFW 域名列表
			"settings",     // 全局设置
			"stats",        // 统计信息
		}
		for _, name := range buckets {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return fmt.Errorf("创建存储桶 %s 失败: %w", name, err)
			}
		}
		return nil
	})
}

// ==================== 缓存操作 ====================

// CachePut 写入缓存记录
func (s *Store) CachePut(domain string, qtype uint16, answers []string, ttl uint32) error {
	key := fmt.Sprintf("%s:%d", domain, qtype)
	record := CacheRecord{
		Domain:   domain,
		QType:    qtype,
		Answers:  answers,
		StoredAt: time.Now().UnixNano(),
		TTL:      ttl,
	}

	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("序列化缓存记录失败: %w", err)
	}

	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("cache"))
		return b.Put([]byte(key), data)
	})
}

// CacheGet 获取缓存记录
func (s *Store) CacheGet(domain string, qtype uint16) (*CacheRecord, error) {
	key := fmt.Sprintf("%s:%d", domain, qtype)

	var record *CacheRecord
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("cache"))
		data := b.Get([]byte(key))
		if data == nil {
			return nil
		}
		var r CacheRecord
		if err := json.Unmarshal(data, &r); err != nil {
			return fmt.Errorf("解析缓存记录失败: %w", err)
		}
		record = &r
		return nil
	})
	return record, err
}

// CacheDelete 删除缓存记录
func (s *Store) CacheDelete(domain string, qtype uint16) error {
	key := fmt.Sprintf("%s:%d", domain, qtype)
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("cache"))
		return b.Delete([]byte(key))
	})
}

// CacheClear 清空所有缓存
func (s *Store) CacheClear() error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("cache"))
		// 删除所有键
		c := b.Cursor()
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			if err := c.Delete(); err != nil {
				return err
			}
		}
		return nil
	})
}

// CacheIterate 遍历所有缓存记录
func (s *Store) CacheIterate(fn func(key string, record *CacheRecord) bool) error {
	return s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("cache"))
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var r CacheRecord
			if err := json.Unmarshal(v, &r); err != nil {
				continue
			}
			if !fn(string(k), &r) {
				break
			}
		}
		return nil
	})
}

// CacheLoadAll 加载所有缓存到内存
func (s *Store) CacheLoadAll() (map[string]*CacheRecord, error) {
	records := make(map[string]*CacheRecord)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("cache"))
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var r CacheRecord
			if err := json.Unmarshal(v, &r); err != nil {
				continue
			}
			records[string(k)] = &r
		}
		return nil
	})
	return records, err
}

// CacheCount 获取缓存条目数
func (s *Store) CacheCount() (int, error) {
	count := 0
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("cache"))
		stats := b.Stats()
		count = stats.KeyN
		return nil
	})
	return count, err
}

// ==================== 配置操作 ====================

// PutSetting 保存设置
func (s *Store) PutSetting(key, value string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("settings"))
		return b.Put([]byte(key), []byte(value))
	})
}

// GetSetting 获取设置
func (s *Store) GetSetting(key string) (string, error) {
	var value string
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("settings"))
		v := b.Get([]byte(key))
		if v != nil {
			value = string(v)
		}
		return nil
	})
	return value, err
}

// ==================== 统计操作 ====================

// IncrementStat 增加统计计数
func (s *Store) IncrementStat(key string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("stats"))
		v := b.Get([]byte(key))
		count := 0
		if v != nil {
			count = int(v[0])<<24 | int(v[1])<<16 | int(v[2])<<8 | int(v[3])
		}
		count++
		data := []byte{
			byte(count >> 24),
			byte(count >> 16),
			byte(count >> 8),
			byte(count),
		}
		return b.Put([]byte(key), data)
	})
}

// GetStat 获取统计计数
func (s *Store) GetStat(key string) (int, error) {
	var count int
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("stats"))
		v := b.Get([]byte(key))
		if v != nil && len(v) >= 4 {
			count = int(v[0])<<24 | int(v[1])<<16 | int(v[2])<<8 | int(v[3])
		}
		return nil
	})
	return count, err
}

// GetAllStats 获取所有统计信息
func (s *Store) GetAllStats() (map[string]int, error) {
	stats := make(map[string]int)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("stats"))
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			count := 0
			if v != nil && len(v) >= 4 {
				count = int(v[0])<<24 | int(v[1])<<16 | int(v[2])<<8 | int(v[3])
			}
			stats[string(k)] = count
		}
		return nil
	})
	return stats, err
}

// ==================== 规则操作 ====================

// PutRule 保存规则
func (s *Store) PutRule(domain, ruleType, value string) error {
	key := fmt.Sprintf("%s:%s", ruleType, domain)
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("rules"))
		return b.Put([]byte(key), []byte(value))
	})
}

// DeleteRule 删除规则
func (s *Store) DeleteRule(domain, ruleType string) error {
	key := fmt.Sprintf("%s:%s", ruleType, domain)
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("rules"))
		return b.Delete([]byte(key))
	})
}

// GetAllRules 获取所有规则
func (s *Store) GetAllRules(ruleType string) (map[string]string, error) {
	rules := make(map[string]string)
	prefix := []byte(ruleType + ":")
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("rules"))
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && len(k) >= len(prefix) && string(k[:len(prefix)]) == ruleType+":"; k, v = c.Next() {
			domain := string(k[len(prefix):])
			rules[domain] = string(v)
		}
		return nil
	})
	return rules, err
}

// ==================== 上游评分操作 ====================

// SaveUpstreamScore 保存上游评分
func (s *Store) SaveUpstreamScore(name string, latency int64, polluted bool) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("upstream_scores"))
		data := b.Get([]byte(name))
		var score UpstreamScore
		if data != nil {
			json.Unmarshal(data, &score)
		}
		score.Name = name
		score.QueryCount++
		score.AvgLatency = (score.AvgLatency*(score.QueryCount-1) + latency) / score.QueryCount
		if polluted {
			score.PolluteCnt++
		}
		score.CleanRate = float64(score.QueryCount-score.PolluteCnt) / float64(score.QueryCount)
		score.LastUpdate = time.Now().Unix()
		newData, _ := json.Marshal(score)
		return b.Put([]byte(name), newData)
	})
}

// LoadAllUpstreamScores 加载所有上游评分
func (s *Store) LoadAllUpstreamScores() (map[string]*UpstreamScore, error) {
	scores := make(map[string]*UpstreamScore)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("upstream_scores"))
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var score UpstreamScore
			if err := json.Unmarshal(v, &score); err != nil {
				continue
			}
			scores[string(k)] = &score
		}
		return nil
	})
	return scores, err
}

// ==================== 热域名操作 ====================

// SaveHotDomain 保存热域名记录
func (s *Store) SaveHotDomain(domain string, ips map[string]int64, source string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("hot_domains"))
		data := b.Get([]byte(domain))
		var hd HotDomain
		if data != nil {
			json.Unmarshal(data, &hd)
		}
		hd.Domain = domain
		hd.VisitCount++
		hd.LastAccess = time.Now().Unix()
		if hd.IPs == nil {
			hd.IPs = make(map[string]int64)
		}
		for ip, lat := range ips {
			hd.IPs[ip] = lat
		}
		if source != "" {
			hd.Source = source
		}
		newData, _ := json.Marshal(hd)
		return b.Put([]byte(domain), newData)
	})
}

// LoadAllHotDomains 加载所有热域名
func (s *Store) LoadAllHotDomains() (map[string]*HotDomain, error) {
	hd := make(map[string]*HotDomain)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("hot_domains"))
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var h HotDomain
			if err := json.Unmarshal(v, &h); err != nil {
				continue
			}
			hd[string(k)] = &h
		}
		return nil
	})
	return hd, err
}

// Close 关闭数据库
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.db.Close()
}
