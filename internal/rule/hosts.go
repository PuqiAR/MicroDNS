package rule

import (
	"net"
	"strings"
	"sync"

	"MicroDNS/internal/log"
	"MicroDNS/internal/storage"
)

// RuleEngine 规则引擎
type RuleEngine struct {
	mu sync.RWMutex

	// Hosts 记录: domain -> ip
	hosts map[string]string

	// 屏蔽域名: domain -> true
	blockList map[string]bool

	// 转发规则: domain -> upstream_name
	forwardRules map[string]string

	// 通配屏蔽后缀
	blockSuffixes []string

	// 持久化存储
	store *storage.Store
}

// NewRuleEngine 创建规则引擎
func NewRuleEngine(store *storage.Store) *RuleEngine {
	re := &RuleEngine{
		hosts:         make(map[string]string),
		blockList:     make(map[string]bool),
		forwardRules:  make(map[string]string),
		blockSuffixes: make([]string, 0),
		store:         store,
	}

	// 从持久化存储加载规则
	if store != nil {
		re.loadFromStore()
	}

	return re
}

// loadFromStore 从持久化存储加载规则
func (re *RuleEngine) loadFromStore() {
	// 加载 hosts
	hosts, err := re.store.GetAllRules("host")
	if err == nil {
		for domain, ip := range hosts {
			re.hosts[domain] = ip
		}
		log.Info("加载了 %d 条 hosts 记录", len(hosts))
	}

	// 加载屏蔽列表
	blocks, err := re.store.GetAllRules("block")
	if err == nil {
		for domain := range blocks {
			if strings.HasPrefix(domain, "*.") {
				re.blockSuffixes = append(re.blockSuffixes, domain[1:])
			} else {
				re.blockList[domain] = true
			}
		}
		log.Info("加载了 %d 条屏蔽规则", len(blocks))
	}

	// 加载转发规则
	forwards, err := re.store.GetAllRules("forward")
	if err == nil {
		for domain, upstream := range forwards {
			re.forwardRules[domain] = upstream
		}
		log.Info("加载了 %d 条转发规则", len(forwards))
	}
}

// MatchHosts 匹配 hosts 记录
func (re *RuleEngine) MatchHosts(domain string) string {
	re.mu.RLock()
	defer re.mu.RUnlock()

	domain = strings.ToLower(domain)
	if ip, ok := re.hosts[domain]; ok {
		return ip
	}

	// 尝试匹配父域名
	parts := strings.Split(domain, ".")
	for i := 1; i < len(parts)-1; i++ {
		parent := strings.Join(parts[i:], ".")
		if ip, ok := re.hosts[parent]; ok {
			return ip
		}
	}

	return ""
}

// IsBlocked 检查域名是否被屏蔽
func (re *RuleEngine) IsBlocked(domain string) bool {
	re.mu.RLock()
	defer re.mu.RUnlock()

	domain = strings.ToLower(domain)
	if re.blockList[domain] {
		return true
	}

	// 检查通配屏蔽
	for _, suffix := range re.blockSuffixes {
		if strings.HasSuffix(domain, suffix) {
			return true
		}
	}

	return false
}

// MatchForward 匹配转发规则
func (re *RuleEngine) MatchForward(domain string) string {
	re.mu.RLock()
	defer re.mu.RUnlock()

	domain = strings.ToLower(domain)
	if upstream, ok := re.forwardRules[domain]; ok {
		return upstream
	}

	// 尝试匹配父域名的转发规则
	parts := strings.Split(domain, ".")
	for i := 1; i < len(parts)-1; i++ {
		parent := strings.Join(parts[i:], ".")
		if upstream, ok := re.forwardRules[parent]; ok {
			return upstream
		}
	}

	return ""
}

// AddHost 添加 hosts 记录
func (re *RuleEngine) AddHost(domain, ip string) error {
	// 验证 IP 地址
	if net.ParseIP(ip) == nil {
		return ErrInvalidIP
	}

	domain = strings.ToLower(domain)

	re.mu.Lock()
	re.hosts[domain] = ip
	re.mu.Unlock()

	// 持久化
	if re.store != nil {
		return re.store.PutRule(domain, "host", ip)
	}
	return nil
}

// RemoveHost 删除 hosts 记录
func (re *RuleEngine) RemoveHost(domain string) {
	domain = strings.ToLower(domain)
	re.mu.Lock()
	delete(re.hosts, domain)
	re.mu.Unlock()

	if re.store != nil {
		re.store.DeleteRule(domain, "host")
	}
}

// GetAllHosts 获取所有 hosts 记录
func (re *RuleEngine) GetAllHosts() map[string]string {
	re.mu.RLock()
	defer re.mu.RUnlock()
	result := make(map[string]string)
	for k, v := range re.hosts {
		result[k] = v
	}
	return result
}

// AddBlock 添加屏蔽域名
func (re *RuleEngine) AddBlock(domain string) error {
	domain = strings.ToLower(domain)

	re.mu.Lock()
	if strings.HasPrefix(domain, "*.") {
		re.blockSuffixes = append(re.blockSuffixes, domain[1:])
	} else {
		re.blockList[domain] = true
	}
	re.mu.Unlock()

	if re.store != nil {
		return re.store.PutRule(domain, "block", "true")
	}
	return nil
}

// RemoveBlock 移除屏蔽域名
func (re *RuleEngine) RemoveBlock(domain string) {
	domain = strings.ToLower(domain)

	re.mu.Lock()
	if strings.HasPrefix(domain, "*.") {
		suffix := domain[1:]
		for i, s := range re.blockSuffixes {
			if s == suffix {
				re.blockSuffixes = append(re.blockSuffixes[:i], re.blockSuffixes[i+1:]...)
				break
			}
		}
	} else {
		delete(re.blockList, domain)
	}
	re.mu.Unlock()

	if re.store != nil {
		re.store.DeleteRule(domain, "block")
	}
}

// GetAllBlocked 获取所有屏蔽域名
func (re *RuleEngine) GetAllBlocked() ([]string, []string) {
	re.mu.RLock()
	defer re.mu.RUnlock()

	exact := make([]string, 0, len(re.blockList))
	for k := range re.blockList {
		exact = append(exact, k)
	}

	wildcards := make([]string, len(re.blockSuffixes))
	for i, s := range re.blockSuffixes {
		wildcards[i] = "*" + s
	}

	return exact, wildcards
}

// AddForward 添加转发规则
func (re *RuleEngine) AddForward(domain, upstream string) error {
	domain = strings.ToLower(domain)
	re.mu.Lock()
	re.forwardRules[domain] = upstream
	re.mu.Unlock()

	if re.store != nil {
		return re.store.PutRule(domain, "forward", upstream)
	}
	return nil
}

// RemoveForward 删除转发规则
func (re *RuleEngine) RemoveForward(domain string) {
	domain = strings.ToLower(domain)
	re.mu.Lock()
	delete(re.forwardRules, domain)
	re.mu.Unlock()

	if re.store != nil {
		re.store.DeleteRule(domain, "forward")
	}
}

// GetAllForwards 获取所有转发规则
func (re *RuleEngine) GetAllForwards() map[string]string {
	re.mu.RLock()
	defer re.mu.RUnlock()
	result := make(map[string]string)
	for k, v := range re.forwardRules {
		result[k] = v
	}
	return result
}
