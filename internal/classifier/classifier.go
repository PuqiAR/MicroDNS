package classifier

import (
	"bufio"
	"os"
	"strings"
	"sync"
)

// DomainType 域名类型
type DomainType int

const (
	TypeUnknown DomainType = iota
	TypeChinese            // 国内域名（包含所有常用国内站点）
	TypeGlobal             // 通用国际域名
	TypeGFW                // 被墙域名
	TypeCustom             // 用户自定义规则域名
)

// Classifier 域名分类器
type Classifier struct {
	mu         sync.RWMutex
	cnDomains  map[string]bool // 国内域名完整集合（含所有子域名）
	cnSuffixes []string        // 国内域名后缀（.cn .com.cn 等）
	gfwDomains map[string]bool // gfwlist 域名集合
	gfwSuffix  []string        // gfwlist 通配后缀
	totalCN    int             // 国内域名总数
}

// NewClassifier 创建域名分类器
func NewClassifier() *Classifier {
	c := &Classifier{
		cnDomains:  make(map[string]bool),
		cnSuffixes: defaultCNSuffixes(),
		gfwDomains: make(map[string]bool),
		gfwSuffix:  make([]string, 0),
	}
	return c
}

// defaultCNSuffixes 返回默认国内域名后缀
func defaultCNSuffixes() []string {
	return []string{
		".cn", ".com.cn", ".net.cn", ".org.cn", ".gov.cn",
		".edu.cn", ".mil.cn", ".ac.cn", ".bj.cn", ".sh.cn",
		".tj.cn", ".cq.cn", ".he.cn", ".sx.cn", ".nm.cn",
		".ln.cn", ".jl.cn", ".hl.cn", ".js.cn", ".zj.cn",
		".ah.cn", ".fj.cn", ".jx.cn", ".sd.cn", ".ha.cn",
		".hb.cn", ".hn.cn", ".gd.cn", ".gx.cn", ".hi.cn",
		".sc.cn", ".gz.cn", ".yn.cn", ".xz.cn", ".sn.cn",
		".gs.cn", ".qh.cn", ".nx.cn", ".xj.cn", ".tw.cn",
		".hk.cn", ".mo.cn", ".中国", ".公司", ".网络",
	}
}

// LoadChinaList 从 dnsmasq-china-list 格式文件加载国内域名
// 格式: server=/example.com/114.114.114.114
func (c *Classifier) LoadChinaList(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	c.mu.Lock()
	defer c.mu.Unlock()

	// 保留已有的后缀匹配
	loaded := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// 解析 server=/domain/...
		if strings.HasPrefix(line, "server=/") {
			parts := strings.SplitN(line, "/", 3)
			if len(parts) >= 3 {
				domain := strings.TrimSpace(parts[1])
				if domain != "" {
					c.cnDomains[domain] = true
					loaded++
				}
			}
		}
	}

	c.totalCN = len(c.cnDomains)
	return scanner.Err()
}

// LoadChinaListFromBytes 从内存中加载（用于嵌入资源）
func (c *Classifier) LoadChinaListFromBytes(data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()

	lines := strings.Split(string(data), "\n")
	loaded := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "server=/") {
			parts := strings.SplitN(line, "/", 3)
			if len(parts) >= 3 {
				domain := strings.TrimSpace(parts[1])
				if domain != "" {
					c.cnDomains[domain] = true
					loaded++
				}
			}
		}
	}
	c.totalCN = len(c.cnDomains)
}

// Classify 对域名进行分类
// 策略（按优先级）：
//   1. 如果在 china list 中 → 国内
//   2. 如果以 .cn 等后缀结尾 → 国内
//   3. 如果在 gfwlist 中 → GFW
//   4. 否则 → 国际
func (c *Classifier) Classify(domain string) DomainType {
	domain = strings.ToLower(domain)

	// 去掉尾部点
	domain = strings.TrimSuffix(domain, ".")

	// 先检查 china list 精确匹配
	c.mu.RLock()
	if c.cnDomains[domain] {
		c.mu.RUnlock()
		return TypeChinese
	}

	// 再检查 china list 子域名匹配（xxx.baidu.com 命中的是 baidu.com）
	parts := strings.Split(domain, ".")
	if len(parts) >= 2 {
		for i := 1; i < len(parts)-1; i++ {
			sub := strings.Join(parts[i:], ".")
			if c.cnDomains[sub] {
				c.mu.RUnlock()
				return TypeChinese
			}
		}
	}

	// 检查 gfwlist
	if c.gfwDomains[domain] {
		c.mu.RUnlock()
		return TypeGFW
	}
	for _, suffix := range c.gfwSuffix {
		if strings.HasSuffix(domain, suffix) {
			c.mu.RUnlock()
			return TypeGFW
		}
	}

	// 检查国内域名后缀（.cn .com.cn .中国 等）
	for _, suffix := range c.cnSuffixes {
		if strings.HasSuffix(domain, suffix) {
			c.mu.RUnlock()
			return TypeChinese
		}
	}
	c.mu.RUnlock()

	// 默认国际
	return TypeGlobal
}

// LoadGFWList 加载 gfwlist 域名列表
func (c *Classifier) LoadGFWList(domains []string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.gfwDomains = make(map[string]bool)
	c.gfwSuffix = make([]string, 0)

	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		d = strings.ToLower(d)

		if strings.HasPrefix(d, "*.") {
			suffix := d[1:]
			c.gfwSuffix = append(c.gfwSuffix, suffix)
		} else if strings.HasPrefix(d, ".") {
			suffix := d
			c.gfwSuffix = append(c.gfwSuffix, suffix)
		} else {
			c.gfwDomains[d] = true
		}
	}
}

// IsGFW 检查域名是否在 gfwlist 中
func (c *Classifier) IsGFW(domain string) bool {
	return c.Classify(domain) == TypeGFW
}

// IsChinese 检查域名是否为国内域名
func (c *Classifier) IsChinese(domain string) bool {
	return c.Classify(domain) == TypeChinese
}

// AddCNDomain 添加国内域名后缀
func (c *Classifier) AddCNDomain(suffix string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	suffix = strings.ToLower(suffix)
	for _, s := range c.cnSuffixes {
		if s == suffix {
			return
		}
	}
	c.cnSuffixes = append(c.cnSuffixes, suffix)
}

// GetStats 返回分类统计信息
func (c *Classifier) GetStats() map[string]int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]int{
		"cn_domains":  c.totalCN,
		"cn_suffixes": len(c.cnSuffixes),
		"gfw_domains": len(c.gfwDomains),
		"gfw_suffixes": len(c.gfwSuffix),
	}
}

// GetCNDomainCount 获取国内域名总数
func (c *Classifier) GetCNDomainCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.totalCN
}
