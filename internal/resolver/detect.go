package resolver

import (
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// 常见污染IP黑名单
var pollutionIPs = []string{
	"0.0.0.0",
	"127.0.0.1",
	"1.1.1.1", // 某些ISP会劫持到Cloudflare
}

// 已知被污染的IP段（GFW常用）
var pollutionCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"240.0.0.0/4",  // 保留地址段
	"100.64.0.0/10", // CGNAT
}

// Detector 污染检测器
type Detector struct {
	mu          sync.RWMutex
	blacklistIP map[string]bool // IP 黑名单
	blacklistCIDR []*net.IPNet  // CIDR 黑名单
	enableCheck bool
}

// NewDetector 创建污染检测器
func NewDetector() *Detector {
	d := &Detector{
		blacklistIP: make(map[string]bool),
		enableCheck: true,
	}

	// 初始化默认黑名单
	for _, ip := range pollutionIPs {
		d.blacklistIP[ip] = true
	}
	for _, cidr := range pollutionCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil {
			d.blacklistCIDR = append(d.blacklistCIDR, network)
		}
	}

	return d
}

// IsPolluted 检查DNS响应是否被污染
func (d *Detector) IsPolluted(msg *dns.Msg) bool {
	if !d.enableCheck || msg == nil {
		return false
	}

	// 检查是否有回答
	if len(msg.Answer) == 0 {
		return false
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	for _, answer := range msg.Answer {
		switch rr := answer.(type) {
		case *dns.A:
			// 检查 A 记录 IP
			if d.isBlacklistedIP(rr.A.String()) {
				return true
			}
		case *dns.AAAA:
			// 检查 AAAA 记录 IP
			if d.isBlacklistedIP(rr.AAAA.String()) {
				return true
			}
		case *dns.CNAME:
			// CNAME 污染检测 - 检查是否指向已知污染域名
			cname := strings.TrimSuffix(rr.Target, ".")
			if d.isPollutedDomain(cname) {
				return true
			}
		}
	}

	// TTL 异常检测：正常TTL通常大于60秒，污染响应往往TTL极小
	if len(msg.Answer) > 0 {
		ttl := msg.Answer[0].Header().Ttl
		if ttl < 5 && ttl > 0 {
			// TTL 极短（1-5秒）是污染常见特征
			// 但某些 CDN 确实使用短 TTL，所以作为辅助判断
			return true
		}
	}

	return false
}

// CheckCrossValidation 交叉验证多个结果
// 返回应该信任的结果索引，-1表示无法确定
func (d *Detector) CheckCrossValidation(results []*Result) int {
	if len(results) == 0 {
		return -1
	}

	if len(results) == 1 {
		return 0 // 只有一个结果，信任它
	}

	// 按结果分组统计
	type resultGroup struct {
		answers []string
		indices []int
	}

	groups := make([]resultGroup, 0)

	for i, r := range results {
		if r == nil || r.Msg == nil {
			continue
		}

		// 提取 IP 列表作为分组依据
		ips := extractIPs(r.Msg)
		if len(ips) == 0 {
			continue
		}

		ipsStr := strings.Join(ips, ",")

		// 查找匹配组
		found := false
		for gi := range groups {
			if groups[gi].answers[0] == ipsStr {
				groups[gi].indices = append(groups[gi].indices, i)
				found = true
				break
			}
		}

		if !found {
			groups = append(groups, resultGroup{
				answers: []string{ipsStr},
				indices: []int{i},
			})
		}
	}

	// 找到最大组
	maxCount := 0
	maxGroupIdx := -1
	for gi := range groups {
		if len(groups[gi].indices) > maxCount {
			maxCount = len(groups[gi].indices)
			maxGroupIdx = gi
		}
	}

	if maxGroupIdx == -1 || maxCount <= 1 {
		// 无法确定多数，选择延迟最低的
		minLatency := time.Duration(1 << 62)
		bestIdx := -1
		for i, r := range results {
			if r != nil && r.Latency < minLatency {
				minLatency = r.Latency
				bestIdx = i
			}
		}
		return bestIdx
	}

	// 返回多数组中延迟最低的结果
	bestIdx := -1
	var minLatency time.Duration = 1 << 62
	for _, idx := range groups[maxGroupIdx].indices {
		if idx < len(results) && results[idx] != nil && results[idx].Latency < minLatency {
			minLatency = results[idx].Latency
			bestIdx = idx
		}
	}
	return bestIdx
}

// isBlacklistedIP 检查IP是否在黑名单中
func (d *Detector) isBlacklistedIP(ipStr string) bool {
	// 精确匹配
	if d.blacklistIP[ipStr] {
		return true
	}

	// CIDR 匹配
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, cidr := range d.blacklistCIDR {
		if cidr.Contains(ip) {
			return true
		}
	}

	return false
}

// isPollutedDomain 检查域名是否已知被污染
func (d *Detector) isPollutedDomain(domain string) bool {
	// 某些特定的污染域名特征
	pollutedSuffixes := []string{
		".gov.cn",
		".edu.cn",
	}

	domain = strings.ToLower(domain)
	for _, suffix := range pollutedSuffixes {
		if strings.HasSuffix(domain, suffix) {
			return false // 这些域名返回国内IP是正常的
		}
	}

	return false
}

// AddBlacklistIP 添加IP到黑名单
func (d *Detector) AddBlacklistIP(ip string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.blacklistIP[ip] = true
}

// AddBlacklistCIDR 添加CIDR到黑名单
func (d *Detector) AddBlacklistCIDR(cidr string) error {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.blacklistCIDR = append(d.blacklistCIDR, network)
	return nil
}

// SetEnabled 启用/关闭检测
func (d *Detector) SetEnabled(enabled bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.enableCheck = enabled
}

// extractIPs 从DNS消息中提取IP列表
func extractIPs(msg *dns.Msg) []string {
	ips := make([]string, 0)
	for _, answer := range msg.Answer {
		switch rr := answer.(type) {
		case *dns.A:
			ips = append(ips, rr.A.String())
		case *dns.AAAA:
			ips = append(ips, rr.AAAA.String())
		}
	}
	return ips
}

// Result DNS 查询结果
type Result struct {
	Upstream string        // 上游服务器名称
	Msg      *dns.Msg      // DNS 响应消息
	Latency  time.Duration // 查询延迟
	Error    error         // 错误信息
	Polluted bool          // 是否被污染
}
