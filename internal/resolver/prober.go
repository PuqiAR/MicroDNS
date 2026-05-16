package resolver

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProbeResult IP 延迟探测结果
type ProbeResult struct {
	IP         string        // IP 地址
	Latency80  time.Duration // 80 端口延迟（0 表示连接失败）
	Latency443 time.Duration // 443 端口延迟（0 表示连接失败）
	Score      float64       // 综合评分（越低越好）
}

// IPProber IP 延迟探测器
type IPProber struct {
	probeTimeout time.Duration // 单次探测超时
	maxConcurrent int          // 最大并发探测数
}

// NewIPProber 创建 IP 延迟探测器
func NewIPProber() *IPProber {
	return &IPProber{
		probeTimeout:  3 * time.Second,
		maxConcurrent: 20,
	}
}

// probePort 探测单个端口延迟
func (p *IPProber) probePort(ctx context.Context, ip string, port int) time.Duration {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	start := time.Now()

	dialer := net.Dialer{
		Timeout: p.probeTimeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0 // 连接失败返回 0
	}
	conn.Close()
	return time.Since(start)
}

// ProbeIP 探测单个 IP 的 80 和 443 端口延迟
// 返回加权评分：80端口权重0.6，443端口权重0.4
// 如果两个端口都失败，返回 score=0
func (p *IPProber) ProbeIP(ctx context.Context, ip string) *ProbeResult {
	result := &ProbeResult{IP: ip}

	// 并发探测两个端口
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		result.Latency80 = p.probePort(ctx, ip, 80)
	}()

	go func() {
		defer wg.Done()
		result.Latency443 = p.probePort(ctx, ip, 443)
	}()

	wg.Wait()

	// 计算加权评分
	// 80端口权重0.6，443端口权重0.4
	// 如果端口连接失败（延迟为0），该端口权重为0
	var totalWeight float64
	var weightedLatency float64

	if result.Latency80 > 0 {
		weightedLatency += float64(result.Latency80) * 0.6
		totalWeight += 0.6
	}
	if result.Latency443 > 0 {
		weightedLatency += float64(result.Latency443) * 0.4
		totalWeight += 0.4
	}

	if totalWeight > 0 {
		result.Score = weightedLatency / totalWeight
	} else {
		result.Score = 0 // 两个端口都失败
	}

	return result
}

// ProbeAllIPs 并发探测所有 IP，返回按评分排序的结果
func (p *IPProber) ProbeAllIPs(ips []string) []*ProbeResult {
	if len(ips) == 0 {
		return nil
	}

	// 去重
	seen := make(map[string]bool)
	uniqueIPs := make([]string, 0, len(ips))
	for _, ip := range ips {
		if !seen[ip] {
			seen[ip] = true
			uniqueIPs = append(uniqueIPs, ip)
		}
	}

	// 如果 IP 太多，限制并发数
	sem := make(chan struct{}, p.maxConcurrent)
	var mu sync.Mutex
	results := make([]*ProbeResult, 0, len(uniqueIPs))
	var wg sync.WaitGroup

	ctx, cancel := context.WithTimeout(context.Background(), p.probeTimeout+2*time.Second)
	defer cancel()

	for _, ip := range uniqueIPs {
		wg.Add(1)
		sem <- struct{}{} // 获取信号量
		go func(ipAddr string) {
			defer wg.Done()
			defer func() { <-sem }() // 释放信号量

			select {
			case <-ctx.Done():
				return
			default:
			}

			result := p.ProbeIP(ctx, ipAddr)
			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}(ip)
	}

	wg.Wait()

	// 过滤掉两个端口都失败的 IP
	filtered := make([]*ProbeResult, 0, len(results))
	for _, r := range results {
		if r.Score > 0 {
			filtered = append(filtered, r)
		}
	}

	// 按评分排序（分数越低越好）
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].Score < filtered[j].Score
	})

	return filtered
}

// FormatProbeResults 格式化探测结果用于日志
func FormatProbeResults(results []*ProbeResult) string {
	if len(results) == 0 {
		return "  无可用 IP"
	}

	lines := make([]string, 0, len(results))
	for i, r := range results {
		rank := i + 1
		latency80 := ""
		latency443 := ""
		if r.Latency80 > 0 {
			latency80 = fmt.Sprintf("80:%v", r.Latency80)
		} else {
			latency80 = "80:失败"
		}
		if r.Latency443 > 0 {
			latency443 = fmt.Sprintf("443:%v", r.Latency443)
		} else {
			latency443 = "443:失败"
		}

		marker := " "
		if i == 0 {
			marker = "✓"
		}

		latency := time.Duration(r.Score)
		lines = append(lines, fmt.Sprintf("  %s #%d %s [%s | %s] 评分:%v",
			marker, rank, r.IP, latency80, latency443, latency))
	}

	return strings.Join(lines, "\n")
}
