package tester

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// TestResult 单个域名测试结果
type TestResult struct {
	Domain      string       `json:"domain"`
	Category    string       `json:"category"`
	MicroDNS    *QueryResult `json:"microdns,omitempty"`
	SystemDNS   *QueryResult `json:"system_dns,omitempty"`
	MicroBetter string       `json:"micro_better,omitempty"` // "yes", "no", "tie"
}

// QueryResult 一次查询的结果
type QueryResult struct {
	Server  string        `json:"server"`
	IPs     []string      `json:"ips"`
	Latency time.Duration `json:"latency_ms"`
	Rcode   string        `json:"rcode"`
	Success bool          `json:"success"`
	Error   string        `json:"error,omitempty"`
}

// TestSummary 测试汇总
type TestSummary struct {
	MicroDNS   *SystemStats `json:"microdns"`
	SystemDNS  *SystemStats `json:"system_dns"`
	Comparison *Comparison  `json:"comparison"`
	Timestamp  string       `json:"timestamp"`
}

// SystemStats 系统级统计
type SystemStats struct {
	AvgLatency    float64 `json:"avg_latency_ms"`
	MedianLatency float64 `json:"median_latency_ms"`
	P95Latency    float64 `json:"p95_latency_ms"`
	P99Latency    float64 `json:"p99_latency_ms"`
	MaxLatency    float64 `json:"max_latency_ms"`
	MinLatency    float64 `json:"min_latency_ms"`
	SuccessRate   float64 `json:"success_rate"`
	TotalQueries  int     `json:"total_queries"`
	SuccessCount  int     `json:"success_count"`
	FailCount     int     `json:"fail_count"`
	TimedOut      int     `json:"timed_out"`
	NXDOMAINCount int     `json:"nxdomain_count"`
}

// Comparison 对比
type Comparison struct {
	LatencyImprovement float64 `json:"latency_improvement_pct"` // 正数表示MicroDNS更快
	SuccessRateDiff    float64 `json:"success_rate_diff_pct"`   // 正数表示MicroDNS更高
	OverallWinner      string  `json:"overall_winner"`
	DomesticWinner     string  `json:"domestic_winner"`
	GlobalWinner       string  `json:"global_winner"`
}

// Tester DNS 测试器
type Tester struct {
	microDNSAddr string
	systemDNS    string
	timeout      time.Duration
	concurrency  int
	verbose      bool
}

// Config 测试配置
type Config struct {
	MicroDNSAddr string // MicroDNS 地址，如 "127.0.0.1:53"
	SystemDNS    string // 系统DNS，如 "" 表示自动检测
	Timeout      int    // 超时毫秒
	Concurrency  int    // 并发数
	Verbose      bool   // 详细输出
}

// NewTester 创建测试器
func NewTester(cfg Config) *Tester {
	sysDNS := cfg.SystemDNS
	if sysDNS == "" {
		sysDNS = detectSystemDNS()
	}

	addr := cfg.MicroDNSAddr
	if addr == "" {
		addr = "127.0.0.1:53"
	}

	timeout := time.Duration(cfg.Timeout) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 20
	}

	return &Tester{
		microDNSAddr: addr,
		systemDNS:    sysDNS,
		timeout:      timeout,
		concurrency:  concurrency,
		verbose:      cfg.Verbose,
	}
}

// detectSystemDNS 自动检测系统DNS
func detectSystemDNS() string {
	// 测试候选DNS列表，返回第一个可用的
	candidates := []string{
		"8.8.8.8:53",
		"1.1.1.1:53",
		"114.114.114.114:53",
		"223.5.5.5:53",
		"119.29.29.29:53",
	}

	for _, addr := range candidates {
		client := new(dns.Client)
		client.Timeout = 2 * time.Second

		msg := new(dns.Msg)
		msg.SetQuestion("baidu.com.", dns.TypeA)
		msg.RecursionDesired = true

		resp, _, err := client.Exchange(msg, addr)
		if err == nil && resp != nil && resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
			return addr
		}
	}

	// 尝试读取 Windows 系统DNS配置
	data, err := os.ReadFile("C:\\Windows\\System32\\drivers\\etc\\resolv.conf")
	if err == nil {
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					ip := net.ParseIP(parts[1])
					if ip != nil && ip.To4() != nil {
						return parts[1] + ":53"
					}
				}
			}
		}
	}

	// fallback
	return "8.8.8.8:53"
}

// LoadTestDomains 加载测试域名列表
func LoadTestDomains(path string) (map[string][]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取测试域名文件失败: %w", err)
	}

	var domains map[string][]string
	if err := json.Unmarshal(data, &domains); err != nil {
		return nil, fmt.Errorf("解析测试域名文件失败: %w", err)
	}
	return domains, nil
}

// queryDNS 向指定DNS服务器查询域名
func (t *Tester) queryDNS(server string, domain string, qtype uint16) *QueryResult {
	result := &QueryResult{
		Server:  server,
		Success: false,
	}

	client := new(dns.Client)
	client.Timeout = t.timeout
	client.DialTimeout = t.timeout
	client.ReadTimeout = t.timeout
	client.WriteTimeout = t.timeout

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), qtype)
	msg.RecursionDesired = true

	start := time.Now()
	resp, rtt, err := client.Exchange(msg, server)
	result.Latency = time.Since(start)

	if err != nil {
		result.Error = err.Error()
		result.Rcode = "TIMEOUT/ERROR"
		return result
	}

	if resp == nil {
		result.Error = "empty response"
		result.Rcode = "EMPTY"
		return result
	}

	result.Rcode = dns.RcodeToString[resp.Rcode]
	result.Latency = rtt

	if resp.Rcode == dns.RcodeSuccess {
		result.Success = true
		result.IPs = extractIPsFromMsg(resp)
	} else if resp.Rcode == dns.RcodeNameError {
		result.Success = true
		result.Rcode = "NXDOMAIN"
	}

	return result
}

// extractIPsFromMsg 从DNS消息中提取IP地址
func extractIPsFromMsg(m *dns.Msg) []string {
	var ips []string
	for _, ans := range m.Answer {
		switch rr := ans.(type) {
		case *dns.A:
			ips = append(ips, rr.A.String())
		case *dns.AAAA:
			ips = append(ips, rr.AAAA.String())
		}
	}
	return ips
}

// RunTest 运行全面测试
func (t *Tester) RunTest(domains map[string][]string) (*TestSummary, error) {
	fmt.Println("\n══════════════════════════════════════════════════")
	fmt.Println("  MicroDNS 性能测试套件")
	fmt.Println("══════════════════════════════════════════════════")
	fmt.Printf("  MicroDNS: %s\n", t.microDNSAddr)
	fmt.Printf("  系统DNS:   %s\n", t.systemDNS)
	fmt.Printf("  超时:       %v\n", t.timeout)
	fmt.Printf("  并发:       %d\n", t.concurrency)
	fmt.Println("══════════════════════════════════════════════════\n")

	var allResults []*TestResult

	// 按分类测试
	categories := []struct {
		key  string
		name string
	}{
		{"domestic", "国内域名"},
		{"global", "全球域名"},
		{"cdn_hot", "CDN/热门资源"},
		{"pollution_test", "污染检测"},
		{"special", "本地特殊域名"},
	}

	total := 0
	for _, cat := range categories {
		if list, ok := domains[cat.key]; ok {
			total += len(list)
		}
	}

	fmt.Printf("  共 %d 个测试域名\n\n", total)

	progress := 0

	for _, cat := range categories {
		list, ok := domains[cat.key]
		if !ok || len(list) == 0 {
			continue
		}

		fmt.Printf("--- %s (%d个) ---\n", cat.name, len(list))

		// 并发测试
		sem := make(chan struct{}, t.concurrency)
		var mu sync.Mutex
		var wg sync.WaitGroup

		// 随机打乱顺序
		rand.Shuffle(len(list), func(i, j int) {
			list[i], list[j] = list[j], list[i]
		})

		for _, domain := range list {
			wg.Add(1)
			go func(d string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				tr := &TestResult{Domain: d, Category: cat.key}

				// 查询MicroDNS（A记录）
				tr.MicroDNS = t.queryDNS(t.microDNSAddr, d, dns.TypeA)
				// 查询系统DNS（A记录）
				tr.SystemDNS = t.queryDNS(t.systemDNS, d, dns.TypeA)

				// 判断哪个更好
				if tr.MicroDNS.Success && tr.SystemDNS.Success {
					if tr.MicroDNS.Latency < tr.SystemDNS.Latency {
						tr.MicroBetter = "yes"
					} else if tr.MicroDNS.Latency > tr.SystemDNS.Latency {
						tr.MicroBetter = "no"
					} else {
						tr.MicroBetter = "tie"
					}
				} else if tr.MicroDNS.Success && !tr.SystemDNS.Success {
					tr.MicroBetter = "yes"
				} else if !tr.MicroDNS.Success && tr.SystemDNS.Success {
					tr.MicroBetter = "no"
				} else {
					tr.MicroBetter = "tie"
				}

				mu.Lock()
				allResults = append(allResults, tr)
				progress++
				mu.Unlock()

				// 进度显示
				if t.verbose {
					fmt.Printf("\r  进度: %d/%d | MicroDNS: %d | 系统DNS: %d",
						progress, total,
						countSuccess(allResults, "microdns"),
						countSuccess(allResults, "system"))
				}
			}(domain)
		}
		wg.Wait()
		fmt.Println()
	}

	// 生成报告
	summary := t.generateSummary(allResults)

	// 打印详细报告
	t.printReport(summary, allResults)

	return summary, nil
}

// countSuccess 统计成功数量
func countSuccess(results []*TestResult, which string) int {
	count := 0
	for _, r := range results {
		if which == "microdns" && r.MicroDNS != nil && r.MicroDNS.Success {
			count++
		} else if which == "system" && r.SystemDNS != nil && r.SystemDNS.Success {
			count++
		}
	}
	return count
}

// generateSummary 生成测试汇总
func (t *Tester) generateSummary(results []*TestResult) *TestSummary {
	summary := &TestSummary{
		MicroDNS:  &SystemStats{},
		SystemDNS: &SystemStats{},
		Timestamp: time.Now().Format("2006-01-02 15:04:05"),
	}

	// 统计MicroDNS
	mLatencies := getLatencies(results, "microdns")
	sLatencies := getLatencies(results, "system")

	summary.MicroDNS.TotalQueries = len(results)
	summary.SystemDNS.TotalQueries = len(results)

	for _, r := range results {
		if r.MicroDNS.Success {
			summary.MicroDNS.SuccessCount++
		} else {
			summary.MicroDNS.FailCount++
			if r.MicroDNS != nil {
				if strings.Contains(r.MicroDNS.Error, "i/o timeout") || strings.Contains(r.MicroDNS.Rcode, "TIMEOUT") {
					summary.MicroDNS.TimedOut++
				}
			}
		}
		if r.MicroDNS != nil && r.MicroDNS.Rcode == "NXDOMAIN" {
			summary.MicroDNS.NXDOMAINCount++
		}

		if r.SystemDNS.Success {
			summary.SystemDNS.SuccessCount++
		} else {
			summary.SystemDNS.FailCount++
			if r.SystemDNS != nil {
				if strings.Contains(r.SystemDNS.Error, "i/o timeout") || strings.Contains(r.SystemDNS.Rcode, "TIMEOUT") {
					summary.SystemDNS.TimedOut++
				}
			}
		}
		if r.SystemDNS != nil && r.SystemDNS.Rcode == "NXDOMAIN" {
			summary.SystemDNS.NXDOMAINCount++
		}
	}

	// 计算延迟统计
	calcLatencyStats(mLatencies, summary.MicroDNS)
	calcLatencyStats(sLatencies, summary.SystemDNS)

	summary.MicroDNS.SuccessRate = float64(summary.MicroDNS.SuccessCount) / float64(summary.MicroDNS.TotalQueries) * 100
	summary.SystemDNS.SuccessRate = float64(summary.SystemDNS.SuccessCount) / float64(summary.SystemDNS.TotalQueries) * 100

	// 对比分析
	summary.Comparison = &Comparison{}

	// 延迟改善
	if summary.SystemDNS.AvgLatency > 0 {
		summary.Comparison.LatencyImprovement = (summary.SystemDNS.AvgLatency - summary.MicroDNS.AvgLatency) / summary.SystemDNS.AvgLatency * 100
	}

	// 成功率差异
	summary.Comparison.SuccessRateDiff = summary.MicroDNS.SuccessRate - summary.SystemDNS.SuccessRate

	// 分类胜出
	mWin, sWin := 0, 0
	for _, r := range results {
		if r.MicroBetter == "yes" {
			mWin++
		} else if r.MicroBetter == "no" {
			sWin++
		}
	}
	if mWin > sWin {
		summary.Comparison.OverallWinner = "MicroDNS"
	} else if sWin > mWin {
		summary.Comparison.OverallWinner = "系统DNS"
	} else {
		summary.Comparison.OverallWinner = "平局"
	}

	// 按分类统计
	for _, r := range results {
		if r.Category == "domestic" {
			if r.MicroBetter == "yes" {
				summary.Comparison.DomesticWinner = "MicroDNS"
			} else if r.MicroBetter == "no" {
				summary.Comparison.DomesticWinner = "系统DNS"
			}
		}
		if r.Category == "global" {
			if r.MicroBetter == "yes" {
				summary.Comparison.GlobalWinner = "MicroDNS"
			} else if r.MicroBetter == "no" {
				summary.Comparison.GlobalWinner = "系统DNS"
			}
		}
	}

	return summary
}

// getLatencies 收集延迟数据
func getLatencies(results []*TestResult, which string) []float64 {
	var lats []float64
	for _, r := range results {
		var qr *QueryResult
		if which == "microdns" {
			qr = r.MicroDNS
		} else {
			qr = r.SystemDNS
		}
		if qr != nil && qr.Success {
			lats = append(lats, float64(qr.Latency.Microseconds())/1000.0)
		}
	}
	return lats
}

// calcLatencyStats 计算延迟统计
func calcLatencyStats(latencies []float64, stats *SystemStats) {
	if len(latencies) == 0 {
		return
	}

	sort.Float64s(latencies)

	// 基础统计
	var sum float64
	for _, v := range latencies {
		sum += v
	}
	stats.AvgLatency = sum / float64(len(latencies))
	stats.MinLatency = latencies[0]
	stats.MaxLatency = latencies[len(latencies)-1]

	// 中位数
	mid := len(latencies) / 2
	if len(latencies)%2 == 0 {
		stats.MedianLatency = (latencies[mid-1] + latencies[mid]) / 2
	} else {
		stats.MedianLatency = latencies[mid]
	}

	// P95
	idx95 := int(math.Ceil(float64(len(latencies))*0.95)) - 1
	if idx95 >= len(latencies) {
		idx95 = len(latencies) - 1
	}
	stats.P95Latency = latencies[idx95]

	// P99
	idx99 := int(math.Ceil(float64(len(latencies))*0.99)) - 1
	if idx99 >= len(latencies) {
		idx99 = len(latencies) - 1
	}
	stats.P99Latency = latencies[idx99]
}

// printReport 打印测试报告
func (t *Tester) printReport(summary *TestSummary, results []*TestResult) {
	fmt.Println("\n\n══════════════════════════════════════════════════")
	fmt.Println("  MicroDNS vs 系统DNS 对比测试报告")
	fmt.Println("══════════════════════════════════════════════════")
	fmt.Printf("  测试时间: %s\n\n", summary.Timestamp)

	// 主对比表格
	fmt.Println("+---------------------------+--------------+---------------------+")
	fmt.Printf("| %-25s | %-12s | %-19s |\n", "指标", "MicroDNS", "系统DNS")
	fmt.Println("+---------------------------+--------------+---------------------+")

	rows := []struct{ name, m, s string }{
		{"平均延迟 (ms)", fmt.Sprintf("%.1f", summary.MicroDNS.AvgLatency), fmt.Sprintf("%.1f", summary.SystemDNS.AvgLatency)},
		{"中位数延迟 (ms)", fmt.Sprintf("%.1f", summary.MicroDNS.MedianLatency), fmt.Sprintf("%.1f", summary.SystemDNS.MedianLatency)},
		{"P95 延迟 (ms)", fmt.Sprintf("%.1f", summary.MicroDNS.P95Latency), fmt.Sprintf("%.1f", summary.SystemDNS.P95Latency)},
		{"P99 延迟 (ms)", fmt.Sprintf("%.1f", summary.MicroDNS.P99Latency), fmt.Sprintf("%.1f", summary.SystemDNS.P99Latency)},
		{"最低延迟 (ms)", fmt.Sprintf("%.1f", summary.MicroDNS.MinLatency), fmt.Sprintf("%.1f", summary.SystemDNS.MinLatency)},
		{"最高延迟 (ms)", fmt.Sprintf("%.1f", summary.MicroDNS.MaxLatency), fmt.Sprintf("%.1f", summary.SystemDNS.MaxLatency)},
		{"成功率", fmt.Sprintf("%.1f%%", summary.MicroDNS.SuccessRate), fmt.Sprintf("%.1f%%", summary.SystemDNS.SuccessRate)},
		{"成功/总数", fmt.Sprintf("%d/%d", summary.MicroDNS.SuccessCount, summary.MicroDNS.TotalQueries), fmt.Sprintf("%d/%d", summary.SystemDNS.SuccessCount, summary.SystemDNS.TotalQueries)},
		{"超时数", fmt.Sprintf("%d", summary.MicroDNS.TimedOut), fmt.Sprintf("%d", summary.SystemDNS.TimedOut)},
		{"NXDOMAIN", fmt.Sprintf("%d", summary.MicroDNS.NXDOMAINCount), fmt.Sprintf("%d", summary.SystemDNS.NXDOMAINCount)},
	}

	for _, row := range rows {
		fmt.Printf("| %-25s | %-12s | %-19s |\n", row.name, row.m, row.s)
	}

	fmt.Println("+---------------------------+--------------+---------------------+")

	// 对比结论
	fmt.Println("\n")
	fmt.Println("✦ 对比结论")
	winner := "快"
	if summary.Comparison.LatencyImprovement < 0 {
		winner = "慢"
	}
	fmt.Printf("  MicroDNS 比系统DNS %s (%.1f%%)\n", winner, math.Abs(summary.Comparison.LatencyImprovement))
	fmt.Printf("  成功率差异: %+.1f%%\n", summary.Comparison.SuccessRateDiff)
	fmt.Printf("  总体胜者:   %s\n", summary.Comparison.OverallWinner)

	// 分类详情
	fmt.Println("\n")
	fmt.Println("✦ 分类详情")
	categories := map[string]string{
		"domestic":       "国内域名",
		"global":         "全球域名",
		"cdn_hot":        "CDN/热门",
		"pollution_test": "污染检测",
		"special":        "本地特殊",
	}

	for catKey, catName := range categories {
		var mSuccess, mFail, sSuccess, sFail int
		var mTotalLat, sTotalLat float64
		var mCount, sCount int
		for _, r := range results {
			if r.Category != catKey {
				continue
			}
			if r.MicroDNS.Success {
				mSuccess++
				mTotalLat += float64(r.MicroDNS.Latency.Microseconds()) / 1000.0
				mCount++
			} else {
				mFail++
			}
			if r.SystemDNS.Success {
				sSuccess++
				sTotalLat += float64(r.SystemDNS.Latency.Microseconds()) / 1000.0
				sCount++
			} else {
				sFail++
			}
		}

		mAvg := 0.0
		if mCount > 0 {
			mAvg = mTotalLat / float64(mCount)
		}
		sAvg := 0.0
		if sCount > 0 {
			sAvg = sTotalLat / float64(sCount)
		}

		mRate := float64(mSuccess) / float64(mSuccess+mFail) * 100
		sRate := float64(sSuccess) / float64(sSuccess+sFail) * 100

		fmt.Printf("\n  [%s]\n", catName)
		fmt.Printf("    MicroDNS: %3d/%3d (%.1f%%)  avg=%.1fms\n", mSuccess, mSuccess+mFail, mRate, mAvg)
		fmt.Printf("    系统DNS:  %3d/%3d (%.1f%%)  avg=%.1fms\n", sSuccess, sSuccess+sFail, sRate, sAvg)
		if sAvg > 0 {
			diff := (sAvg - mAvg) / sAvg * 100
			winner := "MicroDNS"
			if diff < 0 {
				winner = "系统DNS"
			}
			fmt.Printf("    => 胜出: %s (%.1f%%)\n", winner, math.Abs(diff))
		}
	}

	// 保存结果到文件
	jsonData, _ := json.MarshalIndent(summary, "", "  ")
	os.WriteFile("test_result.json", jsonData, 0644)
	fullData, _ := json.MarshalIndent(results, "", "  ")
	os.WriteFile("test_result_detailed.json", fullData, 0644)
	fmt.Println("\n\n  结果已保存: test_result.json, test_result_detailed.json")
}
