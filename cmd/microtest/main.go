package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"MicroDNS/internal/tester"
)

func main() {
	// 参数
	var (
		microDNSAddr  = flag.String("m", "127.0.0.1:53", "MicroDNS 地址")
		systemDNSAddr = flag.String("s", "", "系统 DNS 地址 (留空自动检测)")
		timeout       = flag.Int("t", 5000, "查询超时毫秒")
		concurrency   = flag.Int("c", 20, "并发数")
		verbose       = flag.Bool("v", false, "详细输出")
		testFile      = flag.String("f", "data/test_domains.json", "测试域名文件")
	)
	flag.Parse()

	fmt.Println(`
   __  ___           _               
  /  |/  /___  _____(_)___  ____ _   
 / /|_/ / __ \/ ___/ / __ \/ __ \/  
/ /  / / /_/ / /  / / / / / /_/ /   
/_/  /_/\____/_/  /_/_/ /_/\__,_/    
                                     
   MicroDNS 性能测试工具`)
	fmt.Println(strings.Repeat("=", 50))

	// 加载测试域名
	domains, err := tester.LoadTestDomains(*testFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "加载测试域名失败: %v\n", err)
		os.Exit(1)
	}

	// 创建测试器
	t := tester.NewTester(tester.Config{
		MicroDNSAddr: *microDNSAddr,
		SystemDNS:    *systemDNSAddr,
		Timeout:      *timeout,
		Concurrency:  *concurrency,
		Verbose:      *verbose,
	})

	// 运行测试
	summary, err := t.RunTest(domains)
	if err != nil {
		fmt.Fprintf(os.Stderr, "测试失败: %v\n", err)
		os.Exit(1)
	}

	// 输出优化建议
	fmt.Println("\n\n")
	fmt.Println(strings.Repeat("=", 50))

	_ = summary

	// 根据结果生成优化建议
	suggestions := generateSuggestions(summary)
	if len(suggestions) > 0 {
		fmt.Println("  🔧 优化建议:")
		for _, s := range suggestions {
			fmt.Printf("    • %s\n", s)
		}
	} else {
		fmt.Println("  ✅ 无需额外优化，系统表现良好")
	}
}

func generateSuggestions(summary *tester.TestSummary) []string {
	var suggestions []string

	if summary.MicroDNS.SuccessRate < 95 {
		suggestions = append(suggestions, fmt.Sprintf("降低超时时间以加速失败响应 (当前成功率 %.1f%%)", summary.MicroDNS.SuccessRate))
	}
	if summary.MicroDNS.AvgLatency > 100 {
		suggestions = append(suggestions, "考虑增加更快的上游DNS服务器，或增加缓存大小")
	}
	if summary.MicroDNS.P95Latency > 1000 {
		suggestions = append(suggestions, "P95延迟过高，建议减少慢速上游的数量，优先使用低延迟上游")
	}
	if summary.Comparison.OverallWinner == "系统DNS" {
		suggestions = append(suggestions, "系统DNS全面占优，建议检查MicroDNS配置是否正确")
	}
	if summary.MicroDNS.TimedOut > summary.MicroDNS.TotalQueries/5 {
		suggestions = append(suggestions, "超时率过高，建议降低超时时间或移除不可达的上游服务器")
	}

	return suggestions
}
