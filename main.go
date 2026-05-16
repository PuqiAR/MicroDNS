package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"MicroDNS/internal/cache"
	"MicroDNS/internal/classifier"
	"MicroDNS/internal/config"
	"MicroDNS/internal/log"
	"MicroDNS/internal/resolver"
	"MicroDNS/internal/rule"
	"MicroDNS/internal/server"
	"MicroDNS/internal/storage"
	"MicroDNS/internal/web"
)

var (
	configPath = flag.String("c", "config.yaml", "配置文件路径")
	version    = "0.1.0"
)

// getAccessAddresses 获取本机可访问的地址列表
// 当绑定 0.0.0.0 时，返回 127.0.0.1 和所有局域网 IP
// 否则返回绑定的地址
func getAccessAddresses(bindAddr string) []string {
	if bindAddr != "0.0.0.0" {
		return []string{bindAddr}
	}

	addrs := []string{"127.0.0.1"}

	interfaces, err := net.Interfaces()
	if err != nil {
		return addrs
	}

	for _, iface := range interfaces {
		// 跳过回环接口（我们已经加过 127.0.0.1）和未启用的接口
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		// 跳过虚拟网卡（如 VMware、VirtualBox）
		if strings.Contains(strings.ToLower(iface.Name), "vmware") ||
			strings.Contains(strings.ToLower(iface.Name), "virtualbox") ||
			strings.Contains(strings.ToLower(iface.Name), "docker") ||
			strings.Contains(strings.ToLower(iface.Name), "hyper-v") ||
			strings.Contains(strings.ToLower(iface.Name), "veth") ||
			strings.Contains(strings.ToLower(iface.Name), "br-") {
			continue
		}

		addrList, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrList {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			// 只取 IPv4 地址
			if ip.To4() != nil {
				addrs = append(addrs, ip.String())
			}
		}
	}

	return addrs
}

// formatAccessLog 生成格式化的访问地址日志
func formatAccessLog(protocol string, port int, addresses []string, path string) string {
	var lines []string
	for _, addr := range addresses {
		url := fmt.Sprintf("%s://%s:%d", protocol, addr, port)
		if path != "" {
			url += path
		}
		lines = append(lines, url)
	}
	return fmt.Sprintf("  %s\n", strings.Join(lines, "\n  "))
}

func main() {
	flag.Parse()

	fmt.Printf(`
  __  __ _           _   ___  _   _  ____ 
 |  \/  (_) ___  ___| |_|   \| \ | |/ ___|
 | |\/| | |/ _ \/ __| __| |) |  \| |\___ \
 | |  | | |  __/ (__| |_|  __/ |\  | |__) |
 |_|  |_|_|\___|\___|\__|_|  |_| \_||____/ 
                                           
 MicroDNS v%s - 本地智能DNS系统
========================================
`, version)

	// 加载配置
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "加载配置失败: %v\n", err)
		os.Exit(1)
	}

	// 初始化日志
	if err := log.Init(
		cfg.Log.Level,
		cfg.Log.File,
		cfg.Log.MaxSize,
		cfg.Log.MaxBackups,
		cfg.Log.MaxAge,
		cfg.Log.Console,
	); err != nil {
		fmt.Fprintf(os.Stderr, "初始化日志失败: %v\n", err)
		os.Exit(1)
	}
	defer log.Close()

	log.Info("MicroDNS v%s 启动中...", version)
	log.Info("数据目录: %s", cfg.General.DataDir)

	// 初始化持久化存储
	store, err := storage.NewStore(cfg)
	if err != nil {
		log.Error("初始化存储失败: %v", err)
		os.Exit(1)
	}
	defer store.Close()

	// 初始化规则引擎
	ruleEngine := rule.NewRuleEngine(store)
	log.Info("规则引擎初始化完成")

	// 初始化域名分类器
	classifier := classifier.NewClassifier()
	log.Info("域名分类器初始化完成")

	// 加载国内域名列表（dnsmasq-china-list）
	if cfg.General.ChinaListPath != "" {
		log.Info("加载国内域名列表: %s", cfg.General.ChinaListPath)
		if err := classifier.LoadChinaList(cfg.General.ChinaListPath); err != nil {
			log.Warn("加载国内域名列表失败: %v", err)
		} else {
			log.Info("国内域名列表加载完成: %d 条", classifier.GetCNDomainCount())
		}
	}

	// 加载 gfwlist（如果有配置）
	if cfg.General.GfwlistPath != "" {
		log.Info("加载 gfwlist: %s", cfg.General.GfwlistPath)
	}

	// 初始化缓存
	memCache := cache.NewMemoryCache(cfg.Cache.MemorySize, store)
	defer memCache.Stop()
	log.Info("内存缓存初始化完成 (最大 %d 条)", cfg.Cache.MemorySize)

	// 初始化查询引擎
	lookupEngine := resolver.NewLookupEngine(cfg, memCache, classifier, ruleEngine, store)
	log.Info("查询引擎初始化完成")

	// 启动热域名预热
	lookupEngine.StartHotDomainWarmer()

	// 初始化Web管理服务器
	webServer := web.NewServer(cfg, lookupEngine, memCache, classifier, store)
	if cfg.Web.Enabled {
		if err := webServer.Start(); err != nil {
			log.Error("启动Web管理服务器失败: %v", err)
			// 非致命错误，继续运行
		}
	}
	

	// 获取本机可访问地址
	accessAddrs := getAccessAddresses(cfg.General.BindAddress)

	// 启动 DNS 服务器
	dnsServer := server.NewDNSServer(server.ServerConfig{
		BindAddress: cfg.General.BindAddress,
		Port:        cfg.DNS.Port,
		Enabled:     cfg.DNS.Enabled,
	}, lookupEngine)

	if err := dnsServer.Start(); err != nil {
		log.Error("启动 DNS 服务器失败: %v", err)
		os.Exit(1)
	}

	// 启动 DoT 服务器
	dotServer := server.NewDoTServer(server.ServerConfig{
		BindAddress: cfg.General.BindAddress,
		Port:        cfg.DoT.Port,
		Enabled:     cfg.DoT.Enabled,
	}, lookupEngine)
	if cfg.DoT.Enabled && cfg.DoT.Cert != "" && cfg.DoT.Key != "" {
		if err := dotServer.Start(cfg.DoT.Cert, cfg.DoT.Key); err != nil {
			log.Error("启动 DoT 服务器失败: %v", err)
		}
	}

	log.Info("MicroDNS 启动完成!")
	log.Info("== 服务访问地址 ==")
	log.Info("\n%s", formatAccessLog("dns", cfg.DNS.Port, accessAddrs, ""))
	if cfg.DoT.Enabled {
		log.Info("\n%s", formatAccessLog("tls", cfg.DoT.Port, accessAddrs, ""))
	}
	if cfg.DoH.Enabled {
		log.Info("\n%s", formatAccessLog("https", cfg.Web.Port, accessAddrs, "/dns-query"))
	}

	// 等待退出信号
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh

	log.Info("收到信号 %v，正在关闭...", sig)

	// 清理
	dnsServer.Stop()
	dotServer.Stop()
	webServer.Stop()
	memCache.Stop()
	store.Close()
	log.Close()
}
