package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Config 总配置结构
type Config struct {
	General   GeneralConfig   `yaml:"general"`
	DNS       DNSConfig       `yaml:"dns"`
	DoH       DoHConfig       `yaml:"doh"`
	DoT       DoTConfig       `yaml:"dot"`
	Web       WebConfig       `yaml:"web"`
	Upstream  []Upstream      `yaml:"upstream"`
	Cache     CacheConfig     `yaml:"cache"`
	Log       LogConfig       `yaml:"log"`
}

type GeneralConfig struct {
	BindAddress    string `yaml:"bind_address"`     // DNS监听地址
	DomainTimeout  int    `yaml:"domain_timeout"`   // 域名查询超时(毫秒)
	DomainClassify bool   `yaml:"domain_classify"`  // 是否启用域名分类
	ChinaListPath  string `yaml:"china_list_path"`  // 国内域名列表路径（accelerated-domains.china.conf）
	GfwlistPath    string `yaml:"gfwlist_path"`     // gfwlist文件路径
	DataDir        string `yaml:"data_dir"`         // 数据目录
}

type DNSConfig struct {
	Port     int  `yaml:"port"`     // DNS端口 (默认53)
	Enabled  bool `yaml:"enabled"`  // 是否启用
	RecurseDepth int `yaml:"recurse_depth"` // 递归查询深度
}

type DoHConfig struct {
	Port    int    `yaml:"port"`
	Enabled bool   `yaml:"enabled"`
	Cert    string `yaml:"cert"`
	Key     string `yaml:"key"`
}

type DoTConfig struct {
	Port    int    `yaml:"port"`
	Enabled bool   `yaml:"enabled"`
	Cert    string `yaml:"cert"`
	Key     string `yaml:"key"`
}

type WebConfig struct {
	Port      int    `yaml:"port"`
	Enabled   bool   `yaml:"enabled"`
	Username  string `yaml:"username"`
	Password  string `yaml:"password"`
}

type Upstream struct {
	Name     string `yaml:"name"`
	Address  string `yaml:"address"`
	Port     int    `yaml:"port"`
	Protocol string `yaml:"protocol"` // udp, tcp, doh, dot
	Region   string `yaml:"region"`   // cn, global
	Weight   int    `yaml:"weight"`
	Enabled  bool   `yaml:"enabled"`
	Timeout  int    `yaml:"timeout"` // 毫秒
}

type CacheConfig struct {
	MemorySize   int  `yaml:"memory_size"`   // 内存缓存最大条目数
	PersistEnabled bool `yaml:"persist_enabled"` // 是否启用持久化缓存
	PersistInterval int `yaml:"persist_interval"` // 持久化写入间隔(秒)
	MinTTL       uint32 `yaml:"min_ttl"`       // 最小TTL(秒)
	MaxTTL       uint32 `yaml:"max_ttl"`       // 最大TTL(秒)
	NegCacheTTL  uint32 `yaml:"neg_cache_ttl"` // 消极缓存TTL(秒)
}

type LogConfig struct {
	Level     string `yaml:"level"`
	File      string `yaml:"file"`
	MaxSize   int    `yaml:"max_size"`   // MB
	MaxBackups int   `yaml:"max_backups"`
	MaxAge    int    `yaml:"max_age"`    // 天
	Console   bool   `yaml:"console"`
}

// DefaultConfig 返回默认配置
func DefaultConfig() *Config {
	return &Config{
		General: GeneralConfig{
			BindAddress:    "0.0.0.0",
			DomainTimeout:  5000,
			DomainClassify: true,
			GfwlistPath:    "",
			DataDir:        "./data",
		},
		DNS: DNSConfig{
			Port:      53,
			Enabled:   true,
			RecurseDepth: 5,
		},
		DoH: DoHConfig{
			Port:    443,
			Enabled: false,
		},
		DoT: DoTConfig{
			Port:    853,
			Enabled: false,
		},
		Web: WebConfig{
			Port:    5380,
			Enabled: true,
			Username: "admin",
			Password: "microdns",
		},
		Upstream: []Upstream{
			{Name: "114DNS", Address: "114.114.114.114", Port: 53, Protocol: "udp", Region: "cn", Weight: 10, Enabled: true, Timeout: 3000},
			{Name: "AliDNS", Address: "223.5.5.5", Port: 53, Protocol: "udp", Region: "cn", Weight: 10, Enabled: true, Timeout: 3000},
			{Name: "BaiduDNS", Address: "180.76.76.76", Port: 53, Protocol: "udp", Region: "cn", Weight: 5, Enabled: true, Timeout: 3000},
			{Name: "GoogleDNS", Address: "8.8.8.8", Port: 53, Protocol: "udp", Region: "global", Weight: 10, Enabled: true, Timeout: 5000},
			{Name: "Cloudflare", Address: "1.1.1.1", Port: 53, Protocol: "udp", Region: "global", Weight: 10, Enabled: true, Timeout: 5000},
			{Name: "Quad9", Address: "9.9.9.9", Port: 53, Protocol: "udp", Region: "global", Weight: 5, Enabled: true, Timeout: 5000},
			{Name: "CF-DoH", Address: "https://cloudflare-dns.com/dns-query", Port: 443, Protocol: "doh", Region: "global", Weight: 8, Enabled: true, Timeout: 5000},
			{Name: "Google-DoH", Address: "https://dns.google/dns-query", Port: 443, Protocol: "doh", Region: "global", Weight: 8, Enabled: true, Timeout: 5000},
			{Name: "Quad9-DoH", Address: "https://dns.quad9.net/dns-query", Port: 443, Protocol: "doh", Region: "global", Weight: 5, Enabled: true, Timeout: 5000},
		},
		Cache: CacheConfig{
			MemorySize:   10000,
			PersistEnabled: true,
			PersistInterval: 10,
			MinTTL:       60,
			MaxTTL:       86400,
			NegCacheTTL:  30,
		},
		Log: LogConfig{
			Level:      "info",
			File:       "./data/microdns.log",
			MaxSize:    10,
			MaxBackups: 5,
			MaxAge:     30,
			Console:    true,
		},
	}
}

// LoadConfig 从文件加载配置
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// 配置文件不存在，创建默认配置
			if err := SaveConfig(path, cfg); err != nil {
				return nil, fmt.Errorf("创建默认配置文件失败: %w", err)
			}
			return cfg, nil
		}
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}

	return cfg, nil
}

// SaveConfig 保存配置到文件
func SaveConfig(path string, cfg *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("创建配置目录失败: %w", err)
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("序列化配置失败: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("写入配置文件失败: %w", err)
	}

	return nil
}
