package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"

	"MicroDNS/internal/log"
	"MicroDNS/internal/resolver"
)

// DNSServer DNS 服务器
type DNSServer struct {
	cfg       ServerConfig
	engine    *resolver.LookupEngine
	server    *dns.Server
	mu        sync.Mutex
}

// ServerConfig DNS 服务器配置
type ServerConfig struct {
	BindAddress string
	Port        int
	Enabled     bool
	ReusePort   bool
}

// NewDNSServer 创建 DNS 服务器
func NewDNSServer(cfg ServerConfig, engine *resolver.LookupEngine) *DNSServer {
	return &DNSServer{
		cfg:    cfg,
		engine: engine,
	}
}

// Start 启动 DNS 服务器
func (s *DNSServer) Start() error {
	if !s.cfg.Enabled {
		log.Info("DNS 服务器未启用")
		return nil
	}

	addr := fmt.Sprintf("%s:%d", s.cfg.BindAddress, s.cfg.Port)

	handler := dns.NewServeMux()
	handler.HandleFunc(".", s.handleDNS)

	s.server = &dns.Server{
		Addr:          addr,
		Net:           "udp",
		Handler:       handler,
		UDPSize:       4096,
		ReadTimeout:   5 * time.Second,
		WriteTimeout:  5 * time.Second,
		MaxTCPQueries: 100,
	}

	log.Info("DNS 服务器启动于 udp://%s", addr)

	go func() {
		if err := s.server.ListenAndServe(); err != nil {
			log.Error("DNS 服务器错误: %v", err)
		}
	}()

	// 同时启动 TCP 监听
	go func() {
		tcpServer := &dns.Server{
			Addr:         addr,
			Net:          "tcp",
			Handler:      handler,
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
		}
		log.Info("DNS TCP 服务器启动于 tcp://%s", addr)
		if err := tcpServer.ListenAndServe(); err != nil {
			log.Error("DNS TCP 服务器错误: %v", err)
		}
	}()

	return nil
}

// handleDNS 处理 DNS 查询
func (s *DNSServer) handleDNS(w dns.ResponseWriter, msg *dns.Msg) {
	s.engine.Resolve(w, msg)
}

// Stop 停止 DNS 服务器
func (s *DNSServer) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.server != nil {
		log.Info("正在停止 DNS 服务器...")
		return s.server.Shutdown()
	}
	return nil
}

// DoHServer DoH (DNS-over-HTTPS) 服务器
type DoHServer struct {
	cfg       ServerConfig
	engine    *resolver.LookupEngine
	listener  net.Listener
	mu        sync.Mutex
}

// NewDoHServer 创建 DoH 服务器
func NewDoHServer(cfg ServerConfig, engine *resolver.LookupEngine) *DoHServer {
	return &DoHServer{
		cfg:    cfg,
		engine: engine,
	}
}

// Start 启动 DoH 服务器（需要与 Web 面板集成，通过 Gin 路由处理）
// DoH 实际处理是在 web/router.go 中注册路由
func (s *DoHServer) Start() error {
	if !s.cfg.Enabled {
		return nil
	}
	log.Info("DoH 服务器将通过 Web 端口 %d 提供", s.cfg.Port)
	return nil
}

// HandleDoH 处理 DoH 查询（由 Gin 路由调用）
func (s *DoHServer) HandleDoH(w dns.ResponseWriter, msg *dns.Msg) {
	s.engine.Resolve(w, msg)
}

// DoTServer DoT (DNS-over-TLS) 服务器
type DoTServer struct {
	cfg       ServerConfig
	engine    *resolver.LookupEngine
	server    *dns.Server
	mu        sync.Mutex
}

// NewDoTServer 创建 DoT 服务器
func NewDoTServer(cfg ServerConfig, engine *resolver.LookupEngine) *DoTServer {
	return &DoTServer{
		cfg:    cfg,
		engine: engine,
	}
}

// Start 启动 DoT 服务器
func (s *DoTServer) Start(certFile, keyFile string) error {
	if !s.cfg.Enabled {
		return nil
	}

	addr := fmt.Sprintf("%s:%d", s.cfg.BindAddress, s.cfg.Port)

	handler := dns.NewServeMux()
	handler.HandleFunc(".", s.handleDoT)

	tlsCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("加载TLS证书失败: %w", err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}

	s.server = &dns.Server{
		Addr:         addr,
		Net:          "tcp-tls",
		Handler:      handler,
		TLSConfig:    tlsConfig,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}

	log.Info("DoT 服务器启动于 tls://%s", addr)

	go func() {
		if err := s.server.ListenAndServe(); err != nil {
			log.Error("DoT 服务器错误: %v", err)
		}
	}()

	return nil
}

// handleDoT 处理 DoT 查询
func (s *DoTServer) handleDoT(w dns.ResponseWriter, msg *dns.Msg) {
	s.engine.Resolve(w, msg)
}

// Stop 停止 DoT 服务器
func (s *DoTServer) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.server != nil {
		return s.server.Shutdown()
	}
	return nil
}
