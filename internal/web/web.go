package web

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"MicroDNS/internal/cache"
	"MicroDNS/internal/classifier"
	"MicroDNS/internal/config"
	"MicroDNS/internal/log"
	"MicroDNS/internal/resolver"
	"MicroDNS/internal/storage"
)

// Server Web管理服务器
type Server struct {
	cfg        *config.Config
	engine     *resolver.LookupEngine
	cache      *cache.MemoryCache
	classifier *classifier.Classifier
	store      *storage.Store
	wsHub      *Hub
	httpServer *http.Server
	queryLog   *QueryLog
	authTokens map[string]time.Time
	authMu     sync.RWMutex
}

// QueryLog 查询日志环
type QueryLog struct {
	mu   sync.RWMutex
	logs []QueryLogEntry
	max  int
}

// QueryLogEntry 单条查询日志
type QueryLogEntry struct {
	Time     string   `json:"time"`
	Domain   string   `json:"domain"`
	Qtype    string   `json:"qtype"`
	IPs      []string `json:"ips"`
	Latency  int64    `json:"latency_ms"`
	Source   string   `json:"source"`
	Polluted bool     `json:"polluted"`
	Cached   bool     `json:"cached"`
	Success  bool     `json:"success"`
	Rcode    string   `json:"rcode"`
}

// NewQueryLog 创建查询日志
func NewQueryLog(max int) *QueryLog {
	if max <= 0 {
		max = 1000
	}
	return &QueryLog{
		logs: make([]QueryLogEntry, 0, max),
		max:  max,
	}
}

// Push 追加日志
func (ql *QueryLog) Push(entry QueryLogEntry) {
	ql.mu.Lock()
	defer ql.mu.Unlock()
	ql.logs = append(ql.logs, entry)
	if len(ql.logs) > ql.max {
		ql.logs = ql.logs[len(ql.logs)-ql.max:]
	}
}

// Recent 获取最近N条日志
func (ql *QueryLog) Recent(n int) []QueryLogEntry {
	ql.mu.RLock()
	defer ql.mu.RUnlock()
	if n <= 0 || n > len(ql.logs) {
		n = len(ql.logs)
	}
	if n > 100 {
		n = 100
	}
	start := len(ql.logs) - n
	if start < 0 {
		start = 0
	}
	result := make([]QueryLogEntry, n)
	copy(result, ql.logs[start:])
	return result
}

// NewServer 创建Web服务器
func NewServer(cfg *config.Config, engine *resolver.LookupEngine, mc *cache.MemoryCache, cl *classifier.Classifier, store *storage.Store) *Server {
	return &Server{
		cfg:        cfg,
		engine:     engine,
		cache:      mc,
		classifier: cl,
		store:      store,
		wsHub:      NewHub(),
		queryLog:   NewQueryLog(2000),
		authTokens: make(map[string]time.Time),
	}
}

// Start 启动Web服务器
func (s *Server) Start() error {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())

	// 静态文件
	r.Static("/static", "./internal/web/static")

	// 登录页面
	r.GET("/login", func(c *gin.Context) {
		c.File("./internal/web/static/login.html")
	})

	// API路由 (需要认证)
	api := r.Group("/api")
	api.Use(s.authMiddleware())
	{
		// 认证
		api.GET("/check", s.checkAuth)

		// 仪表盘
		api.GET("/stats", s.getStats)
		api.GET("/stats/history", s.getStatsHistory)

		// 上游
		api.GET("/upstreams", s.getUpstreams)
		api.POST("/upstreams", s.addUpstream)
		api.PUT("/upstreams/:name", s.updateUpstream)
		api.DELETE("/upstreams/:name", s.deleteUpstream)
		api.POST("/upstreams/:name/test", s.testUpstream)

		// 热点
		api.GET("/hot-domains", s.getHotDomains)
		api.GET("/hot-dns", s.getHotDNS)

		// 污染
		api.GET("/pollution", s.getPollution)

		// 缓存
		api.GET("/cache", s.getCacheInfo)
		api.POST("/cache/clear", s.clearCache)
		api.POST("/cache/prewarm", s.prewarmCache)

		// 日志
		api.GET("/query-log", s.getQueryLog)
		api.GET("/query-log/search", s.searchQueryLog)

		// 配置
		api.GET("/config", s.getConfig)
		api.PUT("/config", s.updateConfig)
		api.POST("/config/reload", s.reloadConfig)

		// 诊断
		api.POST("/dig", s.digQuery)
	}

	// 登录提交
	r.POST("/api/login", s.login)

	// WebSocket
	r.GET("/ws", s.wsHandler)

	// SPA 路由 (所有非API路径返回index.html)
	r.NoRoute(func(c *gin.Context) {
		path := c.Request.URL.Path
		if strings.HasPrefix(path, "/api") {
			c.JSON(404, gin.H{"error": "not found"})
			return
		}
		c.File("./internal/web/static/index.html")
	})

	addr := fmt.Sprintf("%s:%d", s.cfg.General.BindAddress, s.cfg.Web.Port)
	s.httpServer = &http.Server{
		Addr:    addr,
		Handler: r,
	}

	log.Info("Web管理面板启动在 http://%s (用户名: %s)", addr, s.cfg.Web.Username)

	// 启动WebSocket广播协程
	go s.wsHub.Run()

	go func() {
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("Web服务器错误: %v", err)
		}
	}()

	return nil
}

// Stop 停止Web服务器
func (s *Server) Stop() {
	if s.httpServer != nil {
		s.httpServer.Close()
	}
}

// authMiddleware JWT/Token认证中间件
func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("Authorization")
		if token == "" {
			token = c.Query("token")
		}
		if strings.HasPrefix(token, "Bearer ") {
			token = token[7:]
		}

		s.authMu.RLock()
		expiry, exists := s.authTokens[token]
		s.authMu.RUnlock()

		if !exists || time.Now().After(expiry) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			c.Abort()
			return
		}

		c.Next()
	}
}

// login 登录
func (s *Server) login(c *gin.Context) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	if req.Username != s.cfg.Web.Username || req.Password != s.cfg.Web.Password {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}

	// 生成token
	hash := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", req.Username, req.Password, time.Now().UnixNano())))
	token := hex.EncodeToString(hash[:])

	s.authMu.Lock()
	s.authTokens[token] = time.Now().Add(24 * time.Hour)
	s.authMu.Unlock()

	c.JSON(http.StatusOK, gin.H{"token": token})
}

// checkAuth 检查认证状态
func (s *Server) checkAuth(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"ok": true, "username": s.cfg.Web.Username})
}

// wsHandler WebSocket连接处理
func (s *Server) wsHandler(c *gin.Context) {
	token := c.Query("token")
	s.authMu.RLock()
	expiry, exists := s.authTokens[token]
	s.authMu.RUnlock()

	if !exists || time.Now().After(expiry) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	// 升级为WebSocket
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Error("WebSocket升级失败: %v", err)
		return
	}

	client := &Client{hub: s.wsHub, conn: conn, send: make(chan []byte, 256)}
	s.wsHub.register <- client

	go client.writePump()
	go client.readPump()
}
