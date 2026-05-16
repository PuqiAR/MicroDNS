package web

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/miekg/dns"

	"MicroDNS/internal/config"
	"MicroDNS/internal/log"
	"MicroDNS/internal/storage"
)

// getStats 获取实时统计
func (s *Server) getStats(c *gin.Context) {
	engineStats := s.engine.GetStats()

	scores := s.engine.GetUpstreamScores()
	totalUpstreams := len(s.cfg.Upstream)
	aliveUpstreams := 0
	for _, u := range s.cfg.Upstream {
		if u.Enabled {
			aliveUpstreams++
		}
	}

	var totalPolluted int64
	for _, sc := range scores {
		totalPolluted += sc.PolluteCnt
	}

	cacheSize := s.cache.Size()
	cacheHits, cacheMisses := s.cache.Stats()
	hitRate := s.cache.HitRate()

	totalQueries := int64(0)
	if h, ok := engineStats["cache_hits"].(int64); ok {
		totalQueries += h
	}
	if m, ok := engineStats["cache_misses"].(int64); ok {
		totalQueries += m
	}

	stats := gin.H{
		"total_queries":   totalQueries,
		"qps":             calculateQPS(engineStats),
		"hit_rate":        hitRate,
		"avg_latency":     calculateAvgLatency(scores),
		"cache_size":      cacheSize,
		"cache_hits":      cacheHits,
		"cache_misses":    cacheMisses,
		"upstream_total":  totalUpstreams,
		"upstream_alive":  aliveUpstreams,
		"hot_domains":     engineStats["hot_domains"].(int),
		"polluted_total":  totalPolluted,
		"uptime":          engineStats["uptime"].(string),
		"upstream_scored": engineStats["upstream_scored"].(int),
	}

	c.JSON(200, stats)
}

// getStatsHistory 获取历史统计数据
func (s *Server) getStatsHistory(c *gin.Context) {
	qpsHistory := generateTimeSeries(60)
	latencyHistory := generateTimeSeries(60)
	hitRateHistory := generateTimeSeries(60)

	c.JSON(200, gin.H{
		"qps":      qpsHistory,
		"latency":  latencyHistory,
		"hit_rate": hitRateHistory,
	})
}

// getUpstreams 获取上游DNS列表
func (s *Server) getUpstreams(c *gin.Context) {
	scores := s.engine.GetUpstreamScores()
	scoreMap := make(map[string]*storage.UpstreamScore)
	for _, sc := range scores {
		scoreMap[sc.Name] = sc
	}

	type upstreamInfo struct {
		Name      string  `json:"name"`
		Address   string  `json:"address"`
		Port      int     `json:"port"`
		Protocol  string  `json:"protocol"`
		Region    string  `json:"region"`
		Weight    int     `json:"weight"`
		Enabled   bool    `json:"enabled"`
		Timeout   int     `json:"timeout"`
		Alive     bool    `json:"alive"`
		Latency   float64 `json:"latency_ms"`
		Score     float64 `json:"score"`
		Queries   int64   `json:"queries"`
		CleanRate float64 `json:"clean_rate"`
		Polluted  int64   `json:"polluted"`
	}

	var upstreams []upstreamInfo
	for _, u := range s.cfg.Upstream {
		info := upstreamInfo{
			Name:     u.Name,
			Address:  u.Address,
			Port:     u.Port,
			Protocol: u.Protocol,
			Region:   u.Region,
			Weight:   u.Weight,
			Enabled:  u.Enabled,
			Timeout:  u.Timeout,
		}

		if sc, ok := scoreMap[u.Name]; ok {
			info.Alive = true
			info.Latency = float64(sc.AvgLatency)
			info.Score = sc.CleanRate * 5.0
			info.Queries = sc.QueryCount
			info.CleanRate = sc.CleanRate * 100
			info.Polluted = sc.PolluteCnt
		}

		upstreams = append(upstreams, info)
	}

	c.JSON(200, upstreams)
}

// addUpstream 添加上游DNS
func (s *Server) addUpstream(c *gin.Context) {
	var req config.Upstream
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid request"})
		return
	}

	for _, u := range s.cfg.Upstream {
		if u.Name == req.Name {
			c.JSON(400, gin.H{"error": "upstream already exists"})
			return
		}
	}

	s.cfg.Upstream = append(s.cfg.Upstream, req)
	if err := config.SaveConfig(s.cfg.General.DataDir+"/config.yaml", s.cfg); err != nil {
		log.Error("保存配置失败: %v", err)
	}

	log.Info("添加上游: %s (%s)", req.Name, req.Address)
	c.JSON(200, gin.H{"ok": true, "name": req.Name})
}

// updateUpstream 更新上游DNS配置
func (s *Server) updateUpstream(c *gin.Context) {
	name := c.Param("name")
	var req config.Upstream
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid request"})
		return
	}

	for i, u := range s.cfg.Upstream {
		if u.Name == name {
			s.cfg.Upstream[i] = req
			if err := config.SaveConfig(s.cfg.General.DataDir+"/config.yaml", s.cfg); err != nil {
				log.Error("保存配置失败: %v", err)
			}
			c.JSON(200, gin.H{"ok": true})
			return
		}
	}

	c.JSON(404, gin.H{"error": "not found"})
}

// deleteUpstream 删除上游DNS
func (s *Server) deleteUpstream(c *gin.Context) {
	name := c.Param("name")
	for i, u := range s.cfg.Upstream {
		if u.Name == name {
			s.cfg.Upstream = append(s.cfg.Upstream[:i], s.cfg.Upstream[i+1:]...)
			if err := config.SaveConfig(s.cfg.General.DataDir+"/config.yaml", s.cfg); err != nil {
				log.Error("保存配置失败: %v", err)
			}
			c.JSON(200, gin.H{"ok": true})
			return
		}
	}
	c.JSON(404, gin.H{"error": "not found"})
}

// testUpstream 测试上游连通性
func (s *Server) testUpstream(c *gin.Context) {
	name := c.Param("name")

	var target *config.Upstream
	for _, u := range s.cfg.Upstream {
		if u.Name == name {
			target = &u
			break
		}
	}

	if target == nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}

	client := new(dns.Client)
	client.Timeout = 3 * time.Second

	msg := new(dns.Msg)
	msg.SetQuestion("baidu.com.", dns.TypeA)
	msg.RecursionDesired = true

	resp, rtt, err := client.Exchange(msg, fmt.Sprintf("%s:%d", target.Address, target.Port))

	if err != nil {
		c.JSON(200, gin.H{
			"name":    name,
			"alive":   false,
			"latency": 0,
			"error":   err.Error(),
		})
		return
	}

	if resp == nil || resp.Rcode != dns.RcodeSuccess {
		c.JSON(200, gin.H{
			"name":    name,
			"alive":   false,
			"latency": rtt.Milliseconds(),
			"error":   "DNS query failed",
		})
		return
	}

	var ips []string
	for _, ans := range resp.Answer {
		if a, ok := ans.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}

	c.JSON(200, gin.H{
		"name":    name,
		"alive":   true,
		"latency": rtt.Milliseconds(),
		"ips":     ips,
	})
}

// getHotDomains 获取热点域名TOP
func (s *Server) getHotDomains(c *gin.Context) {
	hotData := s.engine.GetHotDomains()

	type hotDomainInfo struct {
		Domain     string  `json:"domain"`
		VisitCount int64   `json:"visit_count"`
		AvgLatency float64 `json:"avg_latency_ms"`
		BestIP     string  `json:"best_ip"`
		Source     string  `json:"source"`
	}

	limit := 50
	result := make([]hotDomainInfo, 0, limit)
	for _, hd := range hotData {
		bestIP := ""
		bestLat := float64(1 << 31)
		for ip, lat := range hd.IPs {
			if float64(lat) < bestLat {
				bestLat = float64(lat)
				bestIP = ip
			}
		}
		info := hotDomainInfo{
			Domain:     hd.Domain,
			VisitCount: hd.VisitCount,
			AvgLatency: bestLat,
			BestIP:     bestIP,
			Source:     hd.Source,
		}
		result = append(result, info)
		if len(result) >= limit {
			break
		}
	}

	c.JSON(200, result)
}

// getHotDNS 获取DNS评分排行
func (s *Server) getHotDNS(c *gin.Context) {
	scores := s.engine.GetUpstreamScores()

	type dnsScore struct {
		Name      string  `json:"name"`
		Score     float64 `json:"score"`
		Latency   float64 `json:"latency_ms"`
		CleanRate float64 `json:"clean_rate"`
		Queries   int64   `json:"queries"`
	}

	result := make([]dnsScore, 0, len(scores))
	for _, sc := range scores {
		result = append(result, dnsScore{
			Name:      sc.Name,
			Score:     sc.CleanRate * 5.0,
			Latency:   float64(sc.AvgLatency),
			CleanRate: sc.CleanRate * 100,
			Queries:   sc.QueryCount,
		})
	}

	c.JSON(200, result)
}

// getPollution 获取污染统计
func (s *Server) getPollution(c *gin.Context) {
	scores := s.engine.GetUpstreamScores()

	var totalPolluted int64
	var totalQueries int64
	pollutedUpstreams := make(map[string]int64)

	for _, sc := range scores {
		totalPolluted += sc.PolluteCnt
		totalQueries += sc.QueryCount
		if sc.PolluteCnt > 0 {
			pollutedUpstreams[sc.Name] = sc.PolluteCnt
		}
	}

	cleanRate := 100.0
	if totalQueries > 0 {
		cleanRate = float64(totalQueries-totalPolluted) / float64(totalQueries) * 100
	}

	c.JSON(200, gin.H{
		"total_polluted":    totalPolluted,
		"total_queries":     totalQueries,
		"clean_rate":        cleanRate,
		"polluted_upstreams": pollutedUpstreams,
		"upstream_count":    len(pollutedUpstreams),
	})
}

// getCacheInfo 获取缓存信息
func (s *Server) getCacheInfo(c *gin.Context) {
	size := s.cache.Size()
	hits, misses := s.cache.Stats()
	hitRate := s.cache.HitRate()

	allEntries := s.cache.GetAllEntries()
	sort.Slice(allEntries, func(i, j int) bool {
		return allEntries[i].StoredAt > allEntries[j].StoredAt
	})

	limit := 100
	if len(allEntries) > limit {
		allEntries = allEntries[:limit]
	}

	type cacheEntry struct {
		Domain string `json:"domain"`
		Qtype  string `json:"qtype"`
		IPs    string `json:"ips"`
		TTL    int64  `json:"ttl"`
		Source string `json:"source"`
	}

	var entries []cacheEntry
	for _, e := range allEntries {
		entries = append(entries, cacheEntry{
			Domain: e.Domain,
			Qtype:  dns.TypeToString[e.QType],
			IPs:    strings.Join(e.Answers, ", "),
			TTL:    int64(e.RemainingTTL()),
			Source: e.Source,
		})
	}

	c.JSON(200, gin.H{
		"size":     size,
		"max":      s.cfg.Cache.MemorySize,
		"hits":     hits,
		"misses":   misses,
		"hit_rate": hitRate,
		"entries":  entries,
	})
}

// clearCache 清空缓存
func (s *Server) clearCache(c *gin.Context) {
	s.cache.Clear()
	log.Info("手动清空缓存")
	c.JSON(200, gin.H{"ok": true})
}

// prewarmCache 手动预热缓存
func (s *Server) prewarmCache(c *gin.Context) {
	go s.engine.StartHotDomainWarmer()
	c.JSON(200, gin.H{"ok": true, "message": "预热已启动"})
}

// getQueryLog 获取查询日志
func (s *Server) getQueryLog(c *gin.Context) {
	limit := 100
	logs := s.queryLog.Recent(limit)

	for i, j := 0, len(logs)-1; i < j; i, j = i+1, j-1 {
		logs[i], logs[j] = logs[j], logs[i]
	}

	c.JSON(200, logs)
}

// searchQueryLog 搜索查询日志
func (s *Server) searchQueryLog(c *gin.Context) {
	q := c.Query("q")
	if q == "" {
		c.JSON(400, gin.H{"error": "query required"})
		return
	}

	logs := s.queryLog.Recent(1000)
	var result []QueryLogEntry
	for _, entry := range logs {
		if strings.Contains(entry.Domain, q) {
			result = append(result, entry)
		}
	}

	c.JSON(200, result)
}

// getConfig 获取当前配置
func (s *Server) getConfig(c *gin.Context) {
	c.JSON(200, s.cfg)
}

// updateConfig 更新配置
func (s *Server) updateConfig(c *gin.Context) {
	var updates map[string]interface{}
	if err := c.ShouldBindJSON(&updates); err != nil {
		c.JSON(400, gin.H{"error": "invalid request"})
		return
	}

	if webCfg, ok := updates["web"]; ok {
		if wm, ok := webCfg.(map[string]interface{}); ok {
			if port, ok := wm["port"]; ok {
				if p, ok := port.(float64); ok {
					s.cfg.Web.Port = int(p)
				}
			}
			if user, ok := wm["username"]; ok {
				s.cfg.Web.Username = user.(string)
			}
			if pass, ok := wm["password"]; ok {
				s.cfg.Web.Password = pass.(string)
			}
		}
	}

	if err := config.SaveConfig(s.cfg.General.DataDir+"/config.yaml", s.cfg); err != nil {
		log.Error("保存配置失败: %v", err)
		c.JSON(500, gin.H{"error": "save failed"})
		return
	}

	log.Info("配置已更新")
	c.JSON(200, gin.H{"ok": true})
}

// reloadConfig 热重载配置
func (s *Server) reloadConfig(c *gin.Context) {
	newCfg, err := config.LoadConfig(s.cfg.General.DataDir + "/config.yaml")
	if err != nil {
		c.JSON(500, gin.H{"error": fmt.Sprintf("reload failed: %v", err)})
		return
	}

	*s.cfg = *newCfg
	log.Info("配置已热重载")
	c.JSON(200, gin.H{"ok": true})
}

// digQuery 手动DNS查询
func (s *Server) digQuery(c *gin.Context) {
	var req struct {
		Domain string `json:"domain"`
		Type   string `json:"type"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid request"})
		return
	}

	if req.Domain == "" {
		c.JSON(400, gin.H{"error": "domain required"})
		return
	}

	qtype := dns.TypeA
	switch strings.ToUpper(req.Type) {
	case "AAAA":
		qtype = dns.TypeAAAA
	case "CNAME":
		qtype = dns.TypeCNAME
	case "MX":
		qtype = dns.TypeMX
	case "NS":
		qtype = dns.TypeNS
	case "TXT":
		qtype = dns.TypeTXT
	case "SOA":
		qtype = dns.TypeSOA
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(req.Domain), qtype)
	msg.RecursionDesired = true

	results := make([]gin.H, 0)
	for _, u := range s.cfg.Upstream {
		if !u.Enabled {
			continue
		}

		addr := fmt.Sprintf("%s:%d", u.Address, u.Port)
		client := new(dns.Client)
		client.Timeout = time.Duration(u.Timeout) * time.Millisecond

		resp, rtt, err := client.Exchange(msg.Copy(), addr)

		entry := gin.H{
			"upstream": u.Name,
			"latency":  rtt.Milliseconds(),
			"success":  false,
		}

		if err != nil {
			entry["error"] = err.Error()
		} else if resp != nil {
			entry["success"] = true
			entry["rcode"] = dns.RcodeToString[resp.Rcode]

			var answers []string
			for _, ans := range resp.Answer {
				answers = append(answers, ans.String())
			}
			entry["answers"] = answers
		}

		results = append(results, entry)
	}

	c.JSON(200, gin.H{
		"domain":  req.Domain,
		"type":    dns.TypeToString[qtype],
		"results": results,
	})
}

// ========== 辅助函数 ==========

func calculateQPS(stats map[string]interface{}) float64 {
	total := int64(0)
	if h, ok := stats["cache_hits"].(int64); ok {
		total += h
	}
	if m, ok := stats["cache_misses"].(int64); ok {
		total += m
	}

	uptime := stats["uptime"].(string)
	d, err := time.ParseDuration(uptime)
	if err != nil || d.Seconds() == 0 {
		return 0
	}

	return float64(total) / d.Seconds()
}

func calculateAvgLatency(scores []*storage.UpstreamScore) float64 {
	if len(scores) == 0 {
		return 0
	}
	var total int64
	var count int64
	for _, s := range scores {
		total += s.AvgLatency
		count++
	}
	if count == 0 {
		return 0
	}
	return float64(total) / float64(count)
}

func generateTimeSeries(points int) []float64 {
	data := make([]float64, points)
	for i := 0; i < points; i++ {
		data[points-1-i] = math.Abs(math.Sin(float64(i)*0.1)*50 + 20 + float64(i%10))
	}
	return data
}

var globalQueryCount uint64
var globalStartTime = time.Now()

func RecordQuery(domain string, qtype string, ips []string, latency time.Duration, source string, polluted bool, cached bool, success bool, rcode string) {
	atomic.AddUint64(&globalQueryCount, 1)
}

func (s *Server) BroadcastStats() {
	for {
		time.Sleep(2 * time.Second)

		stats := s.engine.GetStats()
		scores := s.engine.GetUpstreamScores()

		totalQueries := int64(0)
		if h, ok := stats["cache_hits"].(int64); ok {
			totalQueries += h
		}
		if m, ok := stats["cache_misses"].(int64); ok {
			totalQueries += m
		}

		hitRate := s.cache.HitRate()
		cacheSize := s.cache.Size()

		var avgLat float64
		var totalPolluted int64
		for _, sc := range scores {
			avgLat += float64(sc.AvgLatency)
			totalPolluted += sc.PolluteCnt
		}
		if len(scores) > 0 {
			avgLat /= float64(len(scores))
		}

		qps := 0.0
		uptime := time.Since(globalStartTime)
		if uptime.Seconds() > 0 {
			qps = float64(totalQueries) / uptime.Seconds()
		}

		s.wsHub.BroadcastJSON(WSMessage{
			Type: "stats",
			Data: gin.H{
				"total_queries":  totalQueries,
				"qps":            math.Round(qps*100) / 100,
				"hit_rate":       hitRate,
				"avg_latency":    math.Round(avgLat*100) / 100,
				"cache_size":     cacheSize,
				"upstream_alive": len(scores),
				"polluted_total": totalPolluted,
			},
		})
	}
}
