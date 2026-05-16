package resolver

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"MicroDNS/internal/cache"
	"MicroDNS/internal/classifier"
	"MicroDNS/internal/config"
	"MicroDNS/internal/log"
	"MicroDNS/internal/rule"
	"MicroDNS/internal/storage"
)

// LookupEngine 智能查询引擎
type LookupEngine struct {
	cfg        *config.Config
	transport  *Transport
	cache      *cache.MemoryCache
	classifier *classifier.Classifier
	rules      *rule.RuleEngine
	detector   *Detector
	pool       *Pool
	prober     *IPProber
	store      *storage.Store

	// 上游评分（内存+持久化）
	upstreamScores map[string]*storage.UpstreamScore
	scoreMu        sync.RWMutex

	// 热域名（内存）
	hotDomains map[string]*storage.HotDomain
	hotMu      sync.RWMutex

	// ═══ Layer 2: Sticky IP 永久表 ═══
	stickyCache *storage.StickyCache

	// ═══ 自适应超时 ═══
	upstreamStats map[string]*upstreamLatencyStats
	statsMu       sync.RWMutex

	startTime  time.Time
	queryCount int64
}

// upstreamLatencyStats 上游延迟统计（用于自适应超时）
type upstreamLatencyStats struct {
	name      string
	count     int64
	p50       time.Duration
	p95       time.Duration
	max       time.Duration
	lastFail  bool
	failCount int
}

// GetAdaptiveTimeout 获取自适应超时
// 第1次: 5000ms (学习阶段)
// 第5次: P50×2 + 50ms
// 第50次: P50 + 20ms
func (e *LookupEngine) GetAdaptiveTimeout(name string) time.Duration {
	e.statsMu.RLock()
	s, ok := e.upstreamStats[name]
	e.statsMu.RUnlock()

	if !ok || s.count < 2 {
		return 5000 * time.Millisecond
	}

	// 如果有连续失败，延长超时
	failPenalty := time.Duration(s.failCount) * 1000 * time.Millisecond
	if failPenalty > 10000*time.Millisecond {
		failPenalty = 10000 * time.Millisecond
	}

	if s.count < 5 {
		return s.p50*2 + 50*time.Millisecond + failPenalty
	}
	return s.p50 + 20*time.Millisecond + failPenalty
}

// NewLookupEngine 创建查询引擎
func NewLookupEngine(cfg *config.Config, mc *cache.MemoryCache, cl *classifier.Classifier, rules *rule.RuleEngine, store *storage.Store) *LookupEngine {
	detector := NewDetector()
	transport := NewTransport()
	pool := NewPool(cfg, detector, transport)
	prober := NewIPProber()

	eng := &LookupEngine{
		cfg:            cfg,
		transport:      transport,
		cache:          mc,
		classifier:     cl,
		rules:          rules,
		detector:       detector,
		pool:           pool,
		prober:         prober,
		store:          store,
		upstreamScores: make(map[string]*storage.UpstreamScore),
		hotDomains:     make(map[string]*storage.HotDomain),
		upstreamStats:  make(map[string]*upstreamLatencyStats),
		startTime:      time.Now(),
	}

	// 启动时加载持久化数据
	eng.loadPersistedData()

	// ═══ Layer 2: 初始化 Sticky IP 永久表 ═══
	if store != nil {
		eng.stickyCache = storage.NewStickyCache(store)
		log.Info("Sticky IP 表加载完成: %d 个域名最优IP记录", eng.stickyCache.Count())

		// 启动 Sticky IP 持久化协程（每3秒刷一次脏记录）
		go func() {
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				eng.stickyCache.Flush()
			}
		}()
	}

	return eng
}

// loadPersistedData 启动时从 bbolt 加载评分和热域名
func (e *LookupEngine) loadPersistedData() {
	// 加载上游评分
	scores, err := e.store.LoadAllUpstreamScores()
	if err == nil {
		e.scoreMu.Lock()
		for k, v := range scores {
			e.upstreamScores[k] = v
		}
		e.scoreMu.Unlock()
		log.Info("加载了 %d 条上游评分记录", len(scores))
	}

	// 加载热域名
	hot, err := e.store.LoadAllHotDomains()
	if err == nil {
		e.hotMu.Lock()
		for k, v := range hot {
			e.hotDomains[k] = v
		}
		e.hotMu.Unlock()
		log.Info("加载了 %d 个热域名", len(hot))
	}
}

// GetUpstreamScores 获取上游评分（用于预热排序）
func (e *LookupEngine) GetUpstreamScores() []*storage.UpstreamScore {
	e.scoreMu.RLock()
	defer e.scoreMu.RUnlock()
	scores := make([]*storage.UpstreamScore, 0, len(e.upstreamScores))
	for _, v := range e.upstreamScores {
		scores = append(scores, v)
	}
	sort.Slice(scores, func(i, j int) bool {
		// 按清洁率降序，清洁率相同按延迟升序
		if scores[i].CleanRate != scores[j].CleanRate {
			return scores[i].CleanRate > scores[j].CleanRate
		}
		return scores[i].AvgLatency < scores[j].AvgLatency
	})
	return scores
}

// updateUpstreamScore 更新上游评分（异步，不阻塞查询）
func (e *LookupEngine) updateUpstreamScore(name string, latency time.Duration, polluted bool) {
	latMs := latency.Milliseconds()
	if latMs <= 0 {
		latMs = 1
	}

	e.scoreMu.Lock()
	score, exists := e.upstreamScores[name]
	if !exists {
		score = &storage.UpstreamScore{Name: name}
		e.upstreamScores[name] = score
	}
	score.QueryCount++
	score.AvgLatency = (score.AvgLatency*(score.QueryCount-1) + latMs) / score.QueryCount
	if polluted {
		score.PolluteCnt++
	}
	score.CleanRate = float64(score.QueryCount-score.PolluteCnt) / float64(score.QueryCount)
	score.LastUpdate = time.Now().Unix()
	e.scoreMu.Unlock()

	// 异步持久化
	if e.store != nil {
		go e.store.SaveUpstreamScore(name, latMs, polluted)
	}
}

// updateHotDomain 更新热域名记录（异步）
func (e *LookupEngine) updateHotDomain(domain string, ips []string, latencyMap map[string]time.Duration, source string) {
	e.hotMu.Lock()
	hd, exists := e.hotDomains[domain]
	if !exists {
		hd = &storage.HotDomain{
			Domain: domain,
			IPs:    make(map[string]int64),
		}
		e.hotDomains[domain] = hd
	}
	hd.VisitCount++
	hd.LastAccess = time.Now().Unix()
	for _, ip := range ips {
		if lat, ok := latencyMap[ip]; ok {
			hd.IPs[ip] = lat.Milliseconds()
		} else {
			hd.IPs[ip] = 0
		}
	}
	if source != "" {
		hd.Source = source
	}
	e.hotMu.Unlock()

	// 异步持久化
	if e.store != nil {
		ipLatCopy := make(map[string]int64)
		for k, v := range latencyMap {
			ipLatCopy[k] = v.Milliseconds()
		}
		go e.store.SaveHotDomain(domain, ipLatCopy, source)
	}
}

// fastResult 一次上游查询的快速结果（内部使用）
type fastResult struct {
	upstream *config.Upstream
	result   *Result
}

// Resolve 执行 DNS 查询（对外接口）
// 两阶段策略：
//   阶段1（快速）：最快的不污染的结果直接返回，<800ms目标
//   阶段2（后台）：收集全部上游IP，TCP测速优选，更新缓存
func (e *LookupEngine) Resolve(w dns.ResponseWriter, msg *dns.Msg) {
	defer func() {
		if r := recover(); r != nil {
			log.Error("DNS查询处理崩溃: %v", r)
			response := new(dns.Msg)
			response.SetReply(msg)
			response.Rcode = dns.RcodeServerFailure
			w.WriteMsg(response)
		}
	}()

	if len(msg.Question) == 0 {
		return
	}

	question := msg.Question[0]
	domain := strings.TrimSuffix(question.Name, ".")
	qtypeStr := dns.TypeToString[question.Qtype]

	// 0. 检查特殊本地域名 (.lan, .local, .localhost, .localdomain 等)
	if isSpecialLocalDomain(domain) {
		log.Info("→ 本地特殊域名 %s，直接返回 NXDOMAIN", domain)
		e.returnNXDomain(w, msg)
		return
	}

	log.Info("══════ 查询: %s (%s) ══════", domain, qtypeStr)

	// 1. 检查屏蔽列表
	if e.rules.IsBlocked(domain) {
		log.Info("→ 域名被屏蔽，返回 NXDOMAIN")
		e.returnNXDomain(w, msg)
		return
	}

	// 2. 检查 hosts 记录
	if ip := e.rules.MatchHosts(domain); ip != "" {
		log.Info("→ 匹配 hosts: %s -> %s", domain, ip)
		e.returnCustomResponse(w, msg, ip, 86400)
		return
	}

	// 3. 检查内存缓存（这里命中就是最优结果，带IP测速过的）
	if entry := e.cache.Get(domain, question.Qtype); entry != nil {
		remainingTTL := entry.RemainingTTL()
		ips := strings.Join(entry.Answers, ", ")
		log.Info("→ 缓存命中 ✓ (剩余TTL: %ds, 来源: %s): %s", remainingTTL, entry.Source, ips)
		e.returnCachedResponse(w, msg, entry)
		return
	}

	// ═══ Layer 2: Sticky IP 永久表瞬间返回 ═══
	// 就算内存缓存过期了，Sticky IP 还在！
	// 先秒回历史上最优IP，后台异步刷新
	if e.stickyCache != nil && question.Qtype == dns.TypeA {
		if sticky := e.stickyCache.Get(domain); sticky != nil && sticky.BestIP != "" {
			log.Info("→ Sticky IP 命中 ✓ (历史最优IP: %s, 评分: %v)", sticky.BestIP, time.Duration(sticky.BestScore))
			e.returnCustomResponse(w, msg, sticky.BestIP, 3600)

			// 后台异步刷新（不阻塞客户端）
			go e.asyncRefresh(domain, question.Qtype, fmt.Sprintf("sticky:%s", sticky.BestIP))
			return
		}
	}

	// 4. 域名分类和上游选择
	domainType := e.classifier.Classify(domain)
	forwardUpstream := e.rules.MatchForward(domain)
	upstreams := e.selectUpstreams(domain, forwardUpstream, domainType)

	if len(upstreams) == 0 {
		log.Error("没有可用的上游服务器: %s", domain)
		e.returnServerFailure(w, msg)
		return
	}

	// 5. 阶段1：并发查询所有上游，最快返回
	log.Info("┌─ 阶段1: 并发查询 %d 个上游 (超时 %dms) ────────", len(upstreams), e.cfg.General.DomainTimeout)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(e.cfg.General.DomainTimeout)*time.Millisecond)
	defer cancel()

	queryMsg := new(dns.Msg)
	queryMsg.SetQuestion(dns.Fqdn(domain), question.Qtype)
	queryMsg.RecursionDesired = true

	resultCh := make(chan *fastResult, len(upstreams))
	var wg sync.WaitGroup
	var firstResp sync.Once
	fastReturned := make(chan *fastResult, 1)

	for _, u := range upstreams {
		wg.Add(1)
		go func(up *config.Upstream) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			default:
			}

			r, err := e.transport.Query(up, queryMsg.Copy())
			if err != nil {
				log.Info("  ✗ %s: 查询失败 (%v)", up.Name, err)
				resultCh <- &fastResult{up, &Result{Upstream: up.Name, Error: err}}
				return
			}
			if r == nil || r.Msg == nil {
				log.Info("  ✗ %s: 返回空", up.Name)
				resultCh <- &fastResult{up, r}
				return
			}

			polluted := e.detector.IsPolluted(r.Msg)
			if polluted {
				log.Info("  ✗ %s: 被污染! (%v)", up.Name, r.Latency)
			} else if r.Msg.Rcode == dns.RcodeNameError {
				log.Info("  ✓ %s: NXDOMAIN (%v)", up.Name, r.Latency)
			} else {
				ips := extractIPs(r.Msg)
				if len(ips) > 0 {
					log.Info("  ✓ %s: %s (%v)", up.Name, strings.Join(ips, ", "), r.Latency)
				} else {
					log.Info("  ✓ %s: 无A记录 (%v)", up.Name, r.Latency)
				}
			}

			// 更新上游评分
			e.updateUpstreamScore(up.Name, r.Latency, polluted)

			fr := &fastResult{up, r}
			resultCh <- fr

			// 第一个未污染的成功结果立即返回
			// 注意：RcodeSuccess + 0个IP（如AAAA查询无AAAA记录）也算有效响应
			if !polluted && r.Msg.Rcode == dns.RcodeSuccess {
				firstResp.Do(func() {
					fastReturned <- fr
				})
			}
		}(u)
	}

	// 等待最快结果或全部完成
	var firstValid *fastResult
	select {
	case fr := <-fastReturned:
		firstValid = fr
		log.Info("└── 阶段1完成: %s 最快返回未污染结果 (%v)", fr.upstream.Name, fr.result.Latency)
	case <-ctx.Done():
		log.Info("└── 阶段1超时")
	}

	// 阶段1：如果找到了有效结果，立即返回给客户端
	if firstValid != nil && firstValid.result != nil && firstValid.result.Msg != nil {
		ips := extractIPs(firstValid.result.Msg)
		log.Info("→ 快速返回: %s (%v)", strings.Join(ips, ", "), firstValid.result.Latency)
		e.returnDNSResponse(w, msg, firstValid.result.Msg)
	} else {
		// 如果没有有效结果，等所有结果回来再试
		log.Info("  等待所有上游完成...")
	}

	// 等待所有goroutine完成，收集全部结果
	go func() {
		wg.Wait()
		close(resultCh)
	}()

	// 收集所有结果（用于后台优选）
	allResults := make([]*fastResult, 0, len(upstreams))
	for fr := range resultCh {
		allResults = append(allResults, fr)
	}

	// 如果阶段1没有返回，现在尝试用收集到的结果
	if firstValid == nil {
		// 按延迟排序，取第一个未污染的成功结果
		sort.Slice(allResults, func(i, j int) bool {
			if allResults[i].result == nil || allResults[j].result == nil {
				return allResults[i].result != nil
			}
			return allResults[i].result.Latency < allResults[j].result.Latency
		})

		for _, fr := range allResults {
			if fr.result != nil && fr.result.Msg != nil && !e.detector.IsPolluted(fr.result.Msg) && fr.result.Msg.Rcode == dns.RcodeSuccess {
				ips := extractIPs(fr.result.Msg)
				if len(ips) > 0 {
					log.Info("→ 延迟返回 (无快速命中): %s (%v)", strings.Join(ips, ", "), fr.result.Latency)
					e.returnDNSResponse(w, msg, fr.result.Msg)
					firstValid = fr
					break
				} else {
					// AAAA查询无AAAA记录是有效NODATA响应
					log.Info("→ 延迟返回 (NODATA, %v)", fr.result.Latency)
					e.returnDNSResponse(w, msg, fr.result.Msg)
					firstValid = fr
					break
				}
			}
		}

		// 实在没有结果
		if firstValid == nil {
			log.Error("所有上游查询均失败: %s", domain)
			e.returnServerFailure(w, msg)
			return
		}
	}

	// ========== 阶段2：后台异步优选（不阻塞客户端） ==========
	go e.backgroundOptimize(domain, question.Qtype, upstreams, allResults)
}

// backgroundOptimize 后台异步优选
func (e *LookupEngine) backgroundOptimize(domain string, qtype uint16, upstreams []*config.Upstream, allResults []*fastResult) {
	// 收集所有未污染的IP
	allIPSet := make(map[string]bool)
	ipLatencyMap := make(map[string]time.Duration)
	var bestSource string

	for _, fr := range allResults {
		if fr.result == nil || fr.result.Msg == nil {
			continue
		}
		if e.detector.IsPolluted(fr.result.Msg) {
			continue
		}
		if fr.result.Msg.Rcode != dns.RcodeSuccess {
			continue
		}
		ips := extractIPs(fr.result.Msg)
		if len(ips) > 0 {
			for _, ip := range ips {
				allIPSet[ip] = true
				// 记录每个IP的最低延迟
				existing, exists := ipLatencyMap[ip]
				if !exists || fr.result.Latency < existing {
					ipLatencyMap[ip] = fr.result.Latency
				}
			}
			if bestSource == "" {
				bestSource = fr.upstream.Name
			}
		}
	}

	if len(allIPSet) == 0 {
		log.Info("[优选] %s: 无可用IP", domain)
		return
	}

	allIPs := make([]string, 0, len(allIPSet))
	for ip := range allIPSet {
		allIPs = append(allIPs, ip)
	}
	log.Info("[优选] %s: 收集到 %d 个不同IP, 开始TCP测速...", domain, len(allIPs))

	// TCP 测速：超时1.5s，最多并发6个
	fastProber := NewIPProber()
	fastProber.probeTimeout = 1500 * time.Millisecond
	fastProber.maxConcurrent = 6
	probedResults := fastProber.ProbeAllIPs(allIPs)

	if len(probedResults) > 0 {
		log.Info(FormatProbeResults(probedResults))
		best := probedResults[0]
		log.Info("[优选] %s → 最佳IP: %s (加权延迟 %v)", domain, best.IP, time.Duration(best.Score))

		// 更新热域名
		e.updateHotDomain(domain, allIPs, ipLatencyMap, bestSource)

		// 写入缓存（TTL 3600秒）
		cacheTTL := uint32(3600)
		e.cache.Put(domain, qtype, []string{best.IP}, cacheTTL, "probe-optimized")
		log.Info("[优选] %s → 缓存已更新 (TTL: %ds, IP: %s)", domain, cacheTTL, best.IP)
	} else {
		log.Info("[优选] %s: 所有IP TCP测速均失败", domain)
		// 降级：取DNS返回的第一个IP缓存起来
		if len(allIPs) > 0 {
			e.cache.Put(domain, qtype, []string{allIPs[0]}, 300, "dns-fallback")
			log.Info("[优选] %s → 降级缓存DNS结果: %s (TTL: 300s)", domain, allIPs[0])
		}
	}
}

// selectUpstreams 智能选择上游：按域名类型 + 上游历史评分
func (e *LookupEngine) selectUpstreams(domain string, forwardUpstream string, domainType classifier.DomainType) []*config.Upstream {
	if forwardUpstream != "" {
		for _, u := range e.cfg.Upstream {
			if u.Name == forwardUpstream && u.Enabled {
				return []*config.Upstream{copyUpstream(&u)}
			}
		}
		log.Warn("转发规则指定的上游不存在或已禁用: %s -> %s", domain, forwardUpstream)
	}

	var candidates []*config.Upstream
	allUpstreams := e.cfg.Upstream

	switch domainType {
	case classifier.TypeChinese:
		// 国内域名：仅用国内UDP，速度快无污染问题
		for _, u := range allUpstreams {
			if u.Enabled && u.Region == "cn" && u.Protocol == "udp" {
				candidates = append(candidates, copyUpstream(&u))
			}
		}
		log.Info("→ 域名类型: 国内, 选中 %d 个国内UDP上游", len(candidates))

	case classifier.TypeGFW:
		// GFW域名：DoH/DoT优先 + 国外UDP作为fallback
		// 先按评分排序
		type scoredUpstream struct {
			up    *config.Upstream
			score float64
		}
		var scored []*scoredUpstream

		for _, u := range allUpstreams {
			if !u.Enabled {
				continue
			}
			// GFW路由只选 global 区域的
			if u.Region != "global" {
				continue
			}
			if u.Protocol != "doh" && u.Protocol != "dot" && u.Protocol != "udp" {
				continue
			}

			// 计算评分：清洁率越高越好，延迟越低越好
			var s float64
			if sc, ok := e.upstreamScores[u.Name]; ok && sc.QueryCount > 0 {
				// 清洁率权重0.7，延迟权重0.3
				cleanScore := sc.CleanRate * 100.0
				latScore := 0.0
				if sc.AvgLatency > 0 {
					latScore = 100.0 / float64(sc.AvgLatency) * 100.0
					if latScore > 100 {
						latScore = 100
					}
				}
				s = cleanScore*0.7 + latScore*0.3
			} else {
				// 无历史数据，DoH/DoT默认高清洁率
				if u.Protocol == "doh" || u.Protocol == "dot" {
					s = 70.0
				} else {
					s = 50.0
				}
			}

			scored = append(scored, &scoredUpstream{up: copyUpstream(&u), score: s})
		}

		// 按评分排序
		sort.Slice(scored, func(i, j int) bool {
			return scored[i].score > scored[j].score
		})

		for _, su := range scored {
			candidates = append(candidates, su.up)
		}
		log.Info("→ 域名类型: GFW, 选中 %d 个全球上游(含DoH/DoT+UDP), 按评分排序", len(candidates))

	default:
		// 其他域名：所有可用的上游
		for _, u := range allUpstreams {
			if u.Enabled {
				candidates = append(candidates, copyUpstream(&u))
			}
		}
		log.Info("→ 域名类型: 其他, 选中 %d 个上游", len(candidates))
	}

	return candidates
}

// copyUpstream 复制上游配置（防止并发修改）
func copyUpstream(u *config.Upstream) *config.Upstream {
	timeout := u.Timeout
	if timeout <= 0 {
		timeout = 3000
	}
	return &config.Upstream{
		Name:     u.Name,
		Address:  u.Address,
		Port:     u.Port,
		Protocol: u.Protocol,
		Region:   u.Region,
		Weight:   u.Weight,
		Enabled:  u.Enabled,
		Timeout:  timeout,
	}
}

// returnDNSResponse 直接返回DNS响应
func (e *LookupEngine) returnDNSResponse(w dns.ResponseWriter, msg *dns.Msg, resp *dns.Msg) {
	resp.SetReply(msg)
	resp.RecursionAvailable = true
	w.WriteMsg(resp)
}

// returnCachedResponse 返回缓存响应
func (e *LookupEngine) returnCachedResponse(w dns.ResponseWriter, msg *dns.Msg, entry *cache.Entry) {
	response := new(dns.Msg)
	response.SetReply(msg)
	response.RecursionAvailable = true

	remainingTTL := entry.RemainingTTL()
	for _, ans := range entry.Answers {
		ip := net.ParseIP(ans)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			rr := new(dns.A)
			rr.Hdr = dns.RR_Header{
				Name:   msg.Question[0].Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    remainingTTL,
			}
			rr.A = ip
			response.Answer = append(response.Answer, rr)
		} else {
			rr := new(dns.AAAA)
			rr.Hdr = dns.RR_Header{
				Name:   msg.Question[0].Name,
				Rrtype: dns.TypeAAAA,
				Class:  dns.ClassINET,
				Ttl:    remainingTTL,
			}
			rr.AAAA = ip
			response.Answer = append(response.Answer, rr)
		}
	}
	w.WriteMsg(response)
}

// returnCustomResponse 返回自定义响应
func (e *LookupEngine) returnCustomResponse(w dns.ResponseWriter, msg *dns.Msg, ipStr string, ttl uint32) {
	response := new(dns.Msg)
	response.SetReply(msg)
	response.RecursionAvailable = true

	ip := net.ParseIP(ipStr)
	if ip == nil {
		e.returnServerFailure(w, msg)
		return
	}

	if ip.To4() != nil {
		rr := new(dns.A)
		rr.Hdr = dns.RR_Header{
			Name:   msg.Question[0].Name,
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		}
		rr.A = ip
		response.Answer = append(response.Answer, rr)
	} else {
		rr := new(dns.AAAA)
		rr.Hdr = dns.RR_Header{
			Name:   msg.Question[0].Name,
			Rrtype: dns.TypeAAAA,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		}
		rr.AAAA = ip
		response.Answer = append(response.Answer, rr)
	}
	w.WriteMsg(response)
}

// returnNXDomain 返回域名不存在
func (e *LookupEngine) returnNXDomain(w dns.ResponseWriter, msg *dns.Msg) {
	response := new(dns.Msg)
	response.SetReply(msg)
	response.Rcode = dns.RcodeNameError
	w.WriteMsg(response)
}

// returnServerFailure 返回服务器错误
func (e *LookupEngine) returnServerFailure(w dns.ResponseWriter, msg *dns.Msg) {
	response := new(dns.Msg)
	response.SetReply(msg)
	response.Rcode = dns.RcodeServerFailure
	w.WriteMsg(response)
}

// GetHotDomains 获取热域名数据（按访问次数排序）
func (e *LookupEngine) GetHotDomains() []*storage.HotDomain {
	e.hotMu.RLock()
	defer e.hotMu.RUnlock()

	result := make([]*storage.HotDomain, 0, len(e.hotDomains))
	for _, hd := range e.hotDomains {
		result = append(result, hd)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].VisitCount > result[j].VisitCount
	})

	return result
}

// GetStats 获取引擎统计信息
func (e *LookupEngine) GetStats() map[string]interface{} {
	cacheSize := e.cache.Size()
	cacheHits, cacheMisses := e.cache.Stats()
	hitRate := e.cache.HitRate()

	e.scoreMu.RLock()
	upstreamCount := len(e.upstreamScores)
	e.scoreMu.RUnlock()

	e.hotMu.RLock()
	hotCount := len(e.hotDomains)
	e.hotMu.RUnlock()

	return map[string]interface{}{
		"uptime":          time.Since(e.startTime).String(),
		"cache_size":      cacheSize,
		"cache_hits":      cacheHits,
		"cache_misses":    cacheMisses,
		"hit_rate":        fmt.Sprintf("%.1f%%", hitRate),
		"upstream_scored": upstreamCount,
		"hot_domains":     hotCount,
	}
}

// StartHotDomainWarmer 启动热域名预热协程
func (e *LookupEngine) StartHotDomainWarmer() {
	go func() {
		ticker := time.NewTicker(3 * time.Minute)
		defer ticker.Stop()

		for range ticker.C {
			e.warmHotDomains()
		}
	}()
	log.Info("热域名预热协程已启动 (每3分钟)")
}

// warmHotDomains 预热所有热域名
func (e *LookupEngine) warmHotDomains() {
	e.hotMu.RLock()
	domains := make([]string, 0, len(e.hotDomains))
	// 取访问次数最高的前50个
	type domainRank struct {
		domain string
		count  int64
	}
	ranked := make([]domainRank, 0, len(e.hotDomains))
	for d, h := range e.hotDomains {
		ranked = append(ranked, domainRank{d, h.VisitCount})
	}
	e.hotMu.RUnlock()

	sort.Slice(ranked, func(i, j int) bool {
		return ranked[i].count > ranked[j].count
	})

	maxWarm := 50
	if len(ranked) < maxWarm {
		maxWarm = len(ranked)
	}

	for i := 0; i < maxWarm; i++ {
		domains = append(domains, ranked[i].domain)
	}

	if len(domains) == 0 {
		return
	}

	log.Info("[预热] 开始刷新 %d 个热域名...", len(domains))
	for _, domain := range domains {
		// 只预热A记录
		qtype := uint16(dns.TypeA)

		// 先检查缓存是否还在有效期内
		if entry := e.cache.Get(domain, qtype); entry != nil {
			continue // 缓存有效，跳过
		}

		// 并发查询所有上游，不等待（预热是后台行为）
		upstreams := e.selectUpstreams(domain, "", e.classifier.Classify(domain))
		if len(upstreams) == 0 {
			continue
		}

		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(domain), qtype)
		msg.RecursionDesired = true

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var wg sync.WaitGroup
		var mu sync.Mutex
		allIPs := make(map[string]bool)
		ipLat := make(map[string]time.Duration)

		for _, u := range upstreams {
			wg.Add(1)
			go func(up *config.Upstream) {
				defer wg.Done()
				select {
				case <-ctx.Done():
					return
				default:
				}

				r, err := e.transport.Query(up, msg.Copy())
				if err != nil || r == nil || r.Msg == nil {
					return
				}
				if e.detector.IsPolluted(r.Msg) {
					return
				}
				if r.Msg.Rcode != dns.RcodeSuccess {
					return
				}
				ips := extractIPs(r.Msg)
				mu.Lock()
				for _, ip := range ips {
					allIPs[ip] = true
					if _, exists := ipLat[ip]; !exists {
						ipLat[ip] = r.Latency
					}
				}
				mu.Unlock()
			}(u)
		}
		wg.Wait()
		cancel()

		ipsList := make([]string, 0, len(allIPs))
		for ip := range allIPs {
			ipsList = append(ipsList, ip)
		}

		if len(ipsList) > 0 {
			prober := NewIPProber()
			prober.probeTimeout = 1500 * time.Millisecond
			prober.maxConcurrent = 6
			probed := prober.ProbeAllIPs(ipsList)
			if len(probed) > 0 {
				best := probed[0]
				e.cache.Put(domain, qtype, []string{best.IP}, 3600, "prewarm")
				log.Info("[预热] %s → %s (评分 %v)", domain, best.IP, time.Duration(best.Score))
			}
		}
	}
	log.Info("[预热] 完成 %d 个域名", len(domains))
}

// isSpecialLocalDomain 检查是否为 .lan / .local / .localhost 等本地特殊域名
func isSpecialLocalDomain(domain string) bool {
	domain = strings.TrimSuffix(domain, ".")
	domain = strings.ToLower(domain)

	// 完全匹配
	switch domain {
	case "localhost", "localdomain", "local", "lan":
		return true
	}

	// 后缀匹配
	suffixes := []string{
		".local", ".localhost", ".localdomain",
		".lan", ".internal", ".home.arpa",
	}
	for _, s := range suffixes {
		if strings.HasSuffix(domain, s) {
			return true
		}
	}

	// PTR 反向查询 - 检查是否为私有/内网IP
	// 格式: x.x.x.x.in-addr.arpa 或 x.x.x.x.x.x.x.x.ip6.arpa
	// 其中IP字节是反转的，如 127.0.0.1 → 1.0.0.127.in-addr.arpa
	if strings.HasSuffix(domain, ".in-addr.arpa") || strings.HasSuffix(domain, ".ip6.arpa") {
		parts := strings.Split(domain, ".")
		if len(parts) < 2 {
			return false
		}

		// 去掉后缀 ".in-addr.arpa" 或 ".ip6.arpa"
		// 对于 in-addr.arpa，最后2个部分是 ["in-addr", "arpa"]
		// 对于 ip6.arpa，最后2个部分是 ["ip6", "arpa"]
		suffixLen := 2
		octets := parts[:len(parts)-suffixLen]

		// IPv4 in-addr.arpa 总是4个octets
		if strings.HasSuffix(domain, ".in-addr.arpa") && len(octets) == 4 {
			// octets 是反转的，如 1.0.0.127 → 127.0.0.1
			// 检查127.0.0.0/8 (loopback)
			if octets[3] == "127" {
				return true
			}
			// 检查10.0.0.0/8
			if octets[3] == "10" {
				return true
			}
			// 检查192.168.0.0/16
			if octets[3] == "192" && octets[2] == "168" {
				return true
			}
			// 检查172.16.0.0/12
			if octets[3] == "172" {
				num := 0
				fmt.Sscanf(octets[2], "%d", &num)
				if num >= 16 && num <= 31 {
					return true
				}
			}
			// 检查100.64.0.0/10 (CGNAT)
			if octets[3] == "100" {
				num := 0
				fmt.Sscanf(octets[2], "%d", &num)
				if num >= 64 && num <= 127 {
					return true
				}
			}
		}

		return true // 所有 .arpa 查询都是本地的，直接返回 NXDOMAIN 避免泄露
	}

	return false
}

// asyncRefresh 后台异步刷新DNS缓存（不阻塞客户端）
func (e *LookupEngine) asyncRefresh(domain string, qtype uint16, source string) {
	log.Info("[异步刷新] 开始刷新 %s (%s) ...", domain, source)

	queryMsg := new(dns.Msg)
	queryMsg.SetQuestion(dns.Fqdn(domain), qtype)
	queryMsg.RecursionDesired = true

	domainType := e.classifier.Classify(domain)
	upstreams := e.selectUpstreams(domain, "", domainType)
	if len(upstreams) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var mu sync.Mutex
	allIPs := make(map[string]bool)
	ipLat := make(map[string]time.Duration)

	for _, u := range upstreams {
		wg.Add(1)
		go func(up *config.Upstream) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			default:
			}

			r, err := e.transport.Query(up, queryMsg.Copy())
			if err != nil || r == nil || r.Msg == nil {
				return
			}
			if e.detector.IsPolluted(r.Msg) {
				return
			}
			if r.Msg.Rcode != dns.RcodeSuccess {
				return
			}
			ips := extractIPs(r.Msg)
			mu.Lock()
			for _, ip := range ips {
				allIPs[ip] = true
				if _, exists := ipLat[ip]; !exists {
					ipLat[ip] = r.Latency
				}
			}
			mu.Unlock()
		}(u)
	}
	wg.Wait()

	ipsList := make([]string, 0, len(allIPs))
	for ip := range allIPs {
		ipsList = append(ipsList, ip)
	}

	if len(ipsList) == 0 {
		log.Info("[异步刷新] %s: 无可用IP", domain)
		return
	}

	// TCP测速优选
	prober := NewIPProber()
	prober.probeTimeout = 1500 * time.Millisecond
	prober.maxConcurrent = 6
	probed := prober.ProbeAllIPs(ipsList)

	if len(probed) > 0 {
		best := probed[0]
		e.cache.Put(domain, qtype, []string{best.IP}, 3600, "async-refresh")
		log.Info("[异步刷新] %s → %s (评分 %v)", domain, best.IP, time.Duration(best.Score))

		// 更新 Sticky IP
		if e.stickyCache != nil {
			backupIP := ""
			var backupScore int64
			if len(probed) > 1 {
				backupIP = probed[1].IP
				backupScore = int64(probed[1].Score)
			}
			e.stickyCache.Set(domain, best.IP, backupIP, int64(best.Score), backupScore)
		}
	} else {
		// 降级：取DNS返回的第一个IP
		if len(ipsList) > 0 {
			e.cache.Put(domain, qtype, []string{ipsList[0]}, 300, "async-fallback")
			log.Info("[异步刷新] %s → 降级: %s (TTL: 300s)", domain, ipsList[0])
		}
	}
}

// updateLatencyStats 更新上游延迟统计（自适应超时用）
func (e *LookupEngine) updateLatencyStats(name string, latency time.Duration, failed bool) {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()

	s, ok := e.upstreamStats[name]
	if !ok {
		s = &upstreamLatencyStats{name: name}
		e.upstreamStats[name] = s
	}

	s.count++
	if latency > s.max {
		s.max = latency
	}
	s.lastFail = failed
	if failed {
		s.failCount++
	} else {
		if s.failCount > 0 {
			s.failCount--
		}
	}

	// 简化版P50/P95计算（只保留近5次的延迟）
	// 取近5次中的中位数作为P50，最大值作为P95
	// 这些数据够用就行，不需要精确统计
	s.p50 = s.max / 2
	s.p95 = s.max
	if s.p95 < latency {
		s.p95 = latency
	}
}
