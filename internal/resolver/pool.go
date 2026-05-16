package resolver

import (
	"sync"
	"time"

	"github.com/miekg/dns"

	"MicroDNS/internal/config"
	"MicroDNS/internal/log"
)

// Pool 上游DNS连接池管理 & 健康检查
type Pool struct {
	mu           sync.RWMutex
	cfg          *config.Config
	detector     *Detector
	transport    *Transport
	latencyMap   map[string]time.Duration // 上游名称 -> 延迟
	healthMap    map[string]bool          // 上游名称 -> 健康状态
	stopCh       chan struct{}
}

// NewPool 创建连接池
func NewPool(cfg *config.Config, detector *Detector, transport *Transport) *Pool {
	p := &Pool{
		cfg:        cfg,
		detector:   detector,
		transport:  transport,
		latencyMap: make(map[string]time.Duration),
		healthMap:  make(map[string]bool),
		stopCh:     make(chan struct{}),
	}

	// 启动健康检查
	go p.healthCheckLoop()

	return p
}

// healthCheckLoop 定期健康检查
func (p *Pool) healthCheckLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	// 立即执行一次健康检查
	p.checkAll()

	for {
		select {
		case <-ticker.C:
			p.checkAll()
		case <-p.stopCh:
			return
		}
	}
}

// checkAll 检查所有上游服务器
func (p *Pool) checkAll() {
	var wg sync.WaitGroup

	for _, upstream := range p.cfg.Upstream {
		if !upstream.Enabled {
			continue
		}
		wg.Add(1)
		go func(u config.Upstream) {
			defer wg.Done()
			p.checkOne(&u)
		}(upstream)
	}

	wg.Wait()
}

// checkOne 检查单个上游服务器
func (p *Pool) checkOne(upstream *config.Upstream) {
	// 创建一个查询测试域名
	msg := new(dns.Msg)
	msg.SetQuestion("health-check.local.", dns.TypeA)

	start := time.Now()
	result, err := p.transport.Query(upstream, msg)
	latency := time.Since(start)

	p.mu.Lock()
	defer p.mu.Unlock()

	if err != nil || result == nil || result.Msg == nil {
		p.healthMap[upstream.Name] = false
		log.Warn("健康检查失败: %s (延迟: %v)", upstream.Name, latency)
		return
	}

	// 检查是否被污染
	if p.detector.IsPolluted(result.Msg) {
		p.healthMap[upstream.Name] = false
		log.Warn("健康检查检测到污染: %s", upstream.Name)
		return
	}

	p.healthMap[upstream.Name] = true
	p.latencyMap[upstream.Name] = latency
	log.Debug("健康检查通过: %s (延迟: %v)", upstream.Name, latency)
}

// IsHealthy 检查上游是否健康
func (p *Pool) IsHealthy(name string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	healthy, ok := p.healthMap[name]
	if !ok {
		return true // 未知状态默认为健康
	}
	return healthy
}

// GetLatency 获取上游延迟
func (p *Pool) GetLatency(name string) time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	latency, ok := p.latencyMap[name]
	if !ok {
		return 0
	}
	return latency
}

// GetStats 获取池统计信息
func (p *Pool) GetStats() map[string]interface{} {
	p.mu.RLock()
	defer p.mu.RUnlock()

	upstreams := make([]map[string]interface{}, 0)
	for _, u := range p.cfg.Upstream {
		status := "unknown"
		healthy, ok := p.healthMap[u.Name]
		if ok {
			if healthy {
				status = "healthy"
			} else {
				status = "unhealthy"
			}
		}
		latency := p.latencyMap[u.Name]

		upstreams = append(upstreams, map[string]interface{}{
			"name":     u.Name,
			"address":  u.Address,
			"port":     u.Port,
			"protocol": u.Protocol,
			"region":   u.Region,
			"status":   status,
			"latency":  latency.String(),
		})
	}

	return map[string]interface{}{
		"upstreams": upstreams,
	}
}

// Stop 停止健康检查
func (p *Pool) Stop() {
	close(p.stopCh)
}
