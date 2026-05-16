package resolver

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"MicroDNS/internal/config"
)

// Transport 上游 DNS 传输层
type Transport struct {
	mu         sync.RWMutex
	client     *dns.Client
	dohClients map[string]*http.Client
	dotClients map[string]*dns.Client
}

// NewTransport 创建传输层
func NewTransport() *Transport {
	t := &Transport{
		client: &dns.Client{
			Net:          "udp",
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
			Timeout:      5 * time.Second,
		},
		dohClients: make(map[string]*http.Client),
		dotClients: make(map[string]*dns.Client),
	}
	return t
}

// Query 执行 DNS 查询
func (t *Transport) Query(upstream *config.Upstream, msg *dns.Msg) (*Result, error) {
	start := time.Now()

	var (
		resp *dns.Msg
		err  error
	)

	switch upstream.Protocol {
	case "udp":
		resp, err = t.queryUDP(upstream, msg)
	case "tcp":
		resp, err = t.queryTCP(upstream, msg)
	case "doh":
		resp, err = t.queryDoH(upstream, msg)
	case "dot":
		resp, err = t.queryDoT(upstream, msg)
	default:
		resp, err = t.queryUDP(upstream, msg)
	}

	latency := time.Since(start)

	result := &Result{
		Upstream: upstream.Name,
		Msg:      resp,
		Latency:  latency,
		Error:    err,
	}

	return result, nil
}

// queryUDP 通过 UDP 查询
func (t *Transport) queryUDP(upstream *config.Upstream, msg *dns.Msg) (*dns.Msg, error) {
	addr := fmt.Sprintf("%s:%d", upstream.Address, upstream.Port)

	c := &dns.Client{
		Net:          "udp",
		ReadTimeout:  time.Duration(upstream.Timeout) * time.Millisecond,
		WriteTimeout: time.Duration(upstream.Timeout) * time.Millisecond,
		Timeout:      time.Duration(upstream.Timeout) * time.Millisecond,
		UDPSize:      4096,
	}

	resp, _, err := c.Exchange(msg, addr)
	if err != nil {
		return nil, fmt.Errorf("UDP查询失败 %s: %w", addr, err)
	}
	return resp, nil
}

// queryTCP 通过 TCP 查询
func (t *Transport) queryTCP(upstream *config.Upstream, msg *dns.Msg) (*dns.Msg, error) {
	addr := fmt.Sprintf("%s:%d", upstream.Address, upstream.Port)

	c := &dns.Client{
		Net:          "tcp",
		ReadTimeout:  time.Duration(upstream.Timeout) * time.Millisecond,
		WriteTimeout: time.Duration(upstream.Timeout) * time.Millisecond,
		Timeout:      time.Duration(upstream.Timeout) * time.Millisecond,
	}

	resp, _, err := c.Exchange(msg, addr)
	if err != nil {
		return nil, fmt.Errorf("TCP查询失败 %s: %w", addr, err)
	}
	return resp, nil
}

// queryDoH 通过 HTTPS (DoH) 查询
// 先尝试 POST，若失败则用 GET 降级
func (t *Transport) queryDoH(upstream *config.Upstream, msg *dns.Msg) (*dns.Msg, error) {
	wire, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("打包DNS消息失败: %w", err)
	}

	client := t.getDoHClient(upstream.Address)

	// 1. POST 模式（标准 DoH RFC 8484）
	resp, err := t.dohPost(client, upstream.Address, wire)
	if err == nil {
		return resp, nil
	}

	// 2. GET 降级
	resp, err = t.dohGet(client, upstream.Address, wire)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// dohPost 通过 POST 请求 DoH
func (t *Transport) dohPost(client *http.Client, addr string, wire []byte) (*dns.Msg, error) {
	req, err := http.NewRequest("POST", addr, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("创建DoH POST请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH POST请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取DoH响应失败: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH POST返回状态码 %d", resp.StatusCode)
	}

	dnsResp := new(dns.Msg)
	if err := dnsResp.Unpack(body); err != nil {
		return nil, fmt.Errorf("解包DoH响应失败: %w", err)
	}

	return dnsResp, nil
}

// dohGet 通过 GET 请求 DoH（降级方案）
func (t *Transport) dohGet(client *http.Client, addr string, wire []byte) (*dns.Msg, error) {
	b64 := base64.RawURLEncoding.EncodeToString(wire)
	url := fmt.Sprintf("%s?dns=%s", addr, b64)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("创建DoH GET请求失败: %w", err)
	}
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH GET请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取DoH响应失败: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH GET返回状态码 %d", resp.StatusCode)
	}

	dnsResp := new(dns.Msg)
	if err := dnsResp.Unpack(body); err != nil {
		return nil, fmt.Errorf("解包DoH响应失败: %w", err)
	}

	return dnsResp, nil
}

// queryDoT 通过 TLS (DoT) 查询
func (t *Transport) queryDoT(upstream *config.Upstream, msg *dns.Msg) (*dns.Msg, error) {
	addr := fmt.Sprintf("%s:%d", upstream.Address, upstream.Port)

	c := t.getDoTClient(addr)

	resp, _, err := c.Exchange(msg, addr)
	if err != nil {
		return nil, fmt.Errorf("DoT查询失败 %s: %w", addr, err)
	}
	return resp, nil
}

// getDoHClient 获取或创建 DoH HTTP 客户端
func (t *Transport) getDoHClient(addr string) *http.Client {
	t.mu.RLock()
	if c, ok := t.dohClients[addr]; ok {
		t.mu.RUnlock()
		return c
	}
	t.mu.RUnlock()

	t.mu.Lock()
	defer t.mu.Unlock()

	// 双重检查
	if c, ok := t.dohClients[addr]; ok {
		return c
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false,
		},
		MaxIdleConns:        20,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	t.dohClients[addr] = client
	return client
}

// getDoTClient 获取或创建 DoT DNS 客户端
func (t *Transport) getDoTClient(addr string) *dns.Client {
	t.mu.RLock()
	if c, ok := t.dotClients[addr]; ok {
		t.mu.RUnlock()
		return c
	}
	t.mu.RUnlock()

	t.mu.Lock()
	defer t.mu.Unlock()

	if c, ok := t.dotClients[addr]; ok {
		return c
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: false,
		ServerName:         getDoTServerName(addr),
	}

	c := &dns.Client{
		Net:          "tcp-tls",
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		Timeout:      5 * time.Second,
		TLSConfig:    tlsConfig,
	}

	t.dotClients[addr] = c
	return c
}

// getDoTServerName 从地址中提取服务器名称
func getDoTServerName(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	// 如果 host 是 IP 地址，尝试解析域名
	if net.ParseIP(host) != nil {
		// 使用常见 DoT 服务器的已知域名
		switch host {
		case "1.1.1.1", "1.0.0.1":
			return "cloudflare-dns.com"
		case "8.8.8.8", "8.8.4.4":
			return "dns.google"
		case "9.9.9.9":
			return "dns.quad9.net"
		}
	}
	return host
}

// PackedMsg 用于 DoH POST 模式
type PackedMsg struct {
	Data []byte
}

// NewPackedMsg 打包 DNS 消息
func NewPackedMsg(msg *dns.Msg) (*PackedMsg, error) {
	data, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	return &PackedMsg{Data: data}, nil
}

// Read 实现 Reader 接口用于 DoH POST
func (p *PackedMsg) Read(b []byte) (int, error) {
	if len(p.Data) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.Data)
	p.Data = p.Data[n:]
	return n, nil
}

// QueryDoHPost 通过 POST 方法查询 DoH
func (t *Transport) QueryDoHPost(upstream *config.Upstream, msg *dns.Msg) (*dns.Msg, error) {
	wire, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("打包DNS消息失败: %w", err)
	}

	client := t.getDoHClient(upstream.Address)

	req, err := http.NewRequest("POST", upstream.Address, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("创建DoH POST请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH POST请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取DoH响应失败: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH返回状态码 %d", resp.StatusCode)
	}

	dnsResp := new(dns.Msg)
	if err := dnsResp.Unpack(body); err != nil {
		return nil, fmt.Errorf("解包DoH响应失败: %w", err)
	}

	return dnsResp, nil
}

// extractDomain 从 DNS 消息中提取查询域名
func extractDomain(msg *dns.Msg) string {
	if len(msg.Question) > 0 {
		return strings.TrimSuffix(msg.Question[0].Name, ".")
	}
	return ""
}
