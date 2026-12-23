package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Rule 定义一条 IP / 协议策略：匹配的客户端 IP（及可选协议）转发到指定目标地址
type Rule struct {
	Name     string
	Allow    []*net.IPNet // 允许命中该策略的客户端 IP/CIDR；空表示任意 IP
	Protocol string       // 可选：限定应用协议，如 ssh/http/ftp/mysql
	Target   string       // 目标地址 host:port
}

// Config 存储转发配置、IP 安全策略与协议路由
type Config struct {
	ListenAddr   string
	TargetAddr   string // 默认目标地址（无策略命中时使用）
	Protocol     string // 传输协议："tcp" or "udp"
	Allow        []*net.IPNet
	Rules        []Rule
	Routes       map[string]string // 应用协议 -> 目标地址
	SniffTimeout time.Duration     // 协议识别等待时长
}

// rawRule / rawConfig 用于解析 JSON / YAML 配置文件
type rawRule struct {
	Name     string   `json:"name" yaml:"name"`
	Allow    []string `json:"allow" yaml:"allow"`
	Protocol string   `json:"protocol" yaml:"protocol"`
	Target   string   `json:"target" yaml:"target"`
}

type rawConfig struct {
	Listen       string            `json:"listen" yaml:"listen"`
	Protocol     string            `json:"protocol" yaml:"protocol"`
	Target       string            `json:"target" yaml:"target"`
	Allow        []string          `json:"allow" yaml:"allow"`
	Rules        []rawRule         `json:"rules" yaml:"rules"`
	Routes       map[string]string `json:"routes" yaml:"routes"`
	SniffTimeout string            `json:"sniff_timeout" yaml:"sniff_timeout"`
}

// decodeConfig 按扩展名解析配置：.yaml/.yml 使用 YAML，.json 使用 JSON，
// 其他扩展名依次尝试 JSON 与 YAML
func decodeConfig(data []byte, path string, raw *rawConfig) error {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return yaml.Unmarshal(data, raw)
	case ".json":
		return json.Unmarshal(data, raw)
	default:
		if err := json.Unmarshal(data, raw); err == nil {
			return nil
		}
		return yaml.Unmarshal(data, raw)
	}
}

// stringList 支持重复或逗号分隔的 -allow 参数
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

// ruleFlags 支持重复 -rule "allow=target" 或 "allow:protocol=target"
type ruleFlags []Rule

func (r *ruleFlags) String() string { return fmt.Sprintf("%d rules", len(*r)) }

func (r *ruleFlags) Set(v string) error {
	idx := strings.LastIndex(v, "=")
	if idx <= 0 {
		return fmt.Errorf("invalid rule %q: expected allow=target (e.g. 192.168.1.0/24=127.0.0.1:8081)", v)
	}
	allowPart := strings.TrimSpace(v[:idx])
	target := strings.TrimSpace(v[idx+1:])
	if err := validateHostPort(target); err != nil {
		return fmt.Errorf("invalid rule target: %w", err)
	}
	var nets []*net.IPNet
	var proto string
	if allowPart != "" && allowPart != "*" {
		parts := strings.SplitN(allowPart, ":", 2)
		if len(parts) == 2 && !strings.Contains(parts[0], "/") && net.ParseIP(parts[0]) == nil {
			proto = normalizeProtocol(parts[0])
			allowPart = parts[1]
		}
		if allowPart != "" && allowPart != "*" {
			var err error
			nets, err = parseIPList(strings.Split(allowPart, ","))
			if err != nil {
				return err
			}
		}
	}
	*r = append(*r, Rule{Allow: nets, Protocol: proto, Target: target})
	return nil
}

// routeFlags 支持重复 -route "ssh=127.0.0.1:22"
type routeFlags map[string]string

func (r *routeFlags) String() string { return fmt.Sprintf("%d routes", len(*r)) }

func (r *routeFlags) Set(v string) error {
	idx := strings.IndexByte(v, '=')
	if idx <= 0 {
		return fmt.Errorf("invalid route %q: expected protocol=target (e.g. ssh=127.0.0.1:22)", v)
	}
	proto := normalizeProtocol(v[:idx])
	target := strings.TrimSpace(v[idx+1:])
	if err := validateHostPort(target); err != nil {
		return fmt.Errorf("invalid route target: %w", err)
	}
	if *r == nil {
		*r = routeFlags{}
	}
	(*r)[proto] = target
	return nil
}

// normalizeProtocol 统一协议名称，兼容常见别名与拼写
func normalizeProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", "any", "*":
		return ""
	case "https", "tls":
		return "tls"
	case "msyql", "mysql":
		return "mysql"
	case "postgresql", "postgres":
		return "postgres"
	case "smtp", "smtps":
		return "smtp"
	default:
		return strings.ToLower(strings.TrimSpace(p))
	}
}

func parseIPList(items []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			_, ipNet, err := net.ParseCIDR(item)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", item, err)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(item)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP address %q", item)
		}
		if v4 := ip.To4(); v4 != nil {
			nets = append(nets, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			nets = append(nets, &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)})
		}
	}
	return nets, nil
}

func validateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("host is empty")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	return nil
}

func validateListenAddr(addr string) error {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	return nil
}

func ipAllowed(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func extractIP(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return nil
		}
		return net.ParseIP(host)
	}
}

func (cfg *Config) checkGlobalAllow(ip net.IP) error {
	if ip == nil {
		return errors.New("unknown client IP")
	}
	if len(cfg.Allow) > 0 && !ipAllowed(ip, cfg.Allow) {
		return fmt.Errorf("client IP %s is not in the allow list", ip)
	}
	return nil
}

// resolveTarget 按顺序执行 IP 与协议策略，返回目标地址与命中的策略名
func (cfg *Config) resolveTarget(ip net.IP, proto string) (string, string, error) {
	if err := cfg.checkGlobalAllow(ip); err != nil {
		return "", "denied", err
	}
	for i, rule := range cfg.Rules {
		if len(rule.Allow) > 0 && !ipAllowed(ip, rule.Allow) {
			continue
		}
		if rule.Protocol != "" && normalizeProtocol(rule.Protocol) != proto {
			continue
		}
		name := rule.Name
		if name == "" {
			name = fmt.Sprintf("rule#%d", i+1)
		}
		return rule.Target, name, nil
	}
	if proto != "" {
		if target, ok := cfg.Routes[proto]; ok {
			return target, "proto:" + proto, nil
		}
	}
	if cfg.TargetAddr != "" {
		return cfg.TargetAddr, "default", nil
	}
	return "", "denied", fmt.Errorf("client IP %s / protocol %q matched no policy", ip, proto)
}

func (cfg *Config) needsSniffing() bool {
	if len(cfg.Routes) > 0 {
		return true
	}
	for _, r := range cfg.Rules {
		if r.Protocol != "" {
			return true
		}
	}
	return false
}

// pinnedProtocol 返回按 IP 策略固定绑定的服务端优先协议（如 FTP/MySQL）
func (cfg *Config) pinnedProtocol(ip net.IP) string {
	for _, r := range cfg.Rules {
		proto := normalizeProtocol(r.Protocol)
		if proto == "" || (len(r.Allow) > 0 && !ipAllowed(ip, r.Allow)) {
			continue
		}
		for _, p := range serverFirstProtocols {
			if p == proto {
				return proto
			}
		}
	}
	return ""
}

func (cfg *Config) protocolConfigured(proto string) bool {
	if _, ok := cfg.Routes[proto]; ok {
		return true
	}
	for _, r := range cfg.Rules {
		if normalizeProtocol(r.Protocol) == proto {
			return true
		}
	}
	return false
}

func loadConfig(configPath string, listen, target, protocol string, allowArgs stringList, ruleArgs ruleFlags, routeArgs routeFlags, sniffTimeout string) (*Config, error) {
	cfg := &Config{
		Routes:       map[string]string{},
		SniffTimeout: 500 * time.Millisecond,
	}

	if configPath != "" {
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", configPath, err)
		}
		var raw rawConfig
		if err := decodeConfig(data, configPath, &raw); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", configPath, err)
		}
		cfg.ListenAddr = raw.Listen
		cfg.TargetAddr = raw.Target
		cfg.Protocol = raw.Protocol
		allowArgs = append(append(stringList(nil), raw.Allow...), allowArgs...)
		for _, r := range raw.Rules {
			if err := validateHostPort(r.Target); err != nil {
				return nil, fmt.Errorf("invalid target in rule %q: %w", r.Name, err)
			}
			nets, err := parseIPList(r.Allow)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.Name, err)
			}
			cfg.Rules = append(cfg.Rules, Rule{
				Name:     r.Name,
				Allow:    nets,
				Protocol: normalizeProtocol(r.Protocol),
				Target:   r.Target,
			})
		}
		for p, t := range raw.Routes {
			proto := normalizeProtocol(p)
			if err := validateHostPort(t); err != nil {
				return nil, fmt.Errorf("invalid target in route %q: %w", p, err)
			}
			cfg.Routes[proto] = t
		}
		if raw.SniffTimeout != "" {
			sniffTimeout = raw.SniffTimeout
		}
	}
	cfg.Rules = append(cfg.Rules, ruleArgs...)
	for p, t := range routeArgs {
		cfg.Routes[p] = t
	}

	// 命令行参数覆盖配置文件中的同名项
	setFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	if setFlags["listen"] {
		cfg.ListenAddr = listen
	}
	if setFlags["target"] {
		cfg.TargetAddr = target
	}
	if setFlags["protocol"] {
		cfg.Protocol = protocol
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.Protocol == "" {
		cfg.Protocol = "tcp"
	}
	if cfg.TargetAddr != "" {
		if err := validateHostPort(cfg.TargetAddr); err != nil {
			return nil, fmt.Errorf("invalid default target: %w", err)
		}
	}
	if err := validateListenAddr(cfg.ListenAddr); err != nil {
		return nil, fmt.Errorf("invalid listen address: %w", err)
	}

	var err error
	cfg.Allow, err = parseIPList(allowArgs)
	if err != nil {
		return nil, err
	}
	if sniffTimeout != "" {
		cfg.SniffTimeout, err = time.ParseDuration(sniffTimeout)
		if err != nil || cfg.SniffTimeout <= 0 {
			return nil, fmt.Errorf("invalid sniff_timeout %q (use e.g. 500ms, 2s)", sniffTimeout)
		}
	}
	switch cfg.Protocol {
	case "tcp", "udp":
	default:
		return nil, fmt.Errorf("unsupported protocol %q: use 'tcp' or 'udp'", cfg.Protocol)
	}
	if cfg.Protocol == "udp" && len(cfg.Routes) > 0 {
		log.Printf("Warning: application protocol routes only apply to TCP; ignoring %d routes for UDP", len(cfg.Routes))
	}
	if cfg.TargetAddr == "" && len(cfg.Rules) == 0 && len(cfg.Routes) == 0 {
		return nil, errors.New("target address, policy rules or protocol routes are required")
	}
	return cfg, nil
}

func printPolicySummary(cfg *Config) {
	log.Printf("Listening on: %s (%s)", cfg.ListenAddr, cfg.Protocol)
	if cfg.TargetAddr != "" {
		log.Printf("Default forwarding to: %s", cfg.TargetAddr)
	}
	if len(cfg.Allow) > 0 {
		items := make([]string, 0, len(cfg.Allow))
		for _, n := range cfg.Allow {
			items = append(items, n.String())
		}
		log.Printf("Global IP allow list: %s", strings.Join(items, ", "))
	} else {
		log.Printf("Global IP allow list: all")
	}
	for i, r := range cfg.Rules {
		name := r.Name
		if name == "" {
			name = fmt.Sprintf("rule#%d", i+1)
		}
		items := make([]string, 0, len(r.Allow))
		for _, n := range r.Allow {
			items = append(items, n.String())
		}
		if len(items) == 0 {
			items = append(items, "*")
		}
		proto := r.Protocol
		if proto == "" {
			proto = "any"
		}
		log.Printf("Policy [%s]: %s (%s) -> %s", name, strings.Join(items, ", "), proto, r.Target)
	}
	if len(cfg.Routes) > 0 {
		log.Printf("Protocol sniff timeout: %s", cfg.SniffTimeout)
		keys := make([]string, 0, len(cfg.Routes))
		for p := range cfg.Routes {
			keys = append(keys, p)
		}
		sort.Strings(keys)
		for _, p := range keys {
			log.Printf("Protocol route [%s] -> %s", p, cfg.Routes[p])
		}
	}
}

func main() {
	configPath := flag.String("config", "", "Path to JSON or YAML policy config file (.json/.yaml/.yml)")
	listen := flag.String("listen", ":8080", "Local listening address (e.g., :8080 or 127.0.0.1:8080)")
	target := flag.String("target", "", "Default target address (e.g., 192.168.1.1:80)")
	protocol := flag.String("protocol", "tcp", "Transport protocol to use: 'tcp' or 'udp'")
	sniffTimeout := flag.String("sniff-timeout", "", "Protocol sniff timeout (e.g. 500ms, 2s; default 500ms)")
	var allowArgs stringList
	flag.Var(&allowArgs, "allow", "Allowed client IP/CIDR (repeatable or comma-separated, e.g. 192.168.1.0/24,10.0.0.1)")
	var ruleArgs ruleFlags
	flag.Var(&ruleArgs, "rule", "Routing policy 'allow=target' or 'allow:protocol=target' (repeatable)")
	var routeArgs routeFlags
	flag.Var(&routeArgs, "route", "Protocol route 'proto=target' (repeatable, e.g. ssh=127.0.0.1:22, http=127.0.0.1:80)")
	flag.Parse()

	cfg, err := loadConfig(*configPath, *listen, *target, *protocol, allowArgs, ruleArgs, routeArgs, *sniffTimeout)
	if err != nil {
		log.Fatalf("Configuration error: %v", err)
	}

	log.Printf("Starting port forwarder...")
	printPolicySummary(cfg)

	switch cfg.Protocol {
	case "tcp":
		startTCPServer(cfg)
	case "udp":
		startUDPServer(cfg)
	}
}

// peekConn 回放协议识别阶段预读的字节，保证转发不丢数据
type peekConn struct {
	net.Conn
	buf []byte
}

func (p *peekConn) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// detectClientProtocol 根据客户端首次发送的数据识别应用协议
func detectClientProtocol(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if bytes.HasPrefix(b, []byte("SSH-")) {
		return "ssh"
	}
	if bytes.HasPrefix(b, []byte("PRI * HTTP/2.0")) {
		return "http"
	}
	if len(b) >= 3 && b[0] == 0x16 && b[1] == 0x03 {
		return "tls"
	}
	if len(b) >= 8 {
		pktLen := binary.BigEndian.Uint32(b[:4])
		if pktLen >= 8 && pktLen <= uint32(len(b)) &&
			((b[4] == 0x00 && b[5] == 0x03 && b[6] == 0x00 && b[7] == 0x00) ||
				(b[4] == 0x04 && b[5] == 0xd2 && b[6] == 0x16 && b[7] == 0x2f)) {
			return "postgres"
		}
	}
	if len(b) >= 4 && b[0] == 0x03 && b[1] == 0x00 &&
		(bytes.Contains(b, []byte("mstshash")) || bytes.Contains(b, []byte("RDP.Negotiate"))) {
		return "rdp"
	}

	// 提取第一行文本（HTTP / FTP / SMTP / Redis 等基于文本的协议）
	line := b
	if idx := bytes.IndexAny(b, "\r\n"); idx >= 0 {
		line = b[:idx]
	}
	upper := strings.ToUpper(strings.TrimSpace(string(line)))

	// HTTP 请求行
	for _, method := range []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "} {
		if strings.HasPrefix(upper, method) && strings.Contains(upper, "HTTP/1.") {
			return "http"
		}
	}

	// FTP 客户端命令（FTP 通常由服务端先发 220 横幅，此处兼容客户端先发命令的情况）
	for _, cmd := range []string{"USER ", "PASS ", "FEAT", "SYST", "AUTH TLS", "OPTS ", "PASV", "EPSV", "TYPE ", "CWD ", "CDUP", "PWD", "LIST", "NLST", "SIZE ", "RETR ", "STOR ", "QUIT"} {
		if upper == strings.TrimSpace(cmd) || strings.HasPrefix(upper, cmd) {
			return "ftp"
		}
	}

	// SMTP 客户端命令
	for _, cmd := range []string{"EHLO ", "HELO ", "MAIL FROM:", "RCPT TO:", "DATA", "RSET", "NOOP", "QUIT"} {
		if strings.HasPrefix(upper, cmd) {
			return "smtp"
		}
	}

	// Redis 命令
	for _, cmd := range []string{"AUTH ", "PING", "INFO", "SELECT ", "COMMAND", "CLIENT ", "ECHO "} {
		if upper == strings.TrimSpace(cmd) || strings.HasPrefix(upper, cmd) {
			return "redis"
		}
	}
	return ""
}

// sniffClientProtocol 在超时内预读客户端数据并识别协议，不消耗数据
func sniffClientProtocol(c net.Conn, timeout time.Duration) (string, []byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	defer c.SetReadDeadline(time.Time{})
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 512)
	for len(buf) < 512 {
		n, err := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if proto := detectClientProtocol(buf); proto != "" {
				return proto, buf, nil
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return "", buf, nil
			}
			return "", buf, err
		}
	}
	return "", buf, nil
}

// serverFirstProtocols 服务端先发送横幅的协议
var serverFirstProtocols = []string{"ftp", "mysql", "smtp", "pop3", "imap", "vnc"}

type protocolTarget struct {
	proto  string
	target string
}

// serverFirstCandidates 返回该客户端 IP 可能命中的服务端优先协议及其目标
func (cfg *Config) serverFirstCandidates(ip net.IP) []protocolTarget {
	seen := make(map[string]bool)
	var out []protocolTarget
	for _, p := range serverFirstProtocols {
		if !cfg.protocolConfigured(p) {
			continue
		}
		target, _, err := cfg.resolveTarget(ip, p)
		if err != nil || target == "" {
			continue
		}
		key := p + "=" + target
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, protocolTarget{proto: p, target: target})
	}
	return out
}

// serverBannerMatches 判断服务端横幅是否符合指定协议
func serverBannerMatches(proto string, banner []byte) bool {
	switch proto {
	case "ftp":
		return bytes.HasPrefix(banner, []byte("220 ")) &&
			!bytes.Contains(bytes.ToLower(banner), []byte("smtp")) &&
			!bytes.Contains(bytes.ToLower(banner), []byte("esmtp"))
	case "mysql":
		limit := len(banner)
		if limit > 128 {
			limit = 128
		}
		return len(banner) > 5 && banner[0] == 0x0a && bytes.Contains(bytes.ToLower(banner[:limit]), []byte("mysql"))
	case "smtp":
		return bytes.HasPrefix(banner, []byte("220 ")) &&
			(bytes.Contains(bytes.ToLower(banner), []byte("smtp")) ||
				bytes.Contains(bytes.ToLower(banner), []byte("esmtp")) ||
				bytes.Contains(bytes.ToLower(banner), []byte("mail")))
	case "pop3":
		return bytes.HasPrefix(banner, []byte("+OK "))
	case "imap":
		return bytes.HasPrefix(banner, []byte("* OK "))
	case "vnc":
		return bytes.HasPrefix(banner, []byte("RFB "))
	default:
		return false
	}
}

// probeServerProtocol 连接候选目标，读取服务端横幅以识别服务端优先协议
func probeServerProtocol(cfg *Config, ip net.IP) (string, net.Conn, []byte) {
	for _, cand := range cfg.serverFirstCandidates(ip) {
		conn, err := net.DialTimeout("tcp", cand.target, cfg.SniffTimeout)
		if err != nil {
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(cfg.SniffTimeout))
		banner := make([]byte, 512)
		n, err := conn.Read(banner)
		_ = conn.SetReadDeadline(time.Time{})
		if n > 0 && serverBannerMatches(cand.proto, banner[:n]) {
			return cand.proto, conn, banner[:n]
		}
		conn.Close()
	}
	return "", nil, nil
}

// startTCPServer 启动 TCP 转发服务器
func startTCPServer(cfg *Config) {
	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", cfg.ListenAddr, err)
	}
	defer l.Close()

	for {
		conn, err := l.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}
		go handleTCPConnection(conn, cfg)
	}
}

// handleTCPConnection 处理单个 TCP 连接（含 IP 安全策略与协议路由）
func handleTCPConnection(srcConn net.Conn, cfg *Config) {
	defer srcConn.Close()

	clientIP := extractIP(srcConn.RemoteAddr())
	if err := cfg.checkGlobalAllow(clientIP); err != nil {
		log.Printf("TCP access denied: %s (%v)", srcConn.RemoteAddr(), err)
		return
	}

	var (
		src       net.Conn = srcConn
		proto     string
		peekedLen int
		target    string
		policy    string
		preDialed net.Conn
		banner    []byte
		err       error
	)

	if cfg.needsSniffing() {
		p, peeked, sniffErr := sniffClientProtocol(srcConn, cfg.SniffTimeout)
		if sniffErr != nil {
			log.Printf("TCP sniff error from %s: %v", srcConn.RemoteAddr(), sniffErr)
			return
		}
		src = &peekConn{Conn: srcConn, buf: peeked}
		peekedLen = len(peeked)
		proto = p
	}

	switch {
	case proto != "":
		target, policy, err = cfg.resolveTarget(clientIP, proto)
	case cfg.needsSniffing() && peekedLen == 0:
		if pinned := cfg.pinnedProtocol(clientIP); pinned != "" {
			// 客户端静默且 IP 策略已绑定服务端优先协议，直接按该协议路由
			proto = pinned
			target, policy, err = cfg.resolveTarget(clientIP, proto)
		} else {
			// 客户端等待服务端横幅：尝试服务端优先协议（FTP/MySQL 等）
			p, conn, greeting := probeServerProtocol(cfg, clientIP)
			if p != "" {
				proto, preDialed, banner = p, conn, greeting
				target, policy, err = cfg.resolveTarget(clientIP, proto)
			} else {
				target, policy, err = cfg.resolveTarget(clientIP, "")
			}
		}
	default:
		target, policy, err = cfg.resolveTarget(clientIP, "")
	}

	if err != nil || (target == "" && preDialed == nil) {
		log.Printf("TCP access denied: %s (%v)", srcConn.RemoteAddr(), err)
		return
	}

	var dstConn net.Conn
	if preDialed != nil {
		dstConn = preDialed
		if _, err := src.Write(banner); err != nil {
			dstConn.Close()
			log.Printf("Failed to write server banner to %s: %v", srcConn.RemoteAddr(), err)
			return
		}
	} else {
		dstConn, err = net.Dial("tcp", target)
		if err != nil {
			log.Printf("Failed to connect to target %s: %v", target, err)
			return
		}
	}
	defer dstConn.Close()

	protoTag := ""
	if proto != "" {
		protoTag = proto + "/"
	}
	log.Printf("New TCP connection [%s] %s%s: %s -> %s", policy, protoTag, cfg.Protocol, srcConn.RemoteAddr(), target)

	var wg sync.WaitGroup
	wg.Add(2)

	// Copy from source to destination
	go func() {
		defer wg.Done()
		copyData(dstConn, src)
	}()

	// Copy from destination to source
	go func() {
		defer wg.Done()
		copyData(src, dstConn)
	}()

	wg.Wait()
	log.Printf("TCP connection closed: %s", srcConn.RemoteAddr())
}

// copyData 复制数据，结束时半关闭目标连接，避免对端一直等待
func copyData(dst io.Writer, src io.Reader) {
	defer func() {
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		} else if c, ok := dst.(io.Closer); ok {
			c.Close()
		}
	}()
	buf := make([]byte, 4096)
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[0:nr])
			if nw < 0 || nr != nw {
				if ew != nil {
					log.Printf("Write error: %v", ew)
				}
				break
			}
		}
		if er != nil {
			if er != io.EOF {
				log.Printf("Read error: %v", er)
			}
			break
		}
	}
}

var (
	denyLogMu   sync.Mutex
	lastDenyLog time.Time
)

func logDeniedUDP(clientAddr, reason string) {
	denyLogMu.Lock()
	defer denyLogMu.Unlock()
	if time.Since(lastDenyLog) >= time.Second {
		log.Printf("UDP access denied: %s (%s)", clientAddr, reason)
		lastDenyLog = time.Now()
	}
}

// startUDPServer 启动 UDP 转发服务器
func startUDPServer(cfg *Config) {
	addr, err := net.ResolveUDPAddr("udp", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("Failed to resolve local UDP address: %v", err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		log.Fatalf("Failed to listen on UDP %s: %v", cfg.ListenAddr, err)
	}
	defer conn.Close()

	log.Printf("UDP server started. Press Ctrl+C to stop.")

	// 用于跟踪不同客户端的会话，以便将响应发回正确的客户端
	// Key: 客户端地址字符串, Value: 与目标服务器的连接
	sessions := make(map[string]*net.UDPConn)
	var mu sync.Mutex

	buf := make([]byte, 65535) // UDP 最大数据包大小

	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("UDP read error: %v", err)
			continue
		}

		targetAddr, policy, err := cfg.resolveTarget(clientAddr.IP, "")
		if err != nil {
			logDeniedUDP(clientAddr.String(), err.Error())
			continue
		}

		clientKey := clientAddr.String()

		mu.Lock()
		targetConn, exists := sessions[clientKey]
		mu.Unlock()

		if !exists {
			// 创建新的目标连接
			targetAddrResolved, err := net.ResolveUDPAddr("udp", targetAddr)
			if err != nil {
				log.Printf("Failed to resolve target UDP address: %v", err)
				continue
			}

			// 注意：这里我们创建一个临时的 UDP 连接来发送数据并接收响应
			// 在真实的代理中，通常需要一个 goroutine 持续读取来自 target 的数据并写回 client
			targetConn, err = net.DialUDP("udp", nil, targetAddrResolved)
			if err != nil {
				log.Printf("Failed to dial target UDP: %v", err)
				continue
			}

			mu.Lock()
			sessions[clientKey] = targetConn
			mu.Unlock()

			log.Printf("New UDP session [%s] created for %s -> %s", policy, clientKey, targetAddr)

			// 启动一个 goroutine 来处理从目标服务器返回的数据
			go func(cAddr *net.UDPAddr, tConn *net.UDPConn, key string) {
				defer func() {
					tConn.Close()
					mu.Lock()
					delete(sessions, key)
					mu.Unlock()
					log.Printf("UDP session closed for %s", key)
				}()

				respBuf := make([]byte, 65535)
				for {
					// 设置读超时，避免永久阻塞
					tConn.SetReadDeadline(time.Now().Add(30 * time.Second))
					rn, err := tConn.Read(respBuf)
					if err != nil {
						if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
							// 超时，认为会话结束
							return
						}
						log.Printf("UDP read from target error: %v", err)
						return
					}

					// 将响应写回原始客户端
					_, err = conn.WriteToUDP(respBuf[:rn], cAddr)
					if err != nil {
						log.Printf("UDP write to client error: %v", err)
						return
					}
				}
			}(clientAddr, targetConn, clientKey)
		}

		// 将收到的数据转发给目标服务器
		_, err = targetConn.Write(buf[:n])
		if err != nil {
			log.Printf("UDP write to target error: %v", err)
			// 清理失效的连接
			mu.Lock()
			if s, ok := sessions[clientKey]; ok {
				s.Close()
				delete(sessions, clientKey)
			}
			mu.Unlock()
		}
	}
}
