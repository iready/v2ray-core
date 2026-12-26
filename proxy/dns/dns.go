package dns

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/common/buf"
	"github.com/v2fly/v2ray-core/v5/common/net"
	dns_proto "github.com/v2fly/v2ray-core/v5/common/protocol/dns"
	"github.com/v2fly/v2ray-core/v5/common/session"
	"github.com/v2fly/v2ray-core/v5/common/signal"
	"github.com/v2fly/v2ray-core/v5/common/strmatcher"
	"github.com/v2fly/v2ray-core/v5/common/task"
	"github.com/v2fly/v2ray-core/v5/features/dns"
	"github.com/v2fly/v2ray-core/v5/features/policy"
	"github.com/v2fly/v2ray-core/v5/main/z/applog"
	"github.com/v2fly/v2ray-core/v5/transport"
	"github.com/v2fly/v2ray-core/v5/transport/internet"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		h := new(Handler)
		if err := core.RequireFeatures(ctx, func(dnsClient dns.Client, policyManager policy.Manager) error {
			return h.Init(config.(*Config), dnsClient, policyManager)
		}); err != nil {
			return nil, err
		}
		return h, nil
	}))

	common.Must(common.RegisterConfig((*SimplifiedConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		simplifiedServer := config.(*SimplifiedConfig)
		_ = simplifiedServer
		fullConfig := &Config{}
		fullConfig.OverrideResponseTtl = simplifiedServer.OverrideResponseTtl
		fullConfig.ResponseTtl = simplifiedServer.ResponseTtl
		return common.CreateObject(ctx, fullConfig)
	}))
}

type ownLinkVerifier interface {
	IsOwnLink(ctx context.Context) bool
}

type Handler struct {
	client          dns.Client
	ipv4Lookup      dns.IPv4Lookup
	ipv6Lookup      dns.IPv6Lookup
	ownLinkVerifier ownLinkVerifier
	server          net.Destination
	timeout         time.Duration

	config *Config

	nonIPQuery string
}

func (h *Handler) Init(config *Config, dnsClient dns.Client, policyManager policy.Manager) error {
	// Enable FakeDNS for DNS outbound
	if clientWithFakeDNS, ok := dnsClient.(dns.ClientWithFakeDNS); ok {
		dnsClient = clientWithFakeDNS.AsFakeDNSClient()
	}
	h.client = dnsClient
	h.timeout = policyManager.ForLevel(config.UserLevel).Timeouts.ConnectionIdle

	if ipv4lookup, ok := dnsClient.(dns.IPv4Lookup); ok {
		h.ipv4Lookup = ipv4lookup
	} else {
		return newError("dns.Client doesn't implement IPv4Lookup")
	}

	if ipv6lookup, ok := dnsClient.(dns.IPv6Lookup); ok {
		h.ipv6Lookup = ipv6lookup
	} else {
		return newError("dns.Client doesn't implement IPv6Lookup")
	}

	if v, ok := dnsClient.(ownLinkVerifier); ok {
		h.ownLinkVerifier = v
	}

	if config.Server != nil {
		h.server = config.Server.AsDestination()
	}

	h.config = config

	h.nonIPQuery = config.Non_IPQuery
	return nil
}

func (h *Handler) isOwnLink(ctx context.Context) bool {
	return h.ownLinkVerifier != nil && h.ownLinkVerifier.IsOwnLink(ctx)
}

var fakeDNSPrefixes = []netip.Prefix{
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("fc00::/18"),
}

func isFakeDNSIPs(ips []net.IP) bool {
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return false
		}
		addr = addr.Unmap()
		matched := false
		for _, p := range fakeDNSPrefixes {
			if p.Contains(addr) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

var defaultVirtualReversePrefixes = []netip.Prefix{
	// RFC 6598 CGNAT（覆盖 100.127.0.1 及所有自定义 CGNAT TUN 网段）
	netip.MustParsePrefix("100.64.0.0/10"),
	// FakeDNS IPv4 / IPv6 虚拟池
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("fc00::/18"),
	// 历史 TUN 网段兼容
	netip.MustParsePrefix("172.19.0.0/16"),
}

var activeTunPrefixes atomic.Pointer[[]netip.Prefix]

// SetActiveTunPrefixes 注册当前活跃 TUN 接口前缀，使自定义非 CGNAT 网段的 PTR 也能立即返回 NXDOMAIN。
func SetActiveTunPrefixes(prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		activeTunPrefixes.Store(nil)
		return
	}
	valid := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() {
			valid = append(valid, p)
		}
	}
	if len(valid) == 0 {
		activeTunPrefixes.Store(nil)
		return
	}
	activeTunPrefixes.Store(&valid)
}

func isTunVirtualReverseName(name string) bool {
	addr, ok := parseReverseDNSAddr(name)
	if !ok {
		return false
	}
	for _, p := range defaultVirtualReversePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if active := activeTunPrefixes.Load(); active != nil {
		for _, p := range *active {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

func parseReverseDNSAddr(name string) (netip.Addr, bool) {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if s == "" {
		return netip.Addr{}, false
	}
	if strings.HasSuffix(s, ".in-addr.arpa") {
		ipPart := strings.TrimSuffix(s, ".in-addr.arpa")
		parts := strings.Split(ipPart, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		var b [4]byte
		for i := 0; i < 4; i++ {
			seg := parts[3-i]
			if seg == "" {
				return netip.Addr{}, false
			}
			v, err := strconv.ParseUint(seg, 10, 8)
			if err != nil {
				return netip.Addr{}, false
			}
			b[i] = byte(v)
		}
		return netip.AddrFrom4(b), true
	}
	if strings.HasSuffix(s, ".ip6.arpa") {
		ipPart := strings.TrimSuffix(s, ".ip6.arpa")
		parts := strings.Split(ipPart, ".")
		if len(parts) != 32 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for i := 0; i < 16; i++ {
			hi, ok1 := parseHexNibble(parts[31-2*i])
			lo, ok2 := parseHexNibble(parts[30-2*i])
			if !ok1 || !ok2 {
				return netip.Addr{}, false
			}
			b[i] = (hi << 4) | lo
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

func parseHexNibble(s string) (byte, bool) {
	if len(s) != 1 {
		return 0, false
	}
	c := s[0]
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}

func parseTunVirtualPTRQuery(b []byte) (id uint16, q dnsmessage.Question, ok bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(b)
	if err != nil {
		return 0, dnsmessage.Question{}, false
	}
	question, err := parser.Question()
	if err != nil {
		return 0, dnsmessage.Question{}, false
	}
	if question.Type != dnsmessage.TypePTR {
		return 0, dnsmessage.Question{}, false
	}
	if !isTunVirtualReverseName(question.Name.String()) {
		return 0, dnsmessage.Question{}, false
	}
	return header.ID, question, true
}

func parseDNSQuestion(b []byte) (id uint16, q dnsmessage.Question, ok bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(b)
	if err != nil {
		newError("parser start").Base(err).WriteToLog()
		return 0, dnsmessage.Question{}, false
	}
	id = header.ID
	question, err := parser.Question()
	if err != nil {
		newError("question").Base(err).WriteToLog()
		return id, dnsmessage.Question{}, false
	}
	return id, question, true
}

func parseIPQuery(b []byte) (r bool, domain string, id uint16, qType dnsmessage.Type) {
	var parser dnsmessage.Parser
	header, err := parser.Start(b)
	if err != nil {
		newError("parser start").Base(err).WriteToLog()
		return
	}

	id = header.ID
	q, err := parser.Question()
	if err != nil {
		newError("question").Base(err).WriteToLog()
		return
	}
	qType = q.Type
	if qType != dnsmessage.TypeA && qType != dnsmessage.TypeAAAA {
		return
	}

	domain = q.Name.String()
	r = true
	return
}

// Process implements proxy.Outbound.
func (h *Handler) Process(ctx context.Context, link *transport.Link, d internet.Dialer) error {
	outbound := session.OutboundFromContext(ctx)
	if outbound == nil || !outbound.Target.IsValid() {
		return newError("invalid outbound")
	}

	srcNetwork := outbound.Target.Network

	dest := outbound.Target
	if h.server.Network != net.Network_Unknown {
		dest.Network = h.server.Network
	}
	if h.server.Address != nil {
		dest.Address = h.server.Address
	}
	if h.server.Port != 0 {
		dest.Port = h.server.Port
	}

	newError("handling DNS traffic to ", dest).WriteToLog(session.ExportIDToError(ctx))

	conn := &outboundConn{
		dialer: func() (internet.Connection, error) {
			return d.Dial(ctx, dest)
		},
		connReady: make(chan struct{}, 1),
	}

	var reader dns_proto.MessageReader
	var writer dns_proto.MessageWriter
	if srcNetwork == net.Network_TCP {
		reader = dns_proto.NewTCPReader(link.Reader)
		writer = &dns_proto.TCPWriter{
			Writer: link.Writer,
		}
	} else {
		reader = &dns_proto.UDPReader{
			Reader: link.Reader,
		}
		writer = &dns_proto.UDPWriter{
			Writer: link.Writer,
		}
	}

	var connReader dns_proto.MessageReader
	var connWriter dns_proto.MessageWriter
	if dest.Network == net.Network_TCP {
		connReader = dns_proto.NewTCPReader(buf.NewReader(conn))
		connWriter = &dns_proto.TCPWriter{
			Writer: buf.NewWriter(conn),
		}
	} else {
		connReader = &dns_proto.UDPReader{
			Reader: buf.NewPacketReader(conn),
		}
		connWriter = &dns_proto.UDPWriter{
			Writer: buf.NewWriter(conn),
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, h.timeout)

	request := func() error {
		defer conn.Close()

		for {
			b, err := reader.ReadMessage()
			if err == io.EOF {
				return nil
			}

			if err != nil {
				return err
			}

			timer.Update()

			if !h.isOwnLink(ctx) {
				if ptrID, ptrQ, ok := parseTunVirtualPTRQuery(b.Bytes()); ok {
					b.Release()
					h.handleNXDomain(ptrID, ptrQ, writer)
					continue
				}
				id, q, ok := parseDNSQuestion(b.Bytes())
				b.Release()
				if !ok {
					h.handleDNSError(id, dnsmessage.RCodeFormatError, writer)
					continue
				}
				if q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA {
					if domain, err := strmatcher.ToDNSName(q.Name.String()); err == nil {
						go h.handleIPQuery(id, q.Type, domain, writer)
					} else {
						h.handleEmptyAnswer(id, q, dnsmessage.RCodeFormatError, writer)
					}
				} else if h.nonIPQuery == "drop" {
					h.handleEmptyAnswer(id, q, dnsmessage.RCodeNotImplemented, writer)
				} else {
					h.handleEmptyAnswer(id, q, dnsmessage.RCodeSuccess, writer)
				}
			} else if err := connWriter.WriteMessage(b); err != nil {
				return err
			}
		}
	}

	response := func() error {
		for {
			b, err := connReader.ReadMessage()
			if err == io.EOF {
				return nil
			}

			if err != nil {
				return err
			}

			timer.Update()

			if err := writer.WriteMessage(b); err != nil {
				return err
			}
		}
	}

	if err := task.Run(ctx, request, response); err != nil {
		return newError("connection ends").Base(err)
	}

	return nil
}

func (h *Handler) handleIPQuery(id uint16, qType dnsmessage.Type, domain string, writer dns_proto.MessageWriter) {
	var ips []net.IP
	var err error

	lookupAt := time.Now()
	switch qType {
	case dnsmessage.TypeA:
		ips, err = h.ipv4Lookup.LookupIPv4(domain)
	case dnsmessage.TypeAAAA:
		ips, err = h.ipv6Lookup.LookupIPv6(domain)
	}
	if d := time.Since(lookupAt); d >= 300*time.Millisecond || (err != nil && !errors.Is(err, dns.ErrEmptyResponse)) {
		logErr := err
		if errors.Is(logErr, dns.ErrEmptyResponse) {
			logErr = nil
		}
		applog.LimitedPrintf("dns:"+qType.String()+":"+domain, "dns %s %s 用时 %s ips=%d err=%v", domain, qType, d.Round(time.Millisecond), len(ips), logErr)
	}

	rcode := dns.RCodeFromError(err)
	if rcode == 0 && len(ips) == 0 && err != dns.ErrEmptyResponse {
		newError("ip query").Base(err).WriteToLog()
		return
	}

	b := buf.New()
	rawBytes := b.Extend(buf.Size)
	builder := dnsmessage.NewBuilder(rawBytes[:0], dnsmessage.Header{
		ID:                 id,
		RCode:              dnsmessage.RCode(rcode),
		RecursionAvailable: true,
		RecursionDesired:   true,
		Response:           true,
	})
	builder.EnableCompression()
	common.Must(builder.StartQuestions())
	common.Must(builder.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(domain),
		Class: dnsmessage.ClassINET,
		Type:  qType,
	}))
	common.Must(builder.StartAnswers())

	ttl := uint32(600)
	if isFakeDNSIPs(ips) {
		ttl = 2
	}
	if h.config.OverrideResponseTtl {
		ttl = h.config.ResponseTtl
	}
	rHeader := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(domain), Class: dnsmessage.ClassINET, TTL: ttl}
	for _, ip := range ips {
		if len(ip) == net.IPv4len {
			var r dnsmessage.AResource
			copy(r.A[:], ip)
			common.Must(builder.AResource(rHeader, r))
		} else {
			var r dnsmessage.AAAAResource
			copy(r.AAAA[:], ip)
			common.Must(builder.AAAAResource(rHeader, r))
		}
	}
	msgBytes, err := builder.Finish()
	if err != nil {
		newError("pack message").Base(err).WriteToLog()
		b.Release()
		return
	}
	b.Resize(0, int32(len(msgBytes)))

	if err := writer.WriteMessage(b); err != nil {
		newError("write IP answer").Base(err).WriteToLog()
	}
}

func (h *Handler) handleNXDomain(id uint16, q dnsmessage.Question, writer dns_proto.MessageWriter) {
	h.handleEmptyAnswer(id, q, dnsmessage.RCodeNameError, writer)
}

func (h *Handler) handleEmptyAnswer(id uint16, q dnsmessage.Question, rCode dnsmessage.RCode, writer dns_proto.MessageWriter) {
	b := buf.New()
	rawBytes := b.Extend(buf.Size)
	builder := dnsmessage.NewBuilder(rawBytes[:0], dnsmessage.Header{
		ID:                 id,
		RCode:              rCode,
		RecursionAvailable: true,
		RecursionDesired:   true,
		Response:           true,
	})
	builder.EnableCompression()
	common.Must(builder.StartQuestions())
	common.Must(builder.Question(q))
	common.Must(builder.StartAnswers())

	msgBytes, err := builder.Finish()
	if err != nil {
		newError("pack message").Base(err).WriteToLog()
		b.Release()
		return
	}
	b.Resize(0, int32(len(msgBytes)))

	if err := writer.WriteMessage(b); err != nil {
		newError("write empty DNS answer").Base(err).WriteToLog()
	}
}

func (h *Handler) handleDNSError(id uint16, rCode dnsmessage.RCode, writer dns_proto.MessageWriter) {
	var err error

	b := buf.New()
	rawBytes := b.Extend(buf.Size)
	builder := dnsmessage.NewBuilder(rawBytes[:0], dnsmessage.Header{
		ID:                 id,
		RCode:              rCode,
		RecursionAvailable: true,
		RecursionDesired:   true,
		Response:           true,
	})
	builder.EnableCompression()
	common.Must(builder.StartQuestions())
	common.Must(builder.StartAnswers())

	msgBytes, err := builder.Finish()
	if err != nil {
		newError("pack message").Base(err).WriteToLog()
		b.Release()
		return
	}
	b.Resize(0, int32(len(msgBytes)))

	if err := writer.WriteMessage(b); err != nil {
		newError("write IP answer").Base(err).WriteToLog()
	}
}

type outboundConn struct {
	access sync.Mutex
	dialer func() (internet.Connection, error)

	conn      net.Conn
	connReady chan struct{}
}

func (c *outboundConn) dial() error {
	conn, err := c.dialer()
	if err != nil {
		return err
	}
	c.conn = conn
	c.connReady <- struct{}{}
	return nil
}

func (c *outboundConn) Write(b []byte) (int, error) {
	c.access.Lock()

	if c.conn == nil {
		if err := c.dial(); err != nil {
			c.access.Unlock()
			newError("failed to dial outbound connection").Base(err).AtWarning().WriteToLog()
			return len(b), nil
		}
	}

	c.access.Unlock()

	return c.conn.Write(b)
}

func (c *outboundConn) Read(b []byte) (int, error) {
	var conn net.Conn
	c.access.Lock()
	conn = c.conn
	c.access.Unlock()

	if conn == nil {
		_, open := <-c.connReady
		if !open {
			return 0, io.EOF
		}
		conn = c.conn
	}

	return conn.Read(b)
}

func (c *outboundConn) Close() error {
	c.access.Lock()
	close(c.connReady)
	if c.conn != nil {
		c.conn.Close()
	}
	c.access.Unlock()
	return nil
}
