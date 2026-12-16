package dns

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/v2fly/v2ray-core/v5/common/buf"
)

type captureDNSWriter struct {
	msgs []*buf.Buffer
}

func (w *captureDNSWriter) WriteMessage(b *buf.Buffer) error {
	w.msgs = append(w.msgs, b)
	return nil
}

func TestTunVirtualPTRReturnsNXDomain(t *testing.T) {
	positives := []string{
		"1.0.19.172.in-addr.arpa.",
		"2.0.19.172.in-addr.arpa.",
		"10.0.18.198.in-addr.arpa.",
		"254.1.19.198.in-addr.arpa.",
		"1.0.19.172.IN-ADDR.ARPA.",
		// 当前默认 TUN 100.127.0.1/30
		"1.0.127.100.in-addr.arpa.",
		"2.0.127.100.in-addr.arpa.",
	}
	for _, name := range positives {
		if !isTunVirtualReverseName(name) {
			t.Fatalf("expected TUN virtual PTR %q to match", name)
		}
	}

	negatives := []string{
		"1.1.168.192.in-addr.arpa.",
		"1.0.0.10.in-addr.arpa.",
		"8.8.8.8.in-addr.arpa.",
		"example.com.",
	}
	for _, name := range negatives {
		if isTunVirtualReverseName(name) {
			t.Fatalf("expected non-TUN PTR %q NOT to match", name)
		}
	}

	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               0x4242,
		RecursionDesired: true,
	})
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("1.0.19.172.in-addr.arpa."),
		Type:  dnsmessage.TypePTR,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	reqBytes, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}

	id, q, ok := parseTunVirtualPTRQuery(reqBytes)
	if !ok || id != 0x4242 || q.Type != dnsmessage.TypePTR {
		t.Fatalf("parseTunVirtualPTRQuery mismatch: ok=%v id=%x q=%+v", ok, id, q)
	}

	h := &Handler{}
	w := &captureDNSWriter{}
	h.handleNXDomain(id, q, w)
	if len(w.msgs) != 1 {
		t.Fatalf("expected 1 NXDOMAIN response message, got %d", len(w.msgs))
	}
	defer w.msgs[0].Release()

	var parser dnsmessage.Parser
	hdr, err := parser.Start(w.msgs[0].Bytes())
	if err != nil {
		t.Fatalf("parse response header: %v", err)
	}
	if hdr.ID != 0x4242 || !hdr.Response || hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("unexpected NXDOMAIN header: %+v", hdr)
	}
	respQ, err := parser.Question()
	if err != nil {
		t.Fatalf("expected echoed question in NXDOMAIN response: %v", err)
	}
	if respQ.Name.String() != "1.0.19.172.in-addr.arpa." || respQ.Type != dnsmessage.TypePTR {
		t.Fatalf("unexpected echoed question: %+v", respQ)
	}
}

func TestTunVirtualPTRCoversCGNATAndActiveTunPrefixes(t *testing.T) {
	t.Cleanup(func() { SetActiveTunPrefixes(nil) })

	cgnatPositives := []string{
		"1.0.64.100.in-addr.arpa.",  // 100.64.0.1
		"5.2.88.100.in-addr.arpa.",  // 100.88.2.5
		"1.0.127.100.in-addr.arpa.", // 100.127.0.1
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa.", // fc00::1
	}
	for _, name := range cgnatPositives {
		if !isTunVirtualReverseName(name) {
			t.Fatalf("expected CGNAT/FakeDNSv6 PTR %q to match", name)
		}
	}

	outsideCGNAT := []string{
		"1.0.63.100.in-addr.arpa.",  // 100.63.0.1 (outside 100.64.0.0/10)
		"1.0.128.100.in-addr.arpa.", // 100.128.0.1 (outside 100.64.0.0/10)
		"1.0.255.10.in-addr.arpa.",  // 10.255.0.1 (not registered yet)
	}
	for _, name := range outsideCGNAT {
		if isTunVirtualReverseName(name) {
			t.Fatalf("expected non-virtual PTR %q NOT to match before registration", name)
		}
	}

	SetActiveTunPrefixes([]netip.Prefix{netip.MustParsePrefix("10.255.0.1/30")})
	if !isTunVirtualReverseName("1.0.255.10.in-addr.arpa.") {
		t.Fatal("expected registered active TUN prefix 10.255.0.1/30 PTR to match")
	}
	if isTunVirtualReverseName("1.0.0.10.in-addr.arpa.") {
		t.Fatal("unrelated 10.0.0.1 must not match 10.255.0.1/30")
	}
	SetActiveTunPrefixes(nil)
	if isTunVirtualReverseName("1.0.255.10.in-addr.arpa.") {
		t.Fatal("clearing active TUN prefixes must stop matching 10.255.0.1")
	}
}
