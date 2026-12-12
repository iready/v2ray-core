package dns

import (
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
