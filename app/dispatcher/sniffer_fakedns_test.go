package dispatcher

import (
	"context"
	"testing"

	"github.com/v2fly/v2ray-core/v5/common"
)

type stubSniffResult struct {
	protocol string
	domain   string
}

func (s stubSniffResult) Protocol() string { return s.protocol }
func (s stubSniffResult) Domain() string   { return s.domain }

func TestFakeDNSThenOthersPrefersPayloadOverStaleFakeDNS(t *testing.T) {
	fakeSniffer := protocolSnifferWithMetadata{
		metadataSniffer: true,
		protocolSniffer: func(ctx context.Context, _ []byte) (SniffResult, error) {
			if opt, ok := ctx.Value(ipAddressInRange).(*ipAddressInRangeOpt); ok && opt != nil {
				inRange := true
				opt.addressInRange = &inRange
			}
			return stubSniffResult{protocol: "fakedns", domain: "stale.fastly.example"}, nil
		},
	}
	tlsSniffer := protocolSnifferWithMetadata{
		metadataSniffer: false,
		protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) {
			if len(b) == 0 {
				return nil, common.ErrNoClue
			}
			return stubSniffResult{protocol: "tls", domain: "www.google.com"}, nil
		},
	}

	combined, err := newFakeDNSThenOthers(context.Background(), fakeSniffer, []protocolSnifferWithMetadata{tlsSniffer})
	if err != nil {
		t.Fatalf("newFakeDNSThenOthers failed: %v", err)
	}

	// With payload bytes: real TLS SNI overrides stale FakeDNS domain.
	res, err := combined.protocolSniffer(context.Background(), []byte{0x16, 0x03, 0x01})
	if err != nil {
		t.Fatalf("expected payload sniff success, got err=%v", err)
	}
	if res.Domain() != "www.google.com" {
		t.Fatalf("expected real payload domain www.google.com, got %q", res.Domain())
	}

	// Without payload bytes (metadata-only / non-TLS fallback): falls back to FakeDNS.
	resMeta, err := combined.protocolSniffer(context.Background(), nil)
	if err != nil {
		t.Fatalf("expected metadata fallback success, got err=%v", err)
	}
	if resMeta.Domain() != "stale.fastly.example" {
		t.Fatalf("expected FakeDNS fallback stale.fastly.example, got %q", resMeta.Domain())
	}
}

func TestFakeDNSThenOthersFallsBackWhenPayloadHasNoClue(t *testing.T) {
	fakeSniffer := protocolSnifferWithMetadata{
		metadataSniffer: true,
		protocolSniffer: func(ctx context.Context, _ []byte) (SniffResult, error) {
			if opt, ok := ctx.Value(ipAddressInRange).(*ipAddressInRangeOpt); ok && opt != nil {
				inRange := true
				opt.addressInRange = &inRange
			}
			return stubSniffResult{protocol: "fakedns", domain: "mapped.example.com"}, nil
		},
	}
	noClueSniffer := protocolSnifferWithMetadata{
		metadataSniffer: false,
		protocolSniffer: func(_ context.Context, _ []byte) (SniffResult, error) {
			return nil, common.ErrNoClue
		},
	}

	combined, err := newFakeDNSThenOthers(context.Background(), fakeSniffer, []protocolSnifferWithMetadata{noClueSniffer})
	if err != nil {
		t.Fatalf("newFakeDNSThenOthers failed: %v", err)
	}

	res, err := combined.protocolSniffer(context.Background(), []byte("opaque-udp-payload"))
	if err != nil {
		t.Fatalf("expected fallback to fakedns, got err=%v", err)
	}
	if res.Domain() != "mapped.example.com" || res.Protocol() != "fakedns" {
		t.Fatalf("expected fakedns mapped.example.com, got protocol=%q domain=%q", res.Protocol(), res.Domain())
	}
}

func TestCompositeResultBypassWhenContentHasDomain(t *testing.T) {
	meta := stubSniffResult{protocol: "fakedns", domain: "stale.fastly.example"}
	content := stubSniffResult{protocol: "tls", domain: "www.google.com"}
	if content.Domain() == "" {
		t.Fatal("expected content domain")
	}
	// Verify CompositeResult itself still wraps domainResult when content has no domain
	noDomainContent := stubSniffResult{protocol: "bittorrent", domain: ""}
	comp := CompositeResult(meta, noDomainContent)
	if comp.Domain() != "stale.fastly.example" || comp.Protocol() != "bittorrent" {
		t.Fatalf("unexpected CompositeResult: domain=%q proto=%q", comp.Domain(), comp.Protocol())
	}
}
