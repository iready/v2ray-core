//go:build darwin

package helper

import "testing"

func TestDNSServFailResponseRejectsShortPacketsAndClearsRCode(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 11} {
		if resp := dnsServFailResponse(make([]byte, n)); resp != nil {
			t.Fatalf("len=%d got %v want nil", n, resp)
		}
	}

	query := make([]byte, 12)
	query[0] = 0x12
	query[1] = 0x34
	query[2] = 0x01
	query[3] = 0x85 // RA=1 plus stale low nibble 5
	resp := dnsServFailResponse(query)
	if len(resp) != 12 {
		t.Fatalf("len(resp)=%d want 12", len(resp))
	}
	if resp[2]&0x80 == 0 {
		t.Fatalf("QR bit not set: %#02x", resp[2])
	}
	if resp[3]&0x0f != 2 || resp[3]&0xf0 != 0x80 {
		t.Fatalf("unexpected flags byte[3]=%#02x want 0x82", resp[3])
	}
}
