package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestBuildReportData(t *testing.T) {
	pub := bytes.Repeat([]byte{0xab}, 32)
	tests := []struct {
		name    string
		nonce   string
		pub     []byte
		wantErr bool
	}{
		{"empty nonce rejected", "", pub, true},
		{"short ok", "abcd1234", pub, false},
		{"exactly 32 ok", strings.Repeat("a", 32), pub, false},
		{"33 nonce rejected", strings.Repeat("a", 33), pub, true},
		{"wrong pubkey length", "abcd1234", []byte{1, 2, 3}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rd, err := buildReportData(tc.nonce, tc.pub)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(rd) != 64 {
				t.Fatalf("report_data length = %d, want 64", len(rd))
			}
			// second half is the raw public key
			if !bytes.Equal(rd[32:64], tc.pub) {
				t.Fatalf("pubkey half of report_data mismatch")
			}
			// first half is SHA-256(nonce||pubkey||domain)
			h := sha256.New()
			h.Write([]byte(tc.nonce))
			h.Write(tc.pub)
			h.Write([]byte(channelDomain))
			want := h.Sum(nil)
			if !bytes.Equal(rd[0:32], want) {
				t.Fatalf("digest half mismatch: got %s want %s",
					hex.EncodeToString(rd[0:32]), hex.EncodeToString(want))
			}
		})
	}
}

func TestTCBMinimums(t *testing.T) {
	if _, err := tcbMinimums(0, 0, 0, 0); err != nil {
		t.Fatalf("zero TCB floor should be valid: %v", err)
	}
	parts, err := tcbMinimums(1, 2, 3, 4)
	if err != nil {
		t.Fatalf("valid TCB floor rejected: %v", err)
	}
	if parts.BlSpl != 1 || parts.TeeSpl != 2 || parts.SnpSpl != 3 || parts.UcodeSpl != 4 {
		t.Fatalf("TCB parts mismatch: %+v", parts)
	}
	for _, over := range []uint{256, 999} {
		if _, err := tcbMinimums(over, 0, 0, 0); err == nil {
			t.Fatalf("SVN %d above the 8-bit range should be rejected", over)
		}
	}
}

func TestPemCert(t *testing.T) {
	if got := pemCert(nil); got != "" {
		t.Fatalf("empty DER should yield empty string, got %q", got)
	}
	der := []byte{0x30, 0x03, 0x01, 0x01, 0x00}
	got := pemCert(der)
	if !strings.Contains(got, "-----BEGIN CERTIFICATE-----") ||
		!strings.Contains(got, "-----END CERTIFICATE-----") {
		t.Fatalf("expected a PEM CERTIFICATE block, got %q", got)
	}
}
