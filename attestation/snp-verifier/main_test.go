package main

import (
	"strings"
	"testing"
)

func TestBuildReportData(t *testing.T) {
	tests := []struct {
		name    string
		nonce   string
		wantErr bool
	}{
		{"empty is rejected", "", true},
		{"short ok", "abcd1234", false},
		{"exactly 64 ok", strings.Repeat("a", 64), false},
		{"65 is rejected", strings.Repeat("a", 65), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rd, err := buildReportData(tc.nonce)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for nonce %q", tc.nonce)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(rd) != 64 {
				t.Fatalf("report_data length = %d, want 64", len(rd))
			}
			// the nonce is embedded at the start of report_data, not hashed
			if !strings.HasPrefix(string(rd[:]), tc.nonce) {
				t.Fatalf("nonce %q not embedded at start of report_data", tc.nonce)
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
	// SVNs are 8-bit; a value above 255 must be rejected loudly, not truncated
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
	der := []byte{0x30, 0x03, 0x01, 0x01, 0x00} // minimal DER-ish bytes
	got := pemCert(der)
	if !strings.Contains(got, "-----BEGIN CERTIFICATE-----") ||
		!strings.Contains(got, "-----END CERTIFICATE-----") {
		t.Fatalf("expected a PEM CERTIFICATE block, got %q", got)
	}
}
