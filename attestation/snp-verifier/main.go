// snp-verifier collects a nonce-bound AMD SEV-SNP attestation report on the
// Confidential VM it runs on, verifies the AMD certificate chain
// (VCEK -> ASK -> ARK) locally, validates the report against a fresh nonce and
// a minimum TCB, and prints a self-contained evidence bundle that a third party
// can re-verify offline with `go-sev-guest check`.
//
// It deliberately does NOT pin the launch measurement (code/boot identity).
// The proof it produces is that the workload runs on genuine AMD SEV-SNP
// encrypted-compute hardware, bound to the caller's nonce — chip-rooted and
// portable across SEV-SNP hosts. Proving that the exact published code runs
// inside the enclave (workload identity) is a further layer; see the repo's
// docs/threat-model.md.
//
// Output contract:
//   - success: one JSON object {"verified":true,...} to stdout, exit 0
//   - failure: {"verified":false,"error":...} to stderr, exit 1
// verified:true is printed only after the full AMD chain is built and every
// check passes; the verifier never degrades to a chain-less success.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/google/go-sev-guest/abi"
	sevclient "github.com/google/go-sev-guest/client"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/validate"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	"google.golang.org/protobuf/proto"
)

// kdsFetchTimeout bounds the AMD KDS certificate fetch so a network hang cannot
// block indefinitely. On expiry, verification errors out (never false-green).
const kdsFetchTimeout = 15 * time.Second

// buildReportData embeds the raw nonce bytes (<= 64, not hashed) into a 64-byte
// report_data, zero-padded.
func buildReportData(nonce string) ([64]byte, error) {
	var rd [64]byte
	if nonce == "" {
		return rd, fmt.Errorf("missing required --nonce")
	}
	if len(nonce) > 64 {
		return rd, fmt.Errorf("nonce is %d bytes; report_data is fixed 64 bytes (max 64, not hashed)", len(nonce))
	}
	copy(rd[:], []byte(nonce))
	return rd, nil
}

// tcbMinimums builds the TCB floor from the CLI SVNs. SVNs are 8-bit; a value
// above 255 is a config error, not an accept-any fallback — reject it loudly
// rather than let the cast silently truncate.
func tcbMinimums(bootloader, tee, snp, microcode uint) (kds.TCBParts, error) {
	for _, f := range []struct {
		name string
		v    uint
	}{{"bootloader", bootloader}, {"tee", tee}, {"snp", snp}, {"microcode", microcode}} {
		if f.v > 255 {
			return kds.TCBParts{}, fmt.Errorf("--min-tcb-%s=%d exceeds the 8-bit SVN range (0-255)", f.name, f.v)
		}
	}
	return kds.TCBParts{
		BlSpl:    uint8(bootloader),
		TeeSpl:   uint8(tee),
		SnpSpl:   uint8(snp),
		UcodeSpl: uint8(microcode),
	}, nil
}

func pemCert(der []byte) string {
	if len(der) == 0 {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// evidence builds the nonce-bound, self-contained third-party proof bundle from
// a POST-verify attestation (the cert chain is populated by verify.SnpAttestation).
// Every field is public attestation evidence — the chip-signed report and AMD's
// public certificates — never keys, secrets, or user data.
func evidence(att *spb.Attestation) (map[string]any, error) {
	reportBytes, err := abi.ReportToAbiBytes(att.GetReport())
	if err != nil {
		return nil, fmt.Errorf("serialize ABI report: %w", err)
	}
	c := att.GetCertificateChain()
	if len(c.GetVcekCert()) == 0 || len(c.GetAskCert()) == 0 || len(c.GetArkCert()) == 0 {
		return nil, fmt.Errorf("post-verify cert chain incomplete (need VCEK+ASK+ARK) — refusing to emit unverifiable evidence")
	}
	protoBytes, err := proto.Marshal(att)
	if err != nil {
		return nil, fmt.Errorf("marshal attestation proto: %w", err)
	}
	return map[string]any{
		// Headline: a third party runs `go-sev-guest check -inform proto` on this
		// to re-verify the AMD chain + report_data offline (AMD root is embedded
		// in the tool, not taken from this bundle).
		"attestation_proto_b64": base64.StdEncoding.EncodeToString(protoBytes),
		// Raw ABI report (also checkable with `check -inform bin`).
		"report_b64": base64.StdEncoding.EncodeToString(reportBytes),
		// VCEK || ASK || ARK PEM bundle for human inspection.
		"cert_chain_pem": pemCert(c.GetVcekCert()) + pemCert(c.GetAskCert()) + pemCert(c.GetArkCert()),
	}, nil
}

func verdict(att *spb.Attestation) ([]byte, error) {
	r := att.GetReport()
	ev, err := evidence(att)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"verified":        true,
		"report_data_hex": hex.EncodeToString(r.GetReportData()),
		"measurement_hex": hex.EncodeToString(r.GetMeasurement()),
		"chip_id_hex":     hex.EncodeToString(r.GetChipId()),
		"vmpl":            r.GetVmpl(),
		"current_tcb":     r.GetCurrentTcb(),
		"launch_tcb":      r.GetLaunchTcb(),
		"reported_tcb":    r.GetReportedTcb(),
		"policy":          r.GetPolicy(),
		"evidence":        ev,
	})
}

func fail(format string, args ...any) {
	b, _ := json.Marshal(map[string]any{"verified": false, "error": fmt.Sprintf(format, args...)})
	fmt.Fprintln(os.Stderr, string(b))
	os.Exit(1)
}

func main() {
	nonce := flag.String("nonce", "", "freshness nonce; raw bytes embedded in report_data (<= 64 bytes, not hashed)")
	minBl := flag.Uint("min-tcb-bootloader", 0, "minimum SEV-SNP bootloader SVN (0-255)")
	minTee := flag.Uint("min-tcb-tee", 0, "minimum SEV-SNP TEE SVN (0-255)")
	minSnp := flag.Uint("min-tcb-snp", 0, "minimum SEV-SNP firmware SVN (0-255)")
	minUcode := flag.Uint("min-tcb-microcode", 0, "minimum SEV-SNP microcode SVN (0-255)")
	flag.Parse()

	reportData, err := buildReportData(*nonce)
	if err != nil {
		fail("%v", err)
	}
	minTCB, err := tcbMinimums(*minBl, *minTee, *minSnp, *minUcode)
	if err != nil {
		fail("%v", err)
	}

	// COLLECT the extended report (report + cert table where the hypervisor
	// populated it). The quote provider prefers configfs-tsm and falls back to
	// the /dev/sev-guest ioctl provider.
	qp, err := sevclient.GetQuoteProvider()
	if err != nil {
		fail("no SEV-SNP quote provider (need /dev/sev-guest, container as root): %v", err)
	}
	attestation, err := sevclient.GetQuoteProto(qp, reportData)
	if err != nil {
		fail("collect extended report failed: %v", err)
	}
	if attestation.GetReport() == nil {
		fail("collected attestation carries no report")
	}

	// VERIFY the AMD chain VCEK -> ASK -> ARK. DefaultOptions enables KDS cert
	// fetching (with embedded AMD roots) to fill an empty in-report cert table;
	// bound the fetch with an explicit timeout. Hard-fails if the chain cannot
	// be built.
	vopts := verify.DefaultOptions()
	if rg, ok := vopts.Getter.(*trust.RetryHTTPSGetter); ok {
		rg.Timeout = kdsFetchTimeout
	}
	if err := verify.SnpAttestation(attestation, vopts); err != nil {
		fail("verify cert chain (VCEK->ASK->ARK) failed: %v", err)
	}

	// VALIDATE: bind report_data to the nonce, require a sane guest policy
	// (Debug MUST be off — a debuggable guest's memory is not protected), and
	// enforce the TCB minimums. Measurement is left nil (not pinned).
	vmpl0 := 0
	valOpts := &validate.Options{
		ReportData:       reportData[:],
		GuestPolicy:      abi.SnpPolicy{SMT: true, MigrateMA: false, Debug: false},
		VMPL:             &vmpl0,
		MinimumTCB:       minTCB,
		MinimumLaunchTCB: minTCB,
	}
	if err := validate.SnpAttestation(attestation, valOpts); err != nil {
		fail("validate (report_data / policy / TCB) failed: %v", err)
	}

	out, err := verdict(attestation)
	if err != nil {
		fail("marshal verdict failed: %v", err)
	}
	fmt.Println(string(out))
}
