package report

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	tlsaudit "github.com/amit/cryptocomm-auditor/internal/tls"
	"github.com/amit/cryptocomm-auditor/internal/mqtt"
)

// ANSI color codes
const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorGreen  = "\033[32m"
	colorCyan   = "\033[36m"
	colorBlue   = "\033[34m"
	colorBold   = "\033[1m"
	colorGray   = "\033[90m"
)

// FullReport is the JSON-serializable complete audit report
type FullReport struct {
	GeneratedAt    time.Time              `json:"generated_at"`
	TLSAudit       *tlsaudit.AuditResult  `json:"tls_audit,omitempty"`
	FirmwareAudit  *FirmwareAuditResult   `json:"firmware_audit,omitempty"`
	MQTTSim        []mqtt.SimResult       `json:"mqtt_sim,omitempty"`
	OverallStatus  string                 `json:"overall_status"`
}

// FirmwareAuditResult holds shell script findings parsed back into Go
type FirmwareAuditResult struct {
	ScannedPath  string          `json:"scanned_path"`
	TotalIssues  int             `json:"total_issues"`
	Findings     []ShellFinding  `json:"findings"`
}

type ShellFinding struct {
	Severity string `json:"severity"`
	Type     string `json:"type"`
	File     string `json:"file"`
	Detail   string `json:"detail"`
}

// PrintBanner prints the tool header
func PrintBanner() {
	fmt.Println(colorCyan + colorBold + `
  ╔═══════════════════════════════════════════════════════╗
  ║       CryptoComm-Auditor  v1.0.0                     ║
  ║  Cryptographic Integrity & Robustness Verifier        ║
  ║  IoT / Embedded Device TLS Security Auditor           ║
  ╚═══════════════════════════════════════════════════════╝` + colorReset)
	fmt.Println()
}

// PrintTLSReport renders TLS audit results to stdout
func PrintTLSReport(r *tlsaudit.AuditResult) {
	fmt.Println(colorBold + "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" + colorReset)
	fmt.Printf(colorBold+"  TLS AUDIT: %s"+colorReset+"  [%s]\n", r.Endpoint, r.ScanTime.Format("2006-01-02 15:04:05"))
	fmt.Println(colorBold + "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" + colorReset)

	// Connection summary
	fmt.Printf("\n  %sNegotiated Protocol:%s  %s\n", colorBold, colorReset, colorProto(r.NegotiatedProto))
	fmt.Printf("  %sNegotiated Cipher:  %s  %s\n", colorBold, colorReset, r.CipherName)
	pfs := "NO ✗"
	if r.ForwardSecrecy() {
		pfs = colorGreen + "YES ✓" + colorReset
	}
	fmt.Printf("  %sPerfect Fwd Secrecy:%s  %s\n\n", colorBold, colorReset, pfs)

	// Certificate chain
	if len(r.CertChain) > 0 {
		fmt.Println(colorBold + "  Certificate Chain:" + colorReset)
		for i, c := range r.CertChain {
			role := "LEAF"
			if c.IsCA {
				role = "CA  "
			}
			expColor := colorGreen
			if c.ExpiresDays < 0 {
				expColor = colorRed
			} else if c.ExpiresDays < 30 {
				expColor = colorYellow
			}
			fmt.Printf("    [%d] %s  %s%-40s%s  expires: %s%d days%s\n",
				i, role,
				colorCyan, truncate(c.Subject, 40), colorReset,
				expColor, c.ExpiresDays, colorReset)
			fmt.Printf("         Issuer: %s%s%s\n", colorGray, c.Issuer, colorReset)
			if len(c.DNSNames) > 0 {
				fmt.Printf("         SANs:   %s\n", strings.Join(c.DNSNames, ", "))
			}
		}
		fmt.Println()
	}

	// Sort findings: critical first
	findings := make([]tlsaudit.Finding, len(r.Findings))
	copy(findings, r.Findings)
	sort.Slice(findings, func(i, j int) bool {
		return tlsaudit.SeverityOrder(findings[i].Severity) < tlsaudit.SeverityOrder(findings[j].Severity)
	})

	fmt.Println(colorBold + "  Findings:" + colorReset)
	for _, f := range findings {
		icon, col := severityStyle(f.Severity)
		fmt.Printf("    %s%s [%s] %s%s\n", col, icon, f.Category, f.Description, colorReset)
		if f.Detail != "" {
			fmt.Printf("         %s↳ %s%s\n", colorGray, f.Detail, colorReset)
		}
	}

	// Summary box
	summary := r.Summary()
	fmt.Println()
	fmt.Printf("  Summary: %s%d CRITICAL%s  %s%d HIGH%s  %s%d MEDIUM%s  %d INFO  %d PASS\n",
		colorRed, summary[tlsaudit.SeverityCritical], colorReset,
		colorYellow, summary[tlsaudit.SeverityHigh], colorReset,
		colorBlue, summary[tlsaudit.SeverityMedium], colorReset,
		summary[tlsaudit.SeverityInfo],
		summary[tlsaudit.SeverityPass],
	)

	status := colorGreen + "PASS" + colorReset
	if r.HasFailures() {
		status = colorRed + "FAIL" + colorReset
	}
	fmt.Printf("  Overall TLS Status: %s\n\n", status)
}

// PrintMQTTReport renders MQTT simulation results
func PrintMQTTReport(results []mqtt.SimResult) {
	fmt.Println(colorBold + "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" + colorReset)
	fmt.Println(colorBold + "  MQTT-over-TLS SIMULATION RESULTS" + colorReset)
	fmt.Println(colorBold + "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" + colorReset)
	fmt.Println()

	for _, r := range results {
		statusIcon := colorGreen + "✓ SECURE  " + colorReset
		if !r.Success {
			statusIcon = colorRed + "✗ BLOCKED " + colorReset
		}
		pin := ""
		if r.PinningActive {
			pin = " [PINNED]"
		}
		fmt.Printf("  %s Scenario: %-25s  TLS: %-7s  Cipher: %s%s\n",
			statusIcon, r.Scenario, r.TLSVersion, r.CipherSuite, pin)
		if r.ErrorMsg != "" {
			fmt.Printf("         %s↳ %s%s\n", colorGray, r.ErrorMsg, colorReset)
		} else {
			fmt.Printf("         %s↳ %d bytes sent in %dms%s\n",
				colorGray, r.BytesSent, r.Latency.Milliseconds(), colorReset)
		}
	}
	fmt.Println()
}

// SaveJSON writes the full report as JSON to path
func SaveJSON(report *FullReport, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// helper utilities

func severityStyle(s string) (icon, color string) {
	switch s {
	case tlsaudit.SeverityCritical:
		return "✗ CRITICAL", colorRed
	case tlsaudit.SeverityHigh:
		return "⚠ HIGH    ", colorYellow
	case tlsaudit.SeverityMedium:
		return "◆ MEDIUM  ", colorBlue
	case tlsaudit.SeverityInfo:
		return "ℹ INFO    ", colorCyan
	case tlsaudit.SeverityPass:
		return "✓ PASS    ", colorGreen
	default:
		return "? UNKNOWN ", colorGray
	}
}

func colorProto(proto string) string {
	switch proto {
	case "TLS 1.3":
		return colorGreen + proto + colorReset
	case "TLS 1.2":
		return colorCyan + proto + colorReset
	default:
		return colorRed + proto + colorReset
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n-3] + "..."
	}
	return s
}
