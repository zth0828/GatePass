package tlsutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// TLSMode selects how the GatePass Phone Approval HTTP/HTTPS gateway terminates TLS.
type TLSMode string

const (
	ModeTailscaleCert  TLSMode = "tailscale-cert"
	ModeTailscaleServe TLSMode = "tailscale-serve"
	ModeCustomTLS      TLSMode = "custom-tls"
	ModeDevLocal       TLSMode = "dev-local"
)

// TailscaleInfo summarizes the local node from `tailscale status --json`.
type TailscaleInfo struct {
	BackendState string
	FQDN         string
	IPv4         string
	CertDomains  []string
	HostName     string
}

// EndpointConfig holds the resolved bind address, TLS config, and WebAuthn RP settings.
type EndpointConfig struct {
	Mode          TLSMode
	BindAddr      string // e.g. "100.64.0.10:8443" or "127.0.0.1:8443"
	PublicBaseURL string // e.g. "https://example-host.example-tailnet.ts.net:8443"
	RPID          string // e.g. "example-host.example-tailnet.ts.net" or "localhost"
	RPOrigin      string // e.g. "https://example-host.example-tailnet.ts.net:8443"
	TLSConfig     *tls.Config
	CertFile      string
	KeyFile       string
	Tailscale     *TailscaleInfo
}

// Options configures TLS & Tailscale endpoint resolution.
type Options struct {
	Mode      TLSMode
	BindHost  string
	Port      int
	CertFile  string
	KeyFile   string
	CertsDir  string
	RPID      string
	RPOrigin  string
	CmdRunner CommandRunner
}

// CommandRunner abstracts `tailscale` CLI invocation for unit tests.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

type tailscaleStatusJSON struct {
	BackendState string   `json:"BackendState"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	CertDomains  []string `json:"CertDomains"`
	Self         struct {
		HostName     string   `json:"HostName"`
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
	} `json:"Self"`
}

// DetectTailscale inspects the local Tailscale daemon via `tailscale status --json`.
func DetectTailscale(ctx context.Context, runner CommandRunner) (*TailscaleInfo, error) {
	if runner == nil {
		runner = execRunner{}
	}
	out, err := runner.Run(ctx, "tailscale", "status", "--json")
	if err != nil {
		return nil, fmt.Errorf("run tailscale status --json: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return ParseTailscaleStatus(out)
}

// ParseTailscaleStatus parses `tailscale status --json` output.
func ParseTailscaleStatus(raw []byte) (*TailscaleInfo, error) {
	var st tailscaleStatusJSON
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse tailscale status json: %w", err)
	}
	fqdn := strings.TrimSuffix(strings.TrimSpace(st.Self.DNSName), ".")
	ips := st.Self.TailscaleIPs
	if len(ips) == 0 {
		ips = st.TailscaleIPs
	}
	var ipv4 string
	for _, s := range ips {
		addr, err := netip.ParseAddr(s)
		if err == nil && addr.Is4() {
			ipv4 = addr.String()
			break
		}
	}
	return &TailscaleInfo{
		BackendState: st.BackendState,
		FQDN:         fqdn,
		IPv4:         ipv4,
		CertDomains:  st.CertDomains,
		HostName:     st.Self.HostName,
	}, nil
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleV6Pref = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailscaleIP reports whether ip falls within Tailscale's CGNAT IPv4 or ULA IPv6 range.
func IsTailscaleIP(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return cgnatPrefix.Contains(addr) || tailscaleV6Pref.Contains(addr)
}

// ValidateBindHost enforces the GatePass security invariant: NEVER bind 0.0.0.0 or ::.
func ValidateBindHost(host string, mode TLSMode) error {
	h := strings.TrimSpace(host)
	if h == "" || h == "0.0.0.0" || h == "::" || h == "[::]" || h == "*" {
		return fmt.Errorf("refusing unsafe wildcard bind host %q: GatePass must bind only to a Tailscale IP or 127.0.0.1", host)
	}
	if mode == ModeDevLocal || mode == ModeTailscaleServe {
		if h != "127.0.0.1" && h != "::1" && h != "localhost" {
			return fmt.Errorf("mode %s requires loopback bind host (127.0.0.1), got %q", mode, host)
		}
		return nil
	}
	if h == "127.0.0.1" || h == "::1" || IsTailscaleIP(h) {
		return nil
	}
	return fmt.Errorf("bind host %q is neither a Tailscale IP (100.64.0.0/10) nor loopback (127.0.0.1)", host)
}

// ResolveEndpoint builds an EndpointConfig for the chosen TLSMode.
func ResolveEndpoint(ctx context.Context, opts Options) (*EndpointConfig, error) {
	if opts.Port <= 0 || opts.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d", opts.Port)
	}
	if opts.Mode == "" {
		opts.Mode = ModeTailscaleCert
	}
	if opts.CmdRunner == nil {
		opts.CmdRunner = execRunner{}
	}

	switch opts.Mode {
	case ModeDevLocal:
		host := opts.BindHost
		if host == "" {
			host = "127.0.0.1"
		}
		if err := ValidateBindHost(host, opts.Mode); err != nil {
			return nil, err
		}
		rpid := opts.RPID
		if rpid == "" {
			rpid = "localhost"
		}
		origin := opts.RPOrigin
		if origin == "" {
			origin = fmt.Sprintf("http://localhost:%d", opts.Port)
		}
		return &EndpointConfig{
			Mode:          ModeDevLocal,
			BindAddr:      net.JoinHostPort(host, fmt.Sprintf("%d", opts.Port)),
			PublicBaseURL: origin,
			RPID:          rpid,
			RPOrigin:      origin,
		}, nil

	case ModeTailscaleServe:
		host := opts.BindHost
		if host == "" {
			host = "127.0.0.1"
		}
		if err := ValidateBindHost(host, opts.Mode); err != nil {
			return nil, err
		}
		ts, err := DetectTailscale(ctx, opts.CmdRunner)
		if err != nil && opts.RPID == "" {
			return nil, fmt.Errorf("tailscale-serve mode requires Tailscale FQDN (or explicit --rp-id): %w", err)
		}
		fqdn := opts.RPID
		if fqdn == "" && ts != nil {
			fqdn = ts.FQDN
		}
		if fqdn == "" {
			return nil, errors.New("could not determine Tailscale FQDN; pass --rp-id <node.tailnet.ts.net>")
		}
		origin := opts.RPOrigin
		if origin == "" {
			origin = "https://" + fqdn
		}
		return &EndpointConfig{
			Mode:          ModeTailscaleServe,
			BindAddr:      net.JoinHostPort(host, fmt.Sprintf("%d", opts.Port)),
			PublicBaseURL: origin,
			RPID:          fqdn,
			RPOrigin:      origin,
			Tailscale:     ts,
		}, nil

	case ModeCustomTLS:
		if opts.CertFile == "" || opts.KeyFile == "" {
			return nil, errors.New("custom-tls mode requires both --tls-cert and --tls-key")
		}
		ts, _ := DetectTailscale(ctx, opts.CmdRunner)
		host := opts.BindHost
		if host == "" && ts != nil {
			host = ts.IPv4
		}
		if host == "" {
			host = "127.0.0.1"
		}
		if err := ValidateBindHost(host, opts.Mode); err != nil {
			return nil, err
		}
		tlsCfg, err := loadTLSConfig(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, err
		}
		rpid := opts.RPID
		if rpid == "" && ts != nil && ts.FQDN != "" {
			rpid = ts.FQDN
		}
		if rpid == "" {
			rpid = "localhost"
		}
		origin := opts.RPOrigin
		if origin == "" {
			origin = formatHTTPSOrigin(rpid, opts.Port)
		}
		return &EndpointConfig{
			Mode:          ModeCustomTLS,
			BindAddr:      net.JoinHostPort(host, fmt.Sprintf("%d", opts.Port)),
			PublicBaseURL: origin,
			RPID:          rpid,
			RPOrigin:      origin,
			TLSConfig:     tlsCfg,
			CertFile:      opts.CertFile,
			KeyFile:       opts.KeyFile,
			Tailscale:     ts,
		}, nil

	case ModeTailscaleCert:
		ts, err := DetectTailscale(ctx, opts.CmdRunner)
		if err != nil {
			return nil, fmt.Errorf("tailscale-cert mode failed to detect Tailscale: %w\nHint: use --dev-local for localhost WebAuthn testing or --tls-cert/--tls-key for custom TLS", err)
		}
		if ts.FQDN == "" || ts.IPv4 == "" {
			return nil, fmt.Errorf("tailscale node is missing FQDN (%q) or IPv4 (%q); ensure Tailscale is connected and MagicDNS is enabled", ts.FQDN, ts.IPv4)
		}
		host := opts.BindHost
		if host == "" {
			host = ts.IPv4
		}
		if err := ValidateBindHost(host, opts.Mode); err != nil {
			return nil, err
		}
		certFile, keyFile, err := EnsureTailscaleCert(ctx, ts, opts.CertsDir, opts.CmdRunner)
		if err != nil {
			return nil, err
		}
		tlsCfg, err := loadTLSConfig(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		rpid := opts.RPID
		if rpid == "" {
			rpid = ts.FQDN
		}
		origin := opts.RPOrigin
		if origin == "" {
			origin = formatHTTPSOrigin(rpid, opts.Port)
		}
		return &EndpointConfig{
			Mode:          ModeTailscaleCert,
			BindAddr:      net.JoinHostPort(host, fmt.Sprintf("%d", opts.Port)),
			PublicBaseURL: origin,
			RPID:          rpid,
			RPOrigin:      origin,
			TLSConfig:     tlsCfg,
			CertFile:      certFile,
			KeyFile:       keyFile,
			Tailscale:     ts,
		}, nil
	default:
		return nil, fmt.Errorf("unknown tls mode %q (supported: tailscale-cert, tailscale-serve, custom-tls, dev-local)", opts.Mode)
	}
}

// EnsureTailscaleCert loads or provisions a Tailscale Let's Encrypt certificate for ts.FQDN.
func EnsureTailscaleCert(ctx context.Context, ts *TailscaleInfo, certsDir string, runner CommandRunner) (string, string, error) {
	if certsDir == "" {
		return "", "", errors.New("certs directory not specified")
	}
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create certs dir: %w", err)
	}
	certFile := filepath.Join(certsDir, ts.FQDN+".crt")
	keyFile := filepath.Join(certsDir, ts.FQDN+".key")

	if certValidForAtLeast(certFile, keyFile, 7*24*time.Hour) {
		return certFile, keyFile, nil
	}

	if len(ts.CertDomains) == 0 {
		return "", "", TailscaleHTTPSNotEnabledError(ts.FQDN)
	}

	out, err := runner.Run(ctx, "tailscale", "cert", "--cert-file", certFile, "--key-file", keyFile, ts.FQDN)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "https") || strings.Contains(strings.ToLower(msg), "cert") {
			return "", "", fmt.Errorf("%w\ntailscale cert output: %s", TailscaleHTTPSNotEnabledError(ts.FQDN), msg)
		}
		return "", "", fmt.Errorf("tailscale cert %s failed: %w (%s)", ts.FQDN, err, msg)
	}
	_ = os.Chmod(keyFile, 0o600)
	return certFile, keyFile, nil
}

// TailscaleHTTPSNotEnabledError returns an actionable one-step setup instruction.
func TailscaleHTTPSNotEnabledError(fqdn string) error {
	return fmt.Errorf(`Tailscale HTTPS Certificates are not enabled for %s (CertDomains: None).

One-step setup:
  1. Open https://login.tailscale.com/admin/dns and enable "MagicDNS" + "HTTPS Certificates".
  2. Re-run: gatepass serve

Alternatives:
  - Behind tailscale serve proxy:
      tailscale serve --bg https / http://127.0.0.1:8443
      gatepass serve --tls-mode tailscale-serve
  - Local WebAuthn development on this machine:
      gatepass serve --dev-local`, fqdn)
}

func formatHTTPSOrigin(host string, port int) string {
	if port == 443 {
		return "https://" + host
	}
	return fmt.Sprintf("https://%s:%d", host, port)
}

func loadTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS keypair (%s, %s): %w", certFile, keyFile, err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}, nil
}

func certValidForAtLeast(certFile, keyFile string, minRemain time.Duration) bool {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil || len(cert.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return false
	}
	return time.Until(leaf.NotAfter) > minRemain
}
