package tlsutil

import (
	"context"
	"strings"
	"testing"
)

type mockRunner struct {
	out []byte
	err error
}

func (m mockRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return m.out, m.err
}

const sampleTSStatusNoCerts = `{
  "BackendState": "Running",
  "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::1"],
  "CertDomains": [],
  "Self": {
    "HostName": "example-host",
    "DNSName": "example-host.example-tailnet.ts.net.",
    "TailscaleIPs": ["100.64.0.10"]
  }
}`

func TestValidateBindHost(t *testing.T) {
	// Never allow 0.0.0.0 or ::
	for _, bad := range []string{"", "0.0.0.0", "::", "[::]", "192.168.1.5", "8.8.8.8"} {
		if err := ValidateBindHost(bad, ModeTailscaleCert); err == nil {
			t.Fatalf("expected bind host %q to be rejected", bad)
		}
	}
	if err := ValidateBindHost("100.64.0.10", ModeTailscaleCert); err != nil {
		t.Fatalf("expected tailscale IP to be accepted: %v", err)
	}
	if err := ValidateBindHost("127.0.0.1", ModeDevLocal); err != nil {
		t.Fatalf("expected 127.0.0.1 in dev-local: %v", err)
	}
	if err := ValidateBindHost("100.64.0.10", ModeDevLocal); err == nil {
		t.Fatal("dev-local must require loopback")
	}
}

func TestResolveEndpointModes(t *testing.T) {
	ctx := context.Background()

	// dev-local
	ep, err := ResolveEndpoint(ctx, Options{Mode: ModeDevLocal, Port: 8443})
	if err != nil {
		t.Fatalf("dev-local: %v", err)
	}
	if ep.BindAddr != "127.0.0.1:8443" || ep.RPID != "localhost" || ep.RPOrigin != "http://localhost:8443" {
		t.Fatalf("unexpected dev-local endpoint: %+v", ep)
	}

	// tailscale-serve
	ep, err = ResolveEndpoint(ctx, Options{
		Mode:      ModeTailscaleServe,
		Port:      8443,
		CmdRunner: mockRunner{out: []byte(sampleTSStatusNoCerts)},
	})
	if err != nil {
		t.Fatalf("tailscale-serve: %v", err)
	}
	if ep.BindAddr != "127.0.0.1:8443" || ep.RPID != "example-host.example-tailnet.ts.net" || ep.RPOrigin != "https://example-host.example-tailnet.ts.net" {
		t.Fatalf("unexpected tailscale-serve endpoint: %+v", ep)
	}

	// tailscale-cert without CertDomains returns actionable instruction
	_, err = ResolveEndpoint(ctx, Options{
		Mode:      ModeTailscaleCert,
		Port:      8443,
		CertsDir:  t.TempDir(),
		CmdRunner: mockRunner{out: []byte(sampleTSStatusNoCerts)},
	})
	if err == nil || !strings.Contains(err.Error(), "https://login.tailscale.com/admin/dns") {
		t.Fatalf("expected actionable Tailscale HTTPS setup error, got: %v", err)
	}
}
