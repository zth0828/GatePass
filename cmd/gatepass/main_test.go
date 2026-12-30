package main

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFormatVersion(t *testing.T) {
	cases := []struct {
		name   string
		v      string
		c      string
		d      string
		goos   string
		goarch string
		want   string
	}{
		{
			name:   "defaults omit commit and date",
			v:      "0.4.0",
			c:      "none",
			d:      "unknown",
			goos:   "darwin",
			goarch: "arm64",
			want:   "gatepass 0.4.0 (darwin/arm64)",
		},
		{
			name:   "empty version falls back to default",
			v:      "",
			c:      "",
			d:      "",
			goos:   "windows",
			goarch: "amd64",
			want:   "gatepass 0.4.0 (windows/amd64)",
		},
		{
			name:   "ldflags metadata included",
			v:      "0.4.1",
			c:      "57abdbe",
			d:      "2026-12-30T00:00:00Z",
			goos:   "darwin",
			goarch: "arm64",
			want:   "gatepass 0.4.1 (darwin/arm64) [commit=57abdbe, date=2026-12-30T00:00:00Z]",
		},
		{
			name:   "commit only",
			v:      "0.4.1",
			c:      "abcdef0",
			d:      "unknown",
			goos:   "windows",
			goarch: "arm64",
			want:   "gatepass 0.4.1 (windows/arm64) [commit=abcdef0]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatVersion(tc.v, tc.c, tc.d, tc.goos, tc.goarch)
			if got != tc.want {
				t.Fatalf("formatVersion() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVersionLDFlagsInjection(t *testing.T) {
	tmp := t.TempDir()
	binName := "gatepass-ver-test"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmp, binName)

	const wantVersion = "0.4.0-test"
	ldflags := "-X main.version=" + wantVersion +
		" -X main.commit=deadbee" +
		" -X main.buildDate=2026-12-30T01:02:03Z" +
		" -X github.com/zth0828/gatepass/internal/mcp.ServerVersion=" + wantVersion
	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build with ldflags failed: %v\n%s", err, string(out))
	}

	verCmd := exec.Command(binPath, "version")
	out, err := verCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("gatepass version failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	want := formatVersion(wantVersion, "deadbee", "2026-12-30T01:02:03Z", runtime.GOOS, runtime.GOARCH)
	if got != want {
		t.Fatalf("gatepass version output = %q, want %q", got, want)
	}

	mcpCmd := exec.Command(binPath, "mcp")
	mcpCmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}` + "\n")
	mcpOut, err := mcpCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("gatepass mcp initialize failed: %v\n%s", err, string(mcpOut))
	}
	var initResp struct {
		Result struct {
			ServerInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(mcpOut))), &initResp); err != nil {
		t.Fatalf("parse gatepass mcp initialize response: %v\nraw: %s", err, string(mcpOut))
	}
	if initResp.Result.ServerInfo.Name != "gatepass" {
		t.Fatalf("MCP serverInfo.name = %q, want %q", initResp.Result.ServerInfo.Name, "gatepass")
	}
	if initResp.Result.ServerInfo.Version != wantVersion {
		t.Fatalf("MCP serverInfo.version = %q, want %q", initResp.Result.ServerInfo.Version, wantVersion)
	}
}
