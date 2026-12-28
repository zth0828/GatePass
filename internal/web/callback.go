package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/zth0828/gatepass/internal/tlsutil"
)

// ValidateCallbackURL enforces SSRF protection: callback_url may only target
// loopback (127.0.0.1 / ::1 / localhost) or Tailscale (100.64.0.0/10,
// fd7a:115c:a1e0::/48, or *.ts.net). Empty string is allowed (no callback).
func ValidateCallbackURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid callback_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("callback_url scheme %q not allowed (must be http or https)", u.Scheme)
	}
	if u.User != nil {
		return errors.New("callback_url must not contain embedded credentials")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return errors.New("callback_url missing host")
	}
	if !isAllowedCallbackHost(host) {
		return fmt.Errorf("callback_url host %q is not allowed (SSRF protection: only loopback 127.0.0.1/localhost or Tailscale 100.64.0.0/10 / *.ts.net permitted)", host)
	}
	return nil
}

func isAllowedCallbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if strings.HasSuffix(host, ".ts.net") && len(host) > len(".ts.net") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return isAllowedCallbackAddr(addr)
	}
	return false
}

func isAllowedCallbackAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || tlsutil.IsTailscaleIP(addr.String())
}

// DeliverCallback POSTs the sanitized JSON receipt to callbackURL with a 5s
// timeout per attempt and 1 retry on network error or 5xx response.
func DeliverCallback(ctx context.Context, callbackURL string, payload any) error {
	if err := ValidateCallbackURL(callbackURL); err != nil {
		return err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal callback payload: %w", err)
	}

	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(dctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if isAllowedCallbackAddr(ip) {
					return dialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
				}
			}
			return nil, fmt.Errorf("callback destination %q did not resolve to loopback or Tailscale IP", host)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(400 * time.Millisecond):
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, callbackURL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "GatePass-Webhook/0.2")

		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("callback returned HTTP %d", resp.StatusCode)
		if resp.StatusCode < 500 {
			// Do not retry 4xx client errors.
			return lastErr
		}
	}
	return lastErr
}
