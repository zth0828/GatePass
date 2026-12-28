package mcp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"time"

	"github.com/zth0828/gatepass/internal/auth"
	"github.com/zth0828/gatepass/internal/config"
	"github.com/zth0828/gatepass/internal/helper"
	"github.com/zth0828/gatepass/internal/ipc"
	"github.com/zth0828/gatepass/internal/tlsutil"
)

// OnDemandBackend implements Backend with true zero-persistent-background behavior:
//   - Read-only calls (Status, ListActions) inspect local state directly when
//     `gatepass serve` is not running, spawning ZERO background processes.
//   - Write/request calls (SubmitAction, SubmitUAC, SubmitAdhoc, SubmitAddAction)
//     transparently spawn `gatepass serve` on demand (file-locked, idle auto-exit).
type OnDemandBackend struct {
	Paths      config.Paths
	LaunchOpts ipc.LaunchOptions
}

// NewOnDemandBackend constructs a zero-background-process MCP backend.
func NewOnDemandBackend(paths config.Paths, opts ipc.LaunchOptions) *OnDemandBackend {
	return &OnDemandBackend{
		Paths:      paths,
		LaunchOpts: opts,
	}
}

// Status returns live gateway status if running, or performs 0-process local inspection.
func (b *OnDemandBackend) Status(ctx context.Context) (*ipc.StatusResponse, error) {
	if _, st, ok := ipc.TryDialRunning(ctx, b.Paths); ok {
		return st, nil
	}
	return b.inspectLocalStatus(ctx), nil
}

func (b *OnDemandBackend) inspectLocalStatus(ctx context.Context) *ipc.StatusResponse {
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}

	actionsPath := config.ResolveActionsFile("", b.Paths)
	var actionsCfg *config.ActionsConfig
	actionsCount := 0
	actionsErr := ""
	if actionsPath != "" {
		if loaded, err := config.LoadActions(actionsPath); err == nil {
			actionsCfg = loaded
			actionsCount = len(loaded.ForPlatform(runtime.GOOS))
		} else {
			actionsErr = err.Error()
			log.Printf("gatepass status: failed to load actions config %s: %v", actionsPath, err)
		}
	}

	passkeys := 0
	if store, err := auth.NewStore(b.Paths.CredentialsFile()); err == nil {
		passkeys = store.Count()
	}
	sysCreds := config.SystemCredentialsFile()
	if _, err := os.Stat(sysCreds); err == nil {
		if sysStore, err := auth.NewStore(sysCreds); err == nil && sysStore.Count() > passkeys {
			passkeys = sysStore.Count()
		}
	}

	execImpl := helper.NewDefaultExecutor(actionsPath, actionsCfg)
	helperOK, helperMode := execImpl.HelperAvailable()

	tsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	publicURL := ""
	rpID := ""
	tlsMode := string(tlsutil.ModeTailscaleCert)
	if ts, err := tlsutil.DetectTailscale(tsCtx, nil); err == nil && ts != nil && ts.FQDN != "" {
		rpID = ts.FQDN
		publicURL = fmt.Sprintf("https://%s:%d", ts.FQDN, config.DefaultPort)
	}

	return &ipc.StatusResponse{
		OK:               true,
		GatewayRunning:   false,
		GatewayMode:      "on-demand",
		Host:             host,
		OS:               runtime.GOOS,
		TLSMode:          tlsMode,
		PublicBaseURL:    publicURL,
		RPID:             rpID,
		EnrolledPasskeys: passkeys,
		HelperAvailable:  helperOK,
		HelperMode:       helperMode,
		ActionsLoaded:    actionsCount,
		ActionsPath:      actionsPath,
		ActionsError:     actionsErr,
	}
}

// ListActions returns live actions if the gateway is running, or reads actions.yaml
// directly from disk with zero background processes spawned.
func (b *OnDemandBackend) ListActions(ctx context.Context) ([]ipc.ActionSummary, error) {
	if client, _, ok := ipc.TryDialRunning(ctx, b.Paths); ok {
		return client.ListActions(ctx)
	}
	actionsPath := config.ResolveActionsFile("", b.Paths)
	if actionsPath == "" {
		return []ipc.ActionSummary{}, nil
	}
	cfg, err := config.LoadActions(actionsPath)
	if err != nil {
		return nil, err
	}
	specs := cfg.ForPlatform(runtime.GOOS)
	out := make([]ipc.ActionSummary, 0, len(specs))
	for _, s := range specs {
		out = append(out, ipc.ActionSummary{
			ID:             s.ID,
			Title:          s.Title,
			Description:    s.Description,
			Risk:           s.Risk,
			Platform:       s.Platform,
			RequiresHelper: s.RequiresHelper,
			Params:         s.Params,
		})
	}
	return out, nil
}

func (b *OnDemandBackend) SubmitAction(ctx context.Context, req ipc.SubmitActionRequest) (*ipc.RequestResponse, error) {
	client, err := ipc.EnsureRunning(ctx, b.Paths, b.LaunchOpts)
	if err != nil {
		return nil, err
	}
	return client.SubmitAction(ctx, req)
}

func (b *OnDemandBackend) SubmitUAC(ctx context.Context, req ipc.SubmitUACRequest) (*ipc.RequestResponse, error) {
	client, err := ipc.EnsureRunning(ctx, b.Paths, b.LaunchOpts)
	if err != nil {
		return nil, err
	}
	return client.SubmitUAC(ctx, req)
}

func (b *OnDemandBackend) SubmitAdhoc(ctx context.Context, req ipc.SubmitAdhocRequest) (*ipc.RequestResponse, error) {
	client, err := ipc.EnsureRunning(ctx, b.Paths, b.LaunchOpts)
	if err != nil {
		return nil, err
	}
	return client.SubmitAdhoc(ctx, req)
}

func (b *OnDemandBackend) SubmitAddAction(ctx context.Context, req ipc.SubmitAddActionRequest) (*ipc.RequestResponse, error) {
	client, err := ipc.EnsureRunning(ctx, b.Paths, b.LaunchOpts)
	if err != nil {
		return nil, err
	}
	return client.SubmitAddAction(ctx, req)
}

func (b *OnDemandBackend) CheckRequest(ctx context.Context, requestID string) (*ipc.RequestResponse, error) {
	client, _, ok := ipc.TryDialRunning(ctx, b.Paths)
	if !ok {
		return nil, errors.New("gatepass gateway is not running (no active approval requests)")
	}
	return client.CheckRequest(ctx, requestID)
}

func (b *OnDemandBackend) WaitRequest(ctx context.Context, requestID string, timeout time.Duration) (*ipc.RequestResponse, error) {
	client, _, ok := ipc.TryDialRunning(ctx, b.Paths)
	if !ok {
		return nil, errors.New("gatepass gateway is not running (no active approval requests)")
	}
	return client.WaitRequest(ctx, requestID, timeout)
}
