package approval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/zth0828/gatepass/internal/artifact"
)

func TestApprovalLifecycleAndSingleUseAtomicity(t *testing.T) {
	mgr := NewManager(90 * time.Second)

	req, err := mgr.Create(CreateParams{
		ActionID: "upgrade_flowgate",
		Title:    "Upgrade FlowGate",
		Command:  "/usr/sbin/installer",
		Argv:     []string{"-pkg", "/tmp/a.pkg", "-target", "/"},
		Args:     map[string]string{"pkg_path": "/tmp/a.pkg"},
		Reason:   "Deploy v2.1",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if req.Status != StatusPending || req.PayloadSHA256 == "" || req.ViewToken == "" {
		t.Fatalf("unexpected initial request: %+v", req)
	}

	// View token auth
	if _, err := mgr.GetWithViewToken(req.ID, "wrong-token"); !errors.Is(err, ErrInvalidViewToken) {
		t.Fatalf("expected ErrInvalidViewToken, got %v", err)
	}
	if _, err := mgr.GetWithViewToken(req.ID, req.ViewToken); err != nil {
		t.Fatalf("GetWithViewToken valid: %v", err)
	}

	// Concurrent Approve race: exactly ONE goroutine must win!
	const workers = 10
	var wg sync.WaitGroup
	wins := make(chan int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := mgr.Approve(req.ID, "abcd1234", "Pixel"); err == nil {
				wins <- idx
			}
		}(i)
	}
	wg.Wait()
	close(wins)
	winCount := 0
	for range wins {
		winCount++
	}
	if winCount != 1 {
		t.Fatalf("expected exactly 1 approval winner, got %d", winCount)
	}

	// Subsequent Deny or Approve must fail
	if _, err := mgr.Deny(req.ID, "too late"); !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("expected ErrAlreadyDecided on Deny, got %v", err)
	}

	// Executing -> Completed
	if _, err := mgr.MarkExecuting(req.ID); err != nil {
		t.Fatalf("MarkExecuting: %v", err)
	}
	done, err := mgr.Complete(req.ID, ExecutionResult{Stdout: "ok", ExitCode: 0, DurationMS: 12})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if done.Status != StatusCompleted || done.Result == nil || done.Result.Stdout != "ok" {
		t.Fatalf("unexpected completed state: %+v", done)
	}
}

func TestApprovalTTLExpiryAndWait(t *testing.T) {
	mgr := NewManager(30 * time.Second)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	mgr.SetClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	req, err := mgr.Create(CreateParams{
		ActionID: "restart_service",
		Title:    "Restart",
		TTL:      30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Advance clock past TTL
	mu.Lock()
	now = now.Add(31 * time.Second)
	mu.Unlock()

	if _, err := mgr.Approve(req.ID, "abcd1234", "Phone"); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	got, err := mgr.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusExpired {
		t.Fatalf("expected status expired, got %s", got.Status)
	}
}

func TestApprovalDenyWakesWaiter(t *testing.T) {
	mgr := NewManager(90 * time.Second)
	req, err := mgr.Create(CreateParams{ActionID: "test_act", Title: "Test"})
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		time.Sleep(30 * time.Millisecond)
		_, _ = mgr.Deny(req.ID, "owner rejected")
	}()

	waited, err := mgr.WaitTimeout(context.Background(), req.ID, 2*time.Second)
	if err != nil {
		t.Fatalf("WaitTimeout: %v", err)
	}
	if waited.Status != StatusDenied || waited.DenyReason != "owner rejected" {
		t.Fatalf("expected denied, got %+v", waited)
	}
}

func TestEventDrivenWaitBroadcastAndCancel(t *testing.T) {
	mgr := NewManager(90 * time.Second)
	settledCh := make(chan Status, 2)
	mgr.SetOnSettle(func(r *Request) {
		settledCh <- r.Status
	})

	// 1. Multiple concurrent waiters unblock immediately on Complete
	req, err := mgr.Create(CreateParams{ActionID: "act_multi", Title: "Multi"})
	if err != nil {
		t.Fatal(err)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount=1, got %d", mgr.ActiveCount())
	}

	const waiters = 4
	results := make(chan Status, waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			r, err := mgr.Wait(context.Background(), req.ID)
			if err != nil {
				results <- StatusFailed
				return
			}
			results <- r.Status
		}()
	}

	time.Sleep(20 * time.Millisecond)
	if _, err := mgr.Approve(req.ID, "abcd", "Phone"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.MarkExecuting(req.ID); err != nil {
		t.Fatal(err)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount=1 while executing, got %d", mgr.ActiveCount())
	}
	start := time.Now()
	if _, err := mgr.Complete(req.ID, ExecutionResult{Stdout: "done", ExitCode: 0}); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < waiters; i++ {
		select {
		case st := <-results:
			if st != StatusCompleted {
				t.Fatalf("waiter %d expected completed, got %s", i, st)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("waiter did not unblock immediately after Complete")
		}
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("event-driven Wait took too long (%s), expected immediate wakeup", elapsed)
	}
	if mgr.ActiveCount() != 0 {
		t.Fatalf("expected ActiveCount=0 after Complete, got %d", mgr.ActiveCount())
	}
	select {
	case st := <-settledCh:
		if st != StatusCompleted {
			t.Fatalf("expected onSettle completed, got %s", st)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected onSettle callback")
	}

	// 2. Context cancellation unblocks Wait immediately with context.Canceled
	req2, err := mgr.Create(CreateParams{ActionID: "act_cancel", Title: "Cancel"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	snap, err := mgr.Wait(ctx, req2.ID)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if snap == nil || snap.Status != StatusPending {
		t.Fatalf("expected pending snapshot on cancel, got %+v", snap)
	}

	// 3. Natural TTL expiration wakes Wait immediately
	req3, err := mgr.Create(CreateParams{ActionID: "act_exp", Title: "Expire", TTL: 60 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	wctx, wcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer wcancel()
	expSnap, err := mgr.Wait(wctx, req3.ID)
	if err != nil {
		t.Fatalf("Wait on expiring request failed: %v", err)
	}
	if expSnap.Status != StatusExpired {
		t.Fatalf("expected expired status, got %s", expSnap.Status)
	}
}

func TestPayloadSHA256BindsSummaryReasonAndArtifacts(t *testing.T) {
	hashPayload := func(p ActionPayload) string {
		b, err := p.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}

	base := ActionPayload{
		RequestID: "req_fixed",
		Kind:      "adhoc",
		ActionID:  "adhoc_cmd",
		Title:     "Run script",
		Summary:   "Deploy config script",
		Reason:    "Apply v0.3 settings",
		Risk:      "high",
		Command:   "/usr/bin/python3",
		Argv:      []string{"/tmp/deploy.py"},
		Elevated:  true,
		Artifacts: []artifact.Binding{
			{
				Path:         "/tmp/deploy.py",
				ResolvedPath: "/private/tmp/deploy.py",
				SHA256:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				SizeBytes:    42,
			},
		},
		Host: "test-host",
		OS:   "darwin",
	}
	baseHash := hashPayload(base)

	// Changing summary MUST change payload_sha256
	modSummary := base
	modSummary.Summary = "Tampered summary"
	if hashPayload(modSummary) == baseHash {
		t.Fatal("payload_sha256 did not change when summary changed")
	}

	// Changing reason MUST change payload_sha256
	modReason := base
	modReason.Reason = "Tampered reason"
	if hashPayload(modReason) == baseHash {
		t.Fatal("payload_sha256 did not change when reason changed")
	}

	// Changing artifact sha256 MUST change payload_sha256
	modArtifact := base
	modArtifact.Artifacts = []artifact.Binding{
		{
			Path:         "/tmp/deploy.py",
			ResolvedPath: "/private/tmp/deploy.py",
			SHA256:       "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
			SizeBytes:    42,
		},
	}
	if hashPayload(modArtifact) == baseHash {
		t.Fatal("payload_sha256 did not change when artifact sha256 changed")
	}

	// Verify Manager.Create binds Artifact Snapshots into ActionPayload.Artifacts
	mgr := NewManager(90 * time.Second)
	req, err := mgr.Create(CreateParams{
		Kind:    "adhoc",
		Summary: "Run deploy script",
		Reason:  "Release",
		Command: "/usr/bin/python3",
		Argv:    []string{"/tmp/deploy.py"},
		Artifacts: []artifact.Snapshot{
			{
				Path:         "/tmp/deploy.py",
				ResolvedPath: "/private/tmp/deploy.py",
				SHA256:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				SizeBytes:    42,
				IsText:       true,
				Content:      "print('hi')\n",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Payload.Artifacts) != 1 || req.Payload.Artifacts[0].SHA256 != req.Artifacts[0].SHA256 {
		t.Fatalf("expected artifact binding in payload, got payload=%+v snapshots=%+v", req.Payload.Artifacts, req.Artifacts)
	}
	if req.Payload.Summary != "Run deploy script" {
		t.Fatalf("expected summary in payload, got %q", req.Payload.Summary)
	}
}
