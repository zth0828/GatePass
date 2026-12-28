//go:build windows

package secdesk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/config"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// pipeSDDL grants full access to LocalSystem (SY) and read/write data only
// (no FILE_CREATE_PIPE_INSTANCE) to interactive users (IU). Every connection
// is additionally verified to originate from the active console session.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;0x00100083;;;IU)"

// RunService runs the GatePassSecDesk Windows service (or in foreground when invoked manually).
func RunService(actionsConfigPath string) error {
	logTo()
	if actionsConfigPath == "" {
		actionsConfigPath = config.SystemActionsFile()
	}
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	b := newBroker(actionsConfigPath)
	if !isSvc {
		return b.serve(make(chan struct{}))
	}
	return svc.Run(ServiceName, &serviceHandler{b: b})
}

func logTo() {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	dir := filepath.Join(pd, "GatePass")
	if os.MkdirAll(dir, 0o755) != nil {
		return
	}
	p := filepath.Join(dir, "secdesk-service.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		_ = os.Rename(p, p+".1")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		log.SetOutput(f)
	}
}

type serviceHandler struct{ b *broker }

func (h *serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- h.b.serve(stop) }()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				close(stop)
				h.b.stopAgent()
				return false, 0
			}
		case err := <-done:
			log.Printf("secdesk-service: %v", err)
			h.b.stopAgent()
			return false, 1
		}
	}
}

type broker struct {
	mu          sync.Mutex
	actionsPath string
	agent       *agentProc
	lastErr     time.Time
}

type agentProc struct {
	session uint32
	proc    windows.Handle
	in      *os.File
	out     *bufio.Reader
}

func newBroker(actionsPath string) *broker {
	return &broker{actionsPath: actionsPath}
}

func (b *broker) serve(stop chan struct{}) error {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	name, _ := windows.UTF16PtrFromString(PipeName)
	first := true
	log.Printf("secdesk-service: serving %s (pid %d)", PipeName, os.Getpid())
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		const pipeAccessDuplex, firstInstance = 0x3, 0x00080000
		const pipeRejectRemote = 0x8
		flags := uint32(pipeAccessDuplex)
		if first {
			flags |= firstInstance
		}
		h, err := windows.CreateNamedPipe(
			name,
			flags,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|pipeRejectRemote,
			windows.PIPE_UNLIMITED_INSTANCES,
			1<<20,
			64<<10,
			0,
			sa,
		)
		if err != nil {
			if first {
				return fmt.Errorf("create pipe: %w", err)
			}
			log.Printf("secdesk-service: create pipe: %v", err)
			time.Sleep(time.Second)
			continue
		}
		first = false
		if err := windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
			windows.CloseHandle(h)
			continue
		}
		go b.handleClient(h)
	}
}

func (b *broker) handleClient(h windows.Handle) {
	f := os.NewFile(uintptr(h), PipeName)
	defer func() {
		_ = windows.FlushFileBuffers(h)
		_ = windows.DisconnectNamedPipe(h)
		f.Close()
	}()
	var pid, session uint32
	if windows.GetNamedPipeClientProcessId(h, &pid) != nil || windows.ProcessIdToSessionId(pid, &session) != nil {
		return
	}
	if session != windows.WTSGetActiveConsoleSessionId() {
		log.Printf("secdesk-service: refused pid %d from non-console session %d", pid, session)
		_ = WriteReply(f, nil, errors.New("not the console session"))
		return
	}
	r := bufio.NewReaderSize(f, 64<<10)
	w := bufio.NewWriterSize(f, 1<<20)
	for {
		op, body, err := ReadRequest(r)
		if err != nil {
			return
		}
		if windows.WTSGetActiveConsoleSessionId() != session {
			_ = WriteReply(w, nil, errors.New("console session changed"))
			_ = w.Flush()
			return
		}
		var reply []byte
		switch op {
		case OpSAS:
			err = sendSAS()
		case OpExecAction:
			reply, err = b.execAllowlistedAction(body)
		case OpExecAdhoc:
			reply, err = b.execAdhocCommand(body)
		case OpAddAction:
			reply, err = b.addAllowlistAction(body)
		default:
			reply, err = b.forward(op, body)
		}
		if WriteReply(w, reply, err) != nil || w.Flush() != nil {
			return
		}
	}
}

func (b *broker) execAllowlistedAction(body []byte) ([]byte, error) {
	req, err := DecodeExecActionRequest(body)
	if err != nil {
		return nil, err
	}
	cfg, err := config.LoadActions(b.actionsPath)
	if err != nil {
		return nil, fmt.Errorf("load actions config %s: %w", b.actionsPath, err)
	}
	spec, ok := cfg.Find(req.ActionID)
	if !ok {
		return nil, fmt.Errorf("action %q is not allowlisted", req.ActionID)
	}
	if spec.Platform != "any" && spec.Platform != "windows" {
		return nil, fmt.Errorf("action %q is not permitted on windows", req.ActionID)
	}
	if spec.BinarySHA256 != "" {
		if err := config.VerifyFileSHA256(spec.Command, spec.BinarySHA256); err != nil {
			return nil, fmt.Errorf("binary integrity check failed: %w", err)
		}
	}
	argv, _, err := spec.ResolveArgs(req.Args)
	if err != nil {
		return nil, err
	}
	if err := artifact.VerifyBindings(req.ExpectedArtifacts); err != nil {
		return ExecActionResponse{
			ExitCode: 1,
			Error:    err.Error(),
		}.Encode()
	}
	timeout := time.Duration(spec.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, spec.Command, argv...)
	if spec.WorkingDir != "" {
		cmd.Dir = spec.WorkingDir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	resp := ExecActionResponse{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: time.Since(start).Milliseconds(),
	}
	if runErr != nil {
		resp.Error = runErr.Error()
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			resp.ExitCode = exitErr.ExitCode()
		} else {
			resp.ExitCode = 1
		}
	}
	return resp.Encode()
}

func (b *broker) execAdhocCommand(body []byte) ([]byte, error) {
	req, err := DecodeExecAdhocRequest(body)
	if err != nil {
		return nil, err
	}
	cfg, err := config.LoadActions(b.actionsPath)
	if err != nil {
		return nil, fmt.Errorf("load actions config %s: %w", b.actionsPath, err)
	}
	if !cfg.AllowAdhoc {
		return nil, errors.New("elevated ad-hoc commands are disabled in actions.yaml (set allow_adhoc: true)")
	}
	if err := config.ValidateAdhocCommand(req.Command, req.Argv, req.WorkingDir); err != nil {
		return nil, err
	}
	if err := artifact.VerifyBindings(req.ExpectedArtifacts); err != nil {
		return ExecActionResponse{
			ExitCode: 1,
			Error:    err.Error(),
		}.Encode()
	}
	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, req.Command, req.Argv...)
	if req.WorkingDir != "" {
		cmd.Dir = req.WorkingDir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	resp := ExecActionResponse{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: time.Since(start).Milliseconds(),
	}
	if runErr != nil {
		resp.Error = runErr.Error()
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			resp.ExitCode = exitErr.ExitCode()
		} else {
			resp.ExitCode = 1
		}
	}
	return resp.Encode()
}

func (b *broker) addAllowlistAction(body []byte) ([]byte, error) {
	req, err := DecodeAddActionRequest(body)
	if err != nil {
		return nil, err
	}
	cfg, err := config.LoadActions(b.actionsPath)
	if err != nil {
		return nil, fmt.Errorf("load actions config %s: %w", b.actionsPath, err)
	}
	if !cfg.AllowAddAction {
		return nil, errors.New("adding new allowlist rules is disabled in actions.yaml (set allow_add_action: true)")
	}
	start := time.Now()
	if _, err := config.AppendActionAtomic(b.actionsPath, req.Action); err != nil {
		return nil, err
	}
	resp := ExecActionResponse{
		Stdout:     fmt.Sprintf("Added allowlist action %q to %s", req.Action.ID, b.actionsPath),
		ExitCode:   0,
		DurationMS: time.Since(start).Milliseconds(),
	}
	return resp.Encode()
}

var pSendSAS = windows.NewLazySystemDLL("sas.dll").NewProc("SendSAS")

func sendSAS() error {
	if err := pSendSAS.Find(); err != nil {
		return err
	}
	pSendSAS.Call(0)
	return nil
}

func (b *broker) forward(op byte, body []byte) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for try := 0; ; try++ {
		a, err := b.agentLocked()
		if err != nil {
			return nil, err
		}
		reply, err := a.call(op, body)
		var remote *ErrRemote
		if err == nil || errors.As(err, &remote) {
			return reply, err
		}
		log.Printf("secdesk-service: agent (session %d): %v", a.session, err)
		b.killLocked()
		if try > 0 {
			return nil, err
		}
	}
}

func (a *agentProc) call(op byte, body []byte) ([]byte, error) {
	if err := WriteRequest(a.in, op, body); err != nil {
		return nil, err
	}
	return ReadReply(a.out)
}

func (b *broker) stopAgent() {
	b.mu.Lock()
	b.killLocked()
	b.mu.Unlock()
}

func (b *broker) killLocked() {
	if b.agent == nil {
		return
	}
	a := b.agent
	b.agent = nil
	a.in.Close()
	if ev, _ := windows.WaitForSingleObject(a.proc, 500); ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(a.proc, 1)
	}
	windows.CloseHandle(a.proc)
}

func (b *broker) agentLocked() (*agentProc, error) {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0xFFFFFFFF {
		return nil, errors.New("no active console session")
	}
	if a := b.agent; a != nil {
		if a.session == session {
			if ev, _ := windows.WaitForSingleObject(a.proc, 0); ev == uint32(windows.WAIT_TIMEOUT) {
				return a, nil
			}
		}
		b.killLocked()
	}
	if wait := time.Until(b.lastErr.Add(time.Second)); wait > 0 {
		time.Sleep(wait)
	}
	a, err := startAgent(session)
	if err != nil {
		b.lastErr = time.Now()
		return nil, fmt.Errorf("start secdesk-agent in session %d: %w", session, err)
	}
	reply, err := a.call(OpHello, nil)
	if err != nil || len(reply) < 8 || binary.LittleEndian.Uint32(reply) != Version {
		b.agent = a
		b.killLocked()
		b.lastErr = time.Now()
		if err == nil {
			err = errors.New("secdesk-agent speaks another protocol version")
		}
		return nil, fmt.Errorf("secdesk-agent in session %d: %w", session, err)
	}
	log.Printf("secdesk-service: agent up in session %d", session)
	b.agent = a
	return a, nil
}

func startAgent(session uint32) (*agentProc, error) {
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &self); err != nil {
		return nil, err
	}
	defer self.Close()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		return nil, err
	}
	defer tok.Close()
	if err := windows.SetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), 4); err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	inherit := &windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, inherit, 64<<10); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outR, &outW, inherit, 1<<20); err != nil {
		windows.CloseHandle(inR)
		windows.CloseHandle(inW)
		return nil, err
	}
	_ = windows.SetHandleInformation(inW, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(outR, windows.HANDLE_FLAG_INHERIT, 0)
	nul, _ := windows.CreateFile(windows.StringToUTF16Ptr("NUL"), windows.GENERIC_WRITE, windows.FILE_SHARE_WRITE, inherit, windows.OPEN_EXISTING, 0, 0)

	si := &windows.StartupInfo{
		Cb:        uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop:   windows.StringToUTF16Ptr(`winsta0\default`),
		Flags:     windows.STARTF_USESTDHANDLES,
		StdInput:  inR,
		StdOutput: outW,
		StdErr:    nul,
	}
	cmd := windows.StringToUTF16Ptr(syscall.EscapeArg(exe) + " secdesk-agent")
	var pi windows.ProcessInformation
	const createNoWindow = 0x08000000
	err = windows.CreateProcessAsUser(tok, nil, cmd, nil, nil, true, createNoWindow|windows.CREATE_UNICODE_ENVIRONMENT, nil, nil, si, &pi)
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	if nul != 0 {
		windows.CloseHandle(nul)
	}
	if err != nil {
		windows.CloseHandle(inW)
		windows.CloseHandle(outR)
		return nil, err
	}
	windows.CloseHandle(pi.Thread)
	return &agentProc{
		session: session,
		proc:    pi.Process,
		in:      os.NewFile(uintptr(inW), "agent-in"),
		out:     bufio.NewReaderSize(os.NewFile(uintptr(outR), "agent-out"), 1<<20),
	}, nil
}

var _ io.Reader = (*bufio.Reader)(nil)
