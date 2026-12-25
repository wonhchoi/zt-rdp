//go:build windows

package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"zt-rdp/internal/protocol"
)

const pipeConnectTimeout = 10 * time.Second

// Supervisor manages the Session-0 SYSTEM-only Named Pipe IPC and self-spawns
// zt-rdp.exe -worker inside the active console session so Lock Screen and UAC
// secure desktops are accessible.
type Supervisor struct {
	log *slog.Logger

	mu      sync.Mutex
	closed  bool
	active  *pipeStream
	onEvent func(event string, data map[string]any)
}

// NewSupervisor creates a Windows Session-0 self-spawning worker supervisor.
func NewSupervisor(log *slog.Logger, onEvent func(event string, data map[string]any)) *Supervisor {
	if log == nil {
		log = slog.Default()
	}
	return &Supervisor{
		log:     log,
		onEvent: onEvent,
	}
}

// NotifySessionChange signals that the active console session changed (logon/logoff/console switch).
func (s *Supervisor) NotifySessionChange() {
	s.mu.Lock()
	active := s.active
	s.mu.Unlock()
	if active != nil {
		active.log.Info("console session changed; closing active worker pipe so session can reattach")
		_ = active.Close()
	}
}

// Open spawns a fresh zt-rdp.exe -worker in the active console session connected over a
// dedicated SYSTEM-only Named Pipe and verifies the client PID matches the spawned child.
func (s *Supervisor) Open(ctx context.Context) (Stream, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("worker supervisor is closed")
	}
	prev := s.active
	s.active = nil
	s.mu.Unlock()
	if prev != nil {
		_ = prev.Close()
	}

	workerExe, err := resolveSelfExecutable()
	if err != nil {
		return nil, err
	}
	sessID := activeConsoleSessionID()
	if sessID == invalidSessionID {
		return nil, errors.New("no active console session available")
	}

	pipeName, err := newPipeName()
	if err != nil {
		return nil, err
	}
	pipeHandle, err := createSystemOnlyNamedPipe(pipeName)
	if err != nil {
		return nil, err
	}

	connectEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(pipeHandle)
		return nil, fmt.Errorf("create overlapped connect event: %w", err)
	}
	defer windows.CloseHandle(connectEvent)

	ol := &windows.Overlapped{HEvent: connectEvent}
	err = windows.ConnectNamedPipe(pipeHandle, ol)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		_ = windows.CloseHandle(pipeHandle)
		return nil, fmt.Errorf("ConnectNamedPipe: %w", err)
	}
	alreadyConnected := errors.Is(err, windows.ERROR_PIPE_CONNECTED)

	procHandle, pid, err := spawnWorkerInSession(workerExe, pipeName, sessID)
	if err != nil {
		if !alreadyConnected {
			cancelAndDrainOverlapped(pipeHandle, ol)
		}
		_ = windows.CloseHandle(pipeHandle)
		return nil, err
	}

	if !alreadyConnected {
		if err := waitPipeConnect(ctx, pipeHandle, connectEvent, ol, pipeConnectTimeout); err != nil {
			_ = windows.TerminateProcess(procHandle, 1)
			_ = windows.CloseHandle(procHandle)
			_ = windows.CloseHandle(pipeHandle)
			return nil, fmt.Errorf("wait for worker pipe connection: %w", err)
		}
	}

	// Authenticate connected client PID matches the worker process we spawned.
	clientPID, err := getNamedPipeClientPID(pipeHandle)
	if err != nil || clientPID != pid {
		_ = windows.DisconnectNamedPipe(pipeHandle)
		_ = windows.TerminateProcess(procHandle, 1)
		_ = windows.CloseHandle(procHandle)
		_ = windows.CloseHandle(pipeHandle)
		return nil, fmt.Errorf("pipe client PID mismatch (expected %d, got %d, err=%v)", pid, clientPID, err)
	}

	s.log.Info("desktop worker connected", "pid", pid, "session_id", sessID)
	if s.onEvent != nil {
		s.onEvent("worker_restart", map[string]any{"pid": pid, "session_id": sessID})
	}

	ps := &pipeStream{
		handle:    pipeHandle,
		proc:      procHandle,
		pid:       pid,
		sessionID: sessID,
		log:       s.log,
		done:      make(chan struct{}),
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ps.Close()
		return nil, errors.New("worker supervisor closed")
	}
	s.active = ps
	s.mu.Unlock()
	return ps, nil
}

// SendSAS triggers a rate-limited Secure Attention Sequence (Ctrl+Alt+Del) from Session 0.
func (s *Supervisor) SendSAS(_ context.Context) error {
	_ = EnsureSoftwareSASPolicy()
	return TriggerSAS()
}

// Close terminates any running worker process and closes the supervisor.
func (s *Supervisor) Close() error {
	s.mu.Lock()
	s.closed = true
	active := s.active
	s.active = nil
	s.mu.Unlock()
	if active != nil {
		return active.Close()
	}
	return nil
}

func cancelAndDrainOverlapped(h windows.Handle, ol *windows.Overlapped) {
	_ = windows.CancelIoEx(h, ol)
	var transferred uint32
	_ = windows.GetOverlappedResult(h, ol, &transferred, true)
}

func waitPipeConnect(ctx context.Context, pipe, evt windows.Handle, ol *windows.Overlapped, timeout time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		w, err := windows.WaitForSingleObject(evt, 100)
		if w == windows.WAIT_OBJECT_0 {
			var transferred uint32
			return windows.GetOverlappedResult(pipe, ol, &transferred, false)
		}
		if w != uint32(windows.WAIT_TIMEOUT) {
			cancelAndDrainOverlapped(pipe, ol)
			return fmt.Errorf("WaitForSingleObject failed: %w", err)
		}
		if waitCtx.Err() != nil {
			cancelAndDrainOverlapped(pipe, ol)
			return waitCtx.Err()
		}
	}
}

type pipeStream struct {
	handle    windows.Handle
	proc      windows.Handle
	pid       uint32
	sessionID uint32
	log       *slog.Logger

	readMu    sync.Mutex
	writeMu   sync.Mutex
	closeOnce sync.Once
	done      chan struct{}
}

func (p *pipeStream) isClosed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *pipeStream) ReadFrame(ctx context.Context) (protocol.Frame, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()
	if p.isClosed() {
		return protocol.Frame{}, io.EOF
	}
	return protocol.ReadFrame(&overlappedPipeIO{handle: p.handle, done: p.done, ctxDone: ctx.Done()})
}

func (p *pipeStream) WriteFrame(ctx context.Context, f protocol.Frame) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.isClosed() {
		return io.ErrClosedPipe
	}
	return protocol.WriteFrame(&overlappedPipeIO{handle: p.handle, done: p.done, ctxDone: ctx.Done()}, f)
}

func (p *pipeStream) Close() error {
	p.closeOnce.Do(func() {
		// Best-effort release all keys with a short bounded timeout before closing the pipe.
		relDone := make(chan struct{})
		relCancel := make(chan struct{})
		go func() {
			defer close(relDone)
			if p.writeMu.TryLock() {
				defer p.writeMu.Unlock()
				_ = protocol.WriteFrame(&overlappedPipeIO{handle: p.handle, done: relCancel}, protocol.Frame{Type: protocol.MsgReleaseAllKeys})
			}
		}()
		select {
		case <-relDone:
		case <-time.After(250 * time.Millisecond):
			close(relCancel)
			<-relDone
		}

		close(p.done)
		_ = windows.CancelIoEx(p.handle, nil)
		// Synchronize with any in-flight ReadFrame/WriteFrame before disconnecting/closing the handle.
		p.readMu.Lock()
		p.writeMu.Lock()
		_ = windows.DisconnectNamedPipe(p.handle)
		_ = windows.CloseHandle(p.handle)
		p.writeMu.Unlock()
		p.readMu.Unlock()
		if w, _ := windows.WaitForSingleObject(p.proc, 1500); w == uint32(windows.WAIT_TIMEOUT) {
			_ = windows.TerminateProcess(p.proc, 0)
			_, _ = windows.WaitForSingleObject(p.proc, 1000)
		}
		_ = windows.CloseHandle(p.proc)
	})
	return nil
}

type overlappedPipeIO struct {
	handle  windows.Handle
	done    <-chan struct{}
	ctxDone <-chan struct{}
}

func (o *overlappedPipeIO) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	evt, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(evt)
	ol := &windows.Overlapped{HEvent: evt}
	var n uint32
	err = windows.ReadFile(o.handle, buf, &n, ol)
	if err == nil {
		return int(n), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
			return 0, io.EOF
		}
		return 0, err
	}
	for {
		w, err := windows.WaitForSingleObject(evt, 100)
		if w == windows.WAIT_OBJECT_0 {
			if err := windows.GetOverlappedResult(o.handle, ol, &n, false); err != nil {
				if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
					return 0, io.EOF
				}
				return 0, err
			}
			if n == 0 {
				return 0, io.EOF
			}
			return int(n), nil
		}
		if w != uint32(windows.WAIT_TIMEOUT) {
			cancelAndDrainOverlapped(o.handle, ol)
			return 0, fmt.Errorf("WaitForSingleObject failed: %w", err)
		}
		if o.done != nil {
			select {
			case <-o.done:
				cancelAndDrainOverlapped(o.handle, ol)
				return 0, io.EOF
			default:
			}
		}
		if o.ctxDone != nil {
			select {
			case <-o.ctxDone:
				cancelAndDrainOverlapped(o.handle, ol)
				return 0, io.EOF
			default:
			}
		}
	}
}

func (o *overlappedPipeIO) Write(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	evt, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(evt)
	ol := &windows.Overlapped{HEvent: evt}
	var n uint32
	err = windows.WriteFile(o.handle, buf, &n, ol)
	if err == nil {
		return int(n), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	for {
		w, err := windows.WaitForSingleObject(evt, 100)
		if w == windows.WAIT_OBJECT_0 {
			if err := windows.GetOverlappedResult(o.handle, ol, &n, false); err != nil {
				return 0, err
			}
			return int(n), nil
		}
		if w != uint32(windows.WAIT_TIMEOUT) {
			cancelAndDrainOverlapped(o.handle, ol)
			return 0, fmt.Errorf("WaitForSingleObject failed: %w", err)
		}
		if o.done != nil {
			select {
			case <-o.done:
				cancelAndDrainOverlapped(o.handle, ol)
				return 0, io.ErrClosedPipe
			default:
			}
		}
		if o.ctxDone != nil {
			select {
			case <-o.ctxDone:
				cancelAndDrainOverlapped(o.handle, ol)
				return 0, io.ErrClosedPipe
			default:
			}
		}
	}
}
