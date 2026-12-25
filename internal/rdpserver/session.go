package rdpserver

import (
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"zt-rdp/internal/audit"
	"zt-rdp/internal/protocol"
)

const (
	videoQueueCap = 32
	ctrlQueueCap  = 64
)

type activeSession struct {
	id      string
	cancel  context.CancelFunc
	ch      ssh.Channel
	ctrlOut chan protocol.Frame
	done    chan struct{}
}

func findExtByPrefix(exts map[string]string, preferredKey, prefix string) string {
	if v := strings.TrimSpace(exts[preferredKey]); v != "" {
		return v
	}
	var matches []string
	for k, v := range exts {
		if strings.HasPrefix(k, prefix) && strings.TrimSpace(v) != "" {
			matches = append(matches, k)
		}
	}
	if len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	return strings.TrimSpace(exts[matches[0]])
}

func metaFromSSHConn(sConn *ssh.ServerConn) audit.AuditMeta {
	exts := map[string]string{}
	if sConn.Permissions != nil && sConn.Permissions.Extensions != nil {
		exts = sConn.Permissions.Extensions
	}
	return audit.AuditMeta{
		SessionID:   findExtByPrefix(exts, extSessionID, "session-id@"),
		SSOUser:     findExtByPrefix(exts, extSSOUser, "sso-user@"),
		SSOGroups:   findExtByPrefix(exts, extSSOGroups, "sso-groups@"),
		Principal:   sConn.User(),
		SourceIP:    findExtByPrefix(exts, extSourceIP, "source-ip@"),
		BastionAddr: remoteAddrString(sConn.RemoteAddr()),
		KeyID:       exts[permCertKeyID],
	}
}

func (s *Server) handleSession(ctx context.Context, sConn *ssh.ServerConn, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()

	// Wait strictly for subsystem "zt-rdp" with a bounded handshake timeout.
	subsystemOK := false
	subTimer := time.NewTimer(defaultHandshakeTimeout)
	defer subTimer.Stop()
waitSubsystem:
	for {
		select {
		case <-ctx.Done():
			return
		case <-subTimer.C:
			return
		case req, ok := <-reqs:
			if !ok {
				break waitSubsystem
			}
			if req.Type != "subsystem" {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			var sub struct {
				Name string
			}
			if err := ssh.Unmarshal(req.Payload, &sub); err != nil || sub.Name != SubsystemName {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			subsystemOK = true
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			break waitSubsystem
		}
	}
	if !subsystemOK {
		return
	}

	// Reject any further channel requests in the background.
	go ssh.DiscardRequests(reqs)

	meta := metaFromSSHConn(sConn)
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ctrlOut := make(chan protocol.Frame, ctrlQueueCap)
	videoOut := make(chan protocol.Frame, videoQueueCap)
	sessDone := make(chan struct{})
	defer close(sessDone)

	// Single active controller: cleanly displace any existing session via its own writer goroutine.
	mine := &activeSession{id: meta.SessionID, cancel: cancel, ch: ch, ctrlOut: ctrlOut, done: sessDone}
	s.activeMu.Lock()
	prev := s.activeSession
	s.activeSession = mine
	s.activeMu.Unlock()
	if prev != nil {
		s.log.Info("displacing previous remote desktop session", "old_session_id", prev.id, "new_session_id", meta.SessionID)
		if errFrame, err := protocol.EncodeJSON(protocol.MsgError, protocol.ErrorPayload{
			Code:    "session-replaced",
			Message: "Another viewer took control of this desktop.",
		}); err == nil {
			select {
			case prev.ctrlOut <- errFrame:
				// Brief best-effort window for prev writer goroutine to flush session-replaced.
				time.Sleep(25 * time.Millisecond)
			case <-prev.done:
			default:
			}
		}
		prev.cancel()
		_ = prev.ch.Close()
	}
	defer func() {
		s.activeMu.Lock()
		if s.activeSession == mine {
			s.activeSession = nil
		}
		s.activeMu.Unlock()
	}()

	wStream, err := s.backend.Open(sessCtx)
	if err != nil {
		s.log.Error("failed to open desktop worker session", "session_id", meta.SessionID, "error", err)
		if errFrame, encErr := protocol.EncodeJSON(protocol.MsgError, protocol.ErrorPayload{
			Code:    "worker-unavailable",
			Message: "Desktop worker unavailable: " + err.Error(),
		}); encErr == nil {
			_ = protocol.WriteFrame(ch, errFrame)
		}
		return
	}
	var closeWorkerOnce sync.Once
	closeWorker := func() {
		closeWorkerOnce.Do(func() {
			// Ensure no keys remain stuck on disconnect before tearing down worker stream.
			relCtx, relCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			_ = wStream.WriteFrame(relCtx, protocol.Frame{Type: protocol.MsgReleaseAllKeys})
			relCancel()
			_ = wStream.Close()
		})
	}
	defer closeWorker()

	startedAt := time.Now().UTC()
	_ = s.audit.Log(audit.EventSessionStart, meta, map[string]any{
		"subsystem": SubsystemName,
	})

	var (
		framesSent    atomic.Uint64
		framesDropped atomic.Uint64
		needKeyframe  atomic.Bool
		endReasonMu   sync.Mutex
		endReason     = "closed"
	)
	setEndReason := func(r string) {
		endReasonMu.Lock()
		if endReason == "closed" {
			endReason = r
		}
		endReasonMu.Unlock()
	}

	workerWrite := func(f protocol.Frame) error {
		return wStream.WriteFrame(sessCtx, f)
	}

	var wg sync.WaitGroup

	// Goroutine 1: writer to SSH channel (control frames prioritized over video frames).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-sessCtx.Done():
				return
			case f := <-ctrlOut:
				if err := protocol.WriteFrame(ch, f); err != nil {
					setEndReason("client_write_error")
					cancel()
					return
				}
			default:
				select {
				case <-sessCtx.Done():
					return
				case f := <-ctrlOut:
					if err := protocol.WriteFrame(ch, f); err != nil {
						setEndReason("client_write_error")
						cancel()
						return
					}
				case f := <-videoOut:
					if err := protocol.WriteFrame(ch, f); err != nil {
						setEndReason("client_write_error")
						cancel()
						return
					}
					framesSent.Add(1)
				}
			}
		}
	}()

	// Goroutine 2: read from worker stream and route to SSH channel.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			f, err := wStream.ReadFrame(sessCtx)
			if err != nil {
				if sessCtx.Err() == nil && !errors.Is(err, io.EOF) {
					s.log.Warn("worker stream read error", "session_id", meta.SessionID, "error", err)
					setEndReason("worker_error")
				} else if sessCtx.Err() == nil {
					setEndReason("worker_closed")
				}
				cancel()
				return
			}
			if f.Type == protocol.MsgClipboardSet {
				_ = s.audit.Log(audit.EventClipboardSync, meta, map[string]any{
					"direction": "host_to_client",
					"bytes":     len(f.Payload),
				})
			}
			if f.Type == protocol.MsgVideoFrame {
				// If we previously dropped a non-keyframe due to backpressure, ask for a fresh IDR once queue has headroom.
				if needKeyframe.Load() && len(videoOut) < videoQueueCap/2 {
					if needKeyframe.CompareAndSwap(true, false) {
						_ = workerWrite(protocol.Frame{Type: protocol.MsgRequestKeyframe})
					}
				}
				select {
				case videoOut <- f:
				default:
					if !protocol.IsKeyframe(f) {
						framesDropped.Add(1)
						needKeyframe.Store(true)
						continue
					}
					// For keyframes, drop oldest queued frame and enqueue the keyframe.
					select {
					case <-videoOut:
						framesDropped.Add(1)
					default:
					}
					select {
					case videoOut <- f:
					default:
						framesDropped.Add(1)
						needKeyframe.Store(true)
					}
				}
				continue
			}

			select {
			case ctrlOut <- f:
			case <-sessCtx.Done():
				return
			}
		}
	}()

	// Main loop: read from SSH channel (viewer -> agent/worker).
	for {
		f, err := protocol.ReadFrame(ch)
		if err != nil {
			if sessCtx.Err() == nil && !errors.Is(err, io.EOF) {
				s.log.Debug("client stream read error", "session_id", meta.SessionID, "error", err)
				setEndReason("client_read_error")
			}
			break
		}

		switch f.Type {
		case protocol.MsgSendSAS:
			sasErr := s.backend.SendSAS(sessCtx)
			auditData := map[string]any{"ok": sasErr == nil}
			if sasErr != nil {
				auditData["error"] = sasErr.Error()
				if ef, e := protocol.EncodeJSON(protocol.MsgError, protocol.ErrorPayload{
					Code:    "sas-failed",
					Message: sasErr.Error(),
				}); e == nil {
					select {
					case ctrlOut <- ef:
					case <-sessCtx.Done():
					}
				}
			}
			_ = s.audit.Log(audit.EventSASTriggered, meta, auditData)
			continue

		case protocol.MsgStreamConfig:
			var sc protocol.StreamConfigPayload
			if err := protocol.DecodeJSON(f, &sc); err == nil {
				if sc.DisplayID != "" {
					_ = s.audit.Log(audit.EventDisplaySwitch, meta, map[string]any{
						"display_id": sc.DisplayID,
					})
				}
				if sc.MatchResolution != nil {
					_ = s.audit.Log(audit.EventResolutionMatch, meta, map[string]any{
						"enabled":       *sc.MatchResolution,
						"target_width":  sc.TargetWidth,
						"target_height": sc.TargetHeight,
					})
				}
			}

		case protocol.MsgClipboardSet:
			if len(f.Payload) > protocol.MaxClipboardBytes {
				if ef, e := protocol.EncodeJSON(protocol.MsgError, protocol.ErrorPayload{
					Code:    "clipboard-too-large",
					Message: "Clipboard payload exceeds 1 MiB limit.",
				}); e == nil {
					select {
					case ctrlOut <- ef:
					case <-sessCtx.Done():
					}
				}
				continue
			}
			// Never log clipboard content — only direction and byte length.
			_ = s.audit.Log(audit.EventClipboardSync, meta, map[string]any{
				"direction": "client_to_host",
				"bytes":     len(f.Payload),
			})

		case protocol.MsgVirtualDisplay:
			var vd protocol.VirtualDisplayPayload
			if err := protocol.DecodeJSON(f, &vd); err == nil {
				_ = s.audit.Log(audit.EventVirtualDisplay, meta, map[string]any{
					"action":     vd.Action,
					"id":         vd.ID,
					"width":      vd.Width,
					"height":     vd.Height,
					"refresh_hz": vd.RefreshHz,
				})
			}
		}

		if err := workerWrite(f); err != nil {
			setEndReason("worker_write_error")
			break
		}
	}

	cancel()
	// Close worker stream before waiting so ReadFrame always unblocks even on non-ctx-aware backends.
	closeWorker()
	wg.Wait()

	endReasonMu.Lock()
	reason := endReason
	endReasonMu.Unlock()

	_ = s.audit.Log(audit.EventSessionEnd, meta, map[string]any{
		"duration_ms":    time.Since(startedAt).Milliseconds(),
		"frames_sent":    framesSent.Load(),
		"frames_dropped": framesDropped.Load(),
		"reason":         reason,
	})
}
