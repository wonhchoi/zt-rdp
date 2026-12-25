package winworker

import "math"

// ModeCandidate represents one supported display resolution and refresh rate.
type ModeCandidate struct {
	Width     int
	Height    int
	RefreshHz int
}

// SelectBestDisplayMode picks the best mode matching (targetW, targetH) preferring targetHz.
// Priority: exact resolution -> matching aspect ratio -> closest area fit -> closest refresh rate.
func SelectBestDisplayMode(modes []ModeCandidate, targetW, targetH, targetHz int) int {
	if len(modes) == 0 || targetW <= 0 || targetH <= 0 {
		return -1
	}
	targetAspect := float64(targetW) / float64(targetH)
	targetArea := int64(targetW) * int64(targetH)

	bestIdx := -1
	bestTier := 99
	var bestDist int64 = math.MaxInt64
	bestHzDiff := math.MaxInt

	for i, m := range modes {
		if m.Width <= 0 || m.Height <= 0 {
			continue
		}
		aspect := float64(m.Width) / float64(m.Height)
		exact := m.Width == targetW && m.Height == targetH
		sameAspect := math.Abs(aspect-targetAspect) < 0.02

		tier := 2
		if exact {
			tier = 0
		} else if sameAspect {
			tier = 1
		}

		area := int64(m.Width) * int64(m.Height)
		dist := area - targetArea
		if dist < 0 {
			dist = -dist
		}
		if exact {
			dist = 0
		}
		hzDiff := m.RefreshHz - targetHz
		if hzDiff < 0 {
			hzDiff = -hzDiff
		}

		if tier < bestTier ||
			(tier == bestTier && dist < bestDist) ||
			(tier == bestTier && dist == bestDist && hzDiff < bestHzDiff) {
			bestIdx = i
			bestTier = tier
			bestDist = dist
			bestHzDiff = hzDiff
		}
	}
	return bestIdx
}

// DisplayRestoreTimer tracks temporary resolution overrides and a disconnect grace period.
type DisplayRestoreTimer struct {
	graceMs        uint64
	hasOverride    bool
	restorePending bool
	disconnectMs   uint64
	original       ModeCandidate
}

func NewDisplayRestoreTimer(graceMs uint64) *DisplayRestoreTimer {
	return &DisplayRestoreTimer{graceMs: graceMs}
}

func (t *DisplayRestoreTimer) MarkOverrideActive(original ModeCandidate) {
	if !t.hasOverride {
		t.original = original
		t.hasOverride = true
	}
	t.restorePending = false
}

func (t *DisplayRestoreTimer) ClearOverride() {
	t.hasOverride = false
	t.restorePending = false
}

func (t *DisplayRestoreTimer) OnDisconnect(nowMs uint64) {
	if !t.hasOverride {
		return
	}
	t.restorePending = true
	t.disconnectMs = nowMs
}

func (t *DisplayRestoreTimer) OnReconnect() {
	t.restorePending = false
}

func (t *DisplayRestoreTimer) ShouldRestore(nowMs uint64) bool {
	if !t.hasOverride || !t.restorePending {
		return false
	}
	return nowMs >= t.disconnectMs && nowMs-t.disconnectMs >= t.graceMs
}

func (t *DisplayRestoreTimer) HasOverride() bool          { return t.hasOverride }
func (t *DisplayRestoreTimer) OriginalMode() ModeCandidate { return t.original }
