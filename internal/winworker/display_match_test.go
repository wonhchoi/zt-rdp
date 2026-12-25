package winworker

import "testing"

func TestDisplayMatchAndRestoreTimer(t *testing.T) {
	modes := []ModeCandidate{
		{1024, 768, 60},
		{1280, 720, 60},
		{1920, 1080, 30},
		{1920, 1080, 60},
		{2560, 1440, 60},
	}
	if got := SelectBestDisplayMode(modes, 1920, 1080, 60); got != 3 {
		t.Fatalf("expected index 3 (1920x1080@60), got %d", got)
	}
	if got := SelectBestDisplayMode(modes, 1366, 768, 60); got != 1 {
		t.Fatalf("expected index 1 (1280x720@60), got %d", got)
	}
	if got := SelectBestDisplayMode(nil, 1920, 1080, 60); got != -1 {
		t.Fatalf("expected -1 for empty modes, got %d", got)
	}

	timer := NewDisplayRestoreTimer(3000)
	if timer.ShouldRestore(5000) {
		t.Fatal("should not restore without override")
	}
	timer.MarkOverrideActive(ModeCandidate{1920, 1080, 60})
	timer.OnDisconnect(1000)
	if timer.ShouldRestore(3999) {
		t.Fatal("should not restore before grace elapsed")
	}
	if !timer.ShouldRestore(4000) {
		t.Fatal("expected restore at grace deadline")
	}
	timer.OnReconnect()
	if timer.ShouldRestore(10000) {
		t.Fatal("reconnect must cancel pending restore")
	}
}
