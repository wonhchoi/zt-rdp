package winworker

import "testing"

func TestBGRAToNV12(t *testing.T) {
	// 2x2 image with row stride 12 (8 bytes pixels + 4 bytes padding).
	// Pixels: white, black, pure red, pure blue (BGRA order).
	bgra := []byte{
		// Row 0
		255, 255, 255, 255, 0, 0, 0, 255, 99, 99, 99, 99,
		// Row 1
		0, 0, 255, 255, 255, 0, 0, 255, 99, 99, 99, 99,
	}
	nv12 := BGRAToNV12(bgra, 12, 2, 2, nil)
	if len(nv12) != 6 {
		t.Fatalf("expected 6 NV12 bytes for 2x2, got %d", len(nv12))
	}
	// White Y=235, Black Y=16
	if nv12[0] != 235 || nv12[1] != 16 {
		t.Fatalf("unexpected white/black Y: %d, %d", nv12[0], nv12[1])
	}
	// White UV should be neutral (128, 128)
	if nv12[4] != 128 || nv12[5] != 128 {
		t.Fatalf("expected neutral UV (128,128) for white, got (%d,%d)", nv12[4], nv12[5])
	}
	// Odd dimensions clamp down to even (3x3 -> 2x2)
	nv12Odd := BGRAToNV12(bgra, 12, 3, 3, nv12)
	if len(nv12Odd) != 6 {
		t.Fatalf("expected odd dims clamped to 2x2 (6 bytes), got %d", len(nv12Odd))
	}
}
