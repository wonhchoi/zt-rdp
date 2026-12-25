package winworker

import "testing"

func TestAnnexBH264AndHEVC(t *testing.T) {
	h264 := []byte{
		0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC, // SPS High L4.0
		0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80,             // PPS
		0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00,       // IDR
	}
	nals := ScanAnnexBNALs(h264)
	if len(nals) != 3 {
		t.Fatalf("expected 3 NALs, got %d", len(nals))
	}
	if !IsAnnexBKeyframe(h264, false) {
		t.Fatal("expected H.264 keyframe")
	}
	cache := NewParameterSetCache(false)
	cache.UpdateFromAnnexB(h264)
	if !cache.HasRequiredSets() {
		t.Fatal("expected H.264 parameter sets cached")
	}
	if got := cache.WebCodecsString(); got != "avc1.640028" {
		t.Fatalf("got codec %q, want avc1.640028", got)
	}

	idrOnly := []byte{0x00, 0x00, 0x00, 0x01, 0x65, 0x99, 0x01}
	fixed := cache.EnsureKeyframeHeaders(idrOnly, true)
	fn := ScanAnnexBNALs(fixed)
	if len(fn) != 3 || (fn[0].Data[0]&0x1F) != 7 || (fn[1].Data[0]&0x1F) != 8 || (fn[2].Data[0]&0x1F) != 5 {
		t.Fatalf("expected SPS/PPS/IDR prepended, got %d NALs", len(fn))
	}

	hevc := []byte{
		0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, // VPS (32)
		0x00, 0x00, 0x00, 0x01, 0x42, 0x01,       // SPS (33)
		0x01, 0x01, 0x60, 0x00, 0x00, 0x00,
		0x90, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x78,                                     // level_idc = 120
		0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xC0, // PPS (34)
		0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF, // IDR_W_RADL (19)
	}
	if !IsAnnexBKeyframe(hevc, true) {
		t.Fatal("expected HEVC keyframe")
	}
	hcache := NewParameterSetCache(true)
	hcache.UpdateFromAnnexB(hevc)
	if !hcache.HasRequiredSets() {
		t.Fatal("expected HEVC parameter sets cached")
	}
	if got := hcache.WebCodecsString(); got != "hvc1.1.6.L120.B0" {
		t.Fatalf("got codec %q, want hvc1.1.6.L120.B0", got)
	}
}
