package winworker

import "testing"

func TestMapW3CCodeToScancode(t *testing.T) {
	cases := []struct {
		code string
		want ScancodeMapping
	}{
		{"KeyA", ScancodeMapping{0x1E, false}},
		{"ArrowLeft", ScancodeMapping{0x4B, true}},
		{"ControlRight", ScancodeMapping{0x1D, true}},
		{"MetaLeft", ScancodeMapping{0x5B, true}},
		{"Enter", ScancodeMapping{0x1C, false}},
		{"NumpadEnter", ScancodeMapping{0x1C, true}},
	}
	for _, tc := range cases {
		got, ok := MapW3CCodeToScancode(tc.code)
		if !ok || got != tc.want {
			t.Fatalf("code %q: got (%+v, %v), want %+v", tc.code, got, ok, tc.want)
		}
	}
	if _, ok := MapW3CCodeToScancode("UnknownKey"); ok {
		t.Fatal("expected unknown key to return false")
	}
	if len(w3cScancodeTable) != 112 {
		t.Fatalf("expected 112 mappings, got %d", len(w3cScancodeTable))
	}
}
