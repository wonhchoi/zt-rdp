package rdpserver

import "testing"

func TestFindExtByPrefix(t *testing.T) {
	t.Run("preferred key wins", func(t *testing.T) {
		exts := map[string]string{
			"session-id@a.example": "aaa",
			"session-id@b.example": "bbb",
			"session-id@preferred": "pref",
		}
		if got := findExtByPrefix(exts, "session-id@preferred", "session-id@"); got != "pref" {
			t.Fatalf("got %q, want %q", got, "pref")
		}
	})

	t.Run("deterministic sorted fallback", func(t *testing.T) {
		exts := map[string]string{
			"session-id@z.example": "zzz",
			"session-id@a.example": "   ",
			"session-id@c.example": "ccc",
			"session-id@b.example": "bbb",
			"other@a.example":      "other",
		}
		for range 32 {
			if got := findExtByPrefix(exts, "session-id@missing", "session-id@"); got != "bbb" {
				t.Fatalf("got %q, want %q", got, "bbb")
			}
		}
	})

	t.Run("no match returns empty", func(t *testing.T) {
		exts := map[string]string{"other@example": "val"}
		if got := findExtByPrefix(exts, "session-id@preferred", "session-id@"); got != "" {
			t.Fatalf("got %q, want empty", got)
		}
	})
}
