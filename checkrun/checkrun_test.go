package checkrun

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

const note = "\n\nCut: the rest is in the job log."

func TestCut_FitsUnchanged(t *testing.T) {
	tests := []struct {
		name  string
		s     string
		limit int
	}{
		{name: "empty", s: "", limit: MaxSummaryBytes},
		{name: "a summary at the limit", s: strings.Repeat("a", MaxSummaryBytes), limit: MaxSummaryBytes},
		{name: "French at the limit", s: strings.Repeat("é", MaxAnnotationTitleBytes/2), limit: MaxAnnotationTitleBytes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, cut, err := Cut(tt.s, tt.limit, note)
			if err != nil {
				t.Fatalf("Cut: %v", err)
			}
			if got != tt.s || cut {
				t.Fatalf("got %d bytes, cut %v; want the %d bytes unchanged, not cut", len(got), cut, len(tt.s))
			}
		})
	}
}

func TestCut_LongerIsCutToTheLimit(t *testing.T) {
	got, cut, err := Cut(strings.Repeat("a", MaxSummaryBytes+1), MaxSummaryBytes, note)
	if err != nil {
		t.Fatalf("Cut: %v", err)
	}
	if !cut || len(got) != MaxSummaryBytes || !strings.HasSuffix(got, note) {
		t.Fatalf("got %d bytes, cut %v, ending with the note %v; want %d bytes, cut, ending with it",
			len(got), cut, strings.HasSuffix(got, note), MaxSummaryBytes)
	}
}

// TestCut_KeepsWholeCharacters cuts texts whose character of 1 to 4 bytes
// straddles the cut at every offset, at each of the package's limits.
func TestCut_KeepsWholeCharacters(t *testing.T) {
	limits := []int{MaxSummaryBytes, MaxAnnotationTitleBytes, MaxAnnotationMessageBytes}
	for _, char := range []string{"a", "é", "€", "😀"} {
		for _, limit := range limits {
			for offset := range len(char) + 1 {
				// The text runs past the limit, with a character starting
				// offset bytes before the place the note begins.
				prefix := strings.Repeat("a", limit-len(note)-offset)
				s := prefix + strings.Repeat(char, len(note)/len(char)+2)
				got, cut, err := Cut(s, limit, note)
				if err != nil {
					t.Fatalf("Cut(%q at offset %d, limit %d): %v", char, offset, limit, err)
				}
				kept, ok := strings.CutSuffix(got, note)
				switch {
				case !cut || !ok:
					t.Fatalf("%q at offset %d, limit %d: cut %v, ends with the note %v; want both", char, offset, limit, cut, ok)
				case len(got) > limit:
					t.Fatalf("%q at offset %d: %d bytes, over the limit %d", char, offset, len(got), limit)
				case !utf8.ValidString(got):
					t.Fatalf("%q at offset %d, limit %d: the result is not valid UTF-8", char, offset, limit)
				case !strings.HasPrefix(s, kept):
					t.Fatalf("%q at offset %d, limit %d: the kept text is not a prefix of the input", char, offset, limit)
				case limit-len(got) >= len(char):
					t.Fatalf("%q at offset %d, limit %d: %d bytes left unused, a whole character would fit", char, offset, limit, limit-len(got))
				}
			}
		}
	}
}

func TestCut_NoteOverTheLimitIsRefused(t *testing.T) {
	tests := []struct {
		name  string
		s     string
		limit int
		note  string
	}{
		{name: "a text that needs cutting", s: strings.Repeat("a", 300), limit: MaxAnnotationTitleBytes, note: strings.Repeat("n", 256)},
		{name: "a text that fits", s: "short", limit: MaxAnnotationTitleBytes, note: strings.Repeat("n", 256)},
		{name: "a negative limit", s: "", limit: -1, note: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, cut, err := Cut(tt.s, tt.limit, tt.note)
			if !errors.Is(err, ErrNoteTooLong) {
				t.Fatalf("error = %v, want ErrNoteTooLong", err)
			}
			if got != "" || cut {
				t.Fatalf("got %q, cut %v along with the error; want nothing", got, cut)
			}
		})
	}
}

func TestCut_NoteAsLongAsTheLimit(t *testing.T) {
	got, cut, err := Cut("too long", 4, "....")
	if err != nil || !cut || got != "...." {
		t.Fatalf("got %q, %v, %v; want the note alone, cut", got, cut, err)
	}
}

type annotation struct{ line int }

func TestBatches_SplitInOrder(t *testing.T) {
	tests := []struct {
		count int
		sizes []int
	}{
		{count: 0, sizes: nil},
		{count: 1, sizes: []int{1}},
		{count: 50, sizes: []int{50}},
		{count: 51, sizes: []int{50, 1}},
		{count: 500, sizes: []int{50, 50, 50, 50, 50, 50, 50, 50, 50, 50}},
	}
	for _, tt := range tests {
		annotations := make([]annotation, tt.count)
		for i := range annotations {
			annotations[i].line = i
		}
		batches := Batches(annotations)
		if len(batches) != len(tt.sizes) {
			t.Fatalf("%d annotations: %d batches, want %d", tt.count, len(batches), len(tt.sizes))
		}
		next := 0
		for i, batch := range batches {
			if len(batch) != tt.sizes[i] {
				t.Fatalf("%d annotations: batch %d holds %d, want %d", tt.count, i, len(batch), tt.sizes[i])
			}
			for _, a := range batch {
				if a.line != next {
					t.Fatalf("%d annotations: batch %d holds line %d, want %d: the order changed", tt.count, i, a.line, next)
				}
				next++
			}
		}
	}
}

func FuzzCut(f *testing.F) {
	f.Add("", 0, "")
	f.Add(strings.Repeat("é", 200), 255, "…")
	f.Add("a😀b€c", 5, "+")
	f.Add("\xff\xfe valid after", 3, "")
	f.Fuzz(func(t *testing.T, s string, limit int, note string) {
		limit %= 1 << 17 // keep the input small; the logic does not depend on size
		got, cut, err := Cut(s, limit, note)
		if limit < 0 || len(note) > limit {
			if !errors.Is(err, ErrNoteTooLong) {
				t.Fatalf("limit %d, note %d bytes: error = %v, want ErrNoteTooLong", limit, len(note), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("Cut: %v", err)
		}
		if len(got) > limit {
			t.Fatalf("%d bytes over the limit %d", len(got), limit)
		}
		if !cut {
			if got != s {
				t.Fatal("not cut, but changed")
			}
			return
		}
		kept, ok := strings.CutSuffix(got, note)
		if !ok || !strings.HasPrefix(s, kept) {
			t.Fatal("the result is not a prefix of the input followed by the note")
		}
		if utf8.ValidString(s) && utf8.ValidString(note) && !utf8.ValidString(got) {
			t.Fatal("valid UTF-8 in, invalid out")
		}
	})
}
