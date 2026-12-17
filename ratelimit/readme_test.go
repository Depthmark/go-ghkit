package ratelimit_test

import (
	"os"
	"strings"
	"testing"
)

// TestREADME_ExamplesAreExampleTests fails when a Go example in the README
// drifts from the examples in example_test.go, the code `go test` runs.
func TestREADME_ExamplesAreExampleTests(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("reading README.md: %v", err)
	}
	source, err := os.ReadFile("example_test.go")
	if err != nil {
		t.Fatalf("reading example_test.go: %v", err)
	}

	rest, blocks := string(readme), 0
	for {
		var ok bool
		if _, rest, ok = strings.Cut(rest, "```go\n"); !ok {
			break
		}
		var block string
		if block, rest, ok = strings.Cut(rest, "```"); !ok {
			t.Fatalf("README.md's ```go block %d is not closed", blocks+1)
		}
		blocks++

		// The README drops the function's indentation; put it back.
		lines := strings.Split(strings.TrimRight(block, "\n"), "\n")
		for i, line := range lines {
			if line != "" {
				lines[i] = "\t" + line
			}
		}
		if indented := strings.Join(lines, "\n") + "\n"; !strings.Contains(string(source), indented) {
			t.Errorf("README.md's ```go block %d is not an example in example_test.go; copy its body:\n%s", blocks, block)
		}
	}
	if blocks == 0 {
		t.Fatal("README.md has no ```go block")
	}
}
