package checkrun_test

import (
	"fmt"
	"log"
	"strings"

	"github.com/depthmark/go-ghkit/checkrun"
)

// annotation stands in for the service's own annotation type, such as
// go-github's CheckRunAnnotation.
type annotation struct {
	Path string
	Line int
}

// report returns a summary longer than GitHub takes, and 120 annotations.
func report() (string, []annotation) {
	summary := "## Workflow security\n\n" + strings.Repeat("| zizmor | `template-injection` | à corriger |\n", 2000)
	annotations := make([]annotation, 120)
	for i := range annotations {
		annotations[i] = annotation{Path: ".github/workflows/ci.yml", Line: i + 1}
	}
	return summary, annotations
}

// The README shows the body of the example, from report to the last
// Println; TestREADME_ExamplesAreExampleTests keeps them identical.
func Example() {
	summary, annotations := report() // the service's summary and annotations

	// Fit the summary, ending a cut one with a note the reader can act on.
	summary, cut, err := checkrun.Cut(summary, checkrun.MaxSummaryBytes, "\n\n_Cut to fit GitHub: the full report is in the job log._")
	if err != nil {
		log.Fatal(err) // the note alone is over the limit
	}

	// Create the check run with the first batch, then send each other
	// batch in an update: GitHub takes 50 annotations per request.
	batches := checkrun.Batches(annotations)
	fmt.Println(len(summary) <= checkrun.MaxSummaryBytes, cut, len(batches))
	// Output: true true 3
}
