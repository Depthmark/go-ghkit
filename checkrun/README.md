# go-ghkit/checkrun

Fit a check run's output within the limits GitHub documents for the Checks API, so no write is refused for its size and no required check goes missing. The package is part of the root module and imports the standard library only.

```sh
go get github.com/depthmark/go-ghkit
```

## Fit a check run

```go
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
```

This is `Example` in [`example_test.go`](example_test.go), run by `go test`. Cut an annotation's title to `MaxAnnotationTitleBytes`, and its message and raw details to `MaxAnnotationMessageBytes`, the same way.

## What it guarantees

| Call | You get |
| --- | --- |
| `Cut` on a text within the limit | The text unchanged, and `false` |
| `Cut` on a longer text | The text cut on a character boundary and ended with your note, at most the limit, and `true`; valid UTF-8 stays valid whichever character straddles the cut |
| `Cut` with a note over the limit | `ErrNoteTooLong`, whatever the text, so the mistake shows on the first call |
| The limits | Bytes, which fit however GitHub counts its characters; 64 KB is read as 64,000 bytes |
| `Batches` | Your annotations in their order, at most 50 per batch, and no batch for none |

## Check

Run `make ci` from the repository root.
