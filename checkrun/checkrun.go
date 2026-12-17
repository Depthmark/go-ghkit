// Package checkrun fits a check run's output within the limits GitHub
// documents for the Checks API, so no write is refused for its size. It
// fills a gap in go-github, whose CheckRunOutput and CheckRunAnnotation
// carry these fields and check none of them: GitHub then answers 422, and a
// required check run that is never written blocks the pull request.
//
// Every limit is counted in bytes. GitHub documents characters without
// saying how it counts them, and a character is at least one byte, so a
// text cut to a limit in bytes fits whatever GitHub counts.
//
// The package imports the standard library only.
package checkrun

import (
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"
)

const (
	// MaxSummaryBytes bounds a check run's output.summary, which GitHub
	// documents as 65,535 characters at most.
	MaxSummaryBytes = 65535

	// MaxTextBytes bounds a check run's output.text, which GitHub
	// documents as 65,535 characters at most.
	MaxTextBytes = 65535

	// MaxAnnotationTitleBytes bounds an annotation's title, which GitHub
	// documents as 255 characters at most.
	MaxAnnotationTitleBytes = 255

	// MaxAnnotationMessageBytes bounds an annotation's message and its
	// raw_details. GitHub documents 64 KB without saying whether a KB is
	// 1,000 or 1,024 bytes, so this is the lower reading.
	MaxAnnotationMessageBytes = 64000

	// AnnotationsPerRequest is the most annotations GitHub takes in one
	// request; a check run gets the rest through updates, which add to the
	// annotations it already has.
	AnnotationsPerRequest = 50
)

// ErrNoteTooLong marks a note that does not fit the limit it ends a cut
// text under, so no cut text could end with it.
var ErrNoteTooLong = errors.New("the note does not fit the limit")

// Cut returns s unchanged when it fits in limit bytes. Otherwise it returns
// s cut on a character boundary and ended with note, at most limit bytes,
// and reports that it cut, so a service can count the texts it shortened.
// A valid UTF-8 s gives a valid UTF-8 result.
//
// It refuses a note longer than limit with ErrNoteTooLong, whether or not s
// needs cutting, so the mistake shows on the first call rather than on the
// first long text.
func Cut(s string, limit int, note string) (string, bool, error) {
	if limit < 0 || len(note) > limit {
		return "", false, fmt.Errorf("%w: the note is %d bytes, the limit %d", ErrNoteTooLong, len(note), limit)
	}
	if len(s) <= limit {
		return s, false, nil
	}
	cut := limit - len(note)
	// s[cut] starts the first character left out; back up while it is in
	// the middle of one, so the kept part ends on a whole character.
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + note, true, nil
}

// Batches splits annotations, in their order, into batches of at most
// AnnotationsPerRequest: the first for the request that creates the check
// run, each other for one update. It returns no batch for no annotation.
// The batches share annotations' backing array.
func Batches[T any](annotations []T) [][]T {
	return slices.Collect(slices.Chunk(annotations, AnnotationsPerRequest))
}
