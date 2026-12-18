package ghkit

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// event writes one trace2 event line, as git does.
func event(fields string) string { return "{" + fields + "}\n" }

func TestParseGitTrace_RegionsAndLazyFetches(t *testing.T) {
	const child = "S1/S2"
	at := func(ms int) string {
		return `"time":"` + time.Date(2026, 12, 18, 12, 0, 0, ms*int(time.Millisecond), time.UTC).Format(time.RFC3339Nano) + `"`
	}
	trace := strings.Join([]string{
		event(`"event":"version","sid":"S1"`),
		event(`"event":"cmd_name","sid":"S1","name":"archive"`),
		event(`"event":"region_enter","sid":"S1","thread":"main","category":"unpack_trees","label":"unpack_trees",` + at(0)),
		// git 2.54 logs the count after starting the fetch.
		event(`"event":"child_start","sid":"S1","thread":"main","child_id":0,"argv":["git","fetch"],` + at(1)),
		event(`"event":"data","sid":"S1","thread":"main","category":"promisor","key":"fetch_count","value":"3"`),
		event(`"event":"cmd_name","sid":"` + child + `","name":"fetch"`),
		event(`"event":"region_enter","sid":"` + child + `","thread":"main","category":"fetch","label":"fetch-one",` + at(2)),
		"this line is not JSON\n",
		event(`"event":"region_leave","sid":"` + child + `","thread":"main","category":"fetch","label":"fetch-one","t_rel":0.004`),
		event(`"event":"child_exit","sid":"S1","thread":"main","child_id":0,"t_rel":0.006`),
		// Another version logs the count first.
		event(`"event":"data","sid":"S1","thread":"main","category":"promisor","key":"fetch_count","value":2`),
		event(`"event":"child_start","sid":"S1","thread":"main","child_id":1,` + at(8)),
		event(`"event":"child_exit","sid":"S1","thread":"main","child_id":1,"t_rel":0.001`),
		// A child that is no lazy fetch reports nothing.
		event(`"event":"child_start","sid":"S1","thread":"main","child_id":2,` + at(9)),
		event(`"event":"child_exit","sid":"S1","thread":"main","child_id":2,"t_rel":0.001`),
		event(`"event":"region_leave","sid":"S1","thread":"main","category":"never","label":"entered","t_rel":1`),
		event(`"event":"region_leave","sid":"S1","thread":"main","category":"unpack_trees","label":"unpack_trees","t_rel":-1`),
	}, "")

	got := parseGitTrace(strings.NewReader(trace))
	start := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	want := []GitRegion{
		{Process: "fetch", Depth: 1, Category: "fetch", Label: "fetch-one", Start: start.Add(2 * time.Millisecond), Duration: 4 * time.Millisecond},
		{Process: "archive", Category: "promisor", Label: "fetch", Start: start.Add(time.Millisecond), Duration: 6 * time.Millisecond, LazyFetch: true, Objects: 3},
		{Process: "archive", Category: "promisor", Label: "fetch", Start: start.Add(8 * time.Millisecond), Duration: time.Millisecond, LazyFetch: true, Objects: 2},
		{Process: "archive", Category: "unpack_trees", Label: "unpack_trees", Start: start},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d regions, want %d:\n%+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("region %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
}

func TestParseGitTrace_StopsAtTheCap(t *testing.T) {
	var b strings.Builder
	for i := range maxGitRegions + 10 {
		label := fmt.Sprintf(`"category":"c","label":"l%d"`, i)
		b.WriteString(event(`"event":"region_enter","sid":"S1","thread":"main",` + label))
		b.WriteString(event(`"event":"region_leave","sid":"S1","thread":"main","t_rel":0.001,` + label))
	}
	if got := parseGitTrace(strings.NewReader(b.String())); len(got) != maxGitRegions {
		t.Errorf("got %d regions, want the cap of %d", len(got), maxGitRegions)
	}
}

func TestParseGitTrace_OverlongLineEndsTheParse(t *testing.T) {
	trace := event(`"event":"region_enter","sid":"S1","thread":"main","category":"c","label":"a"`) +
		event(`"event":"region_leave","sid":"S1","thread":"main","category":"c","label":"a","t_rel":0.001`) +
		`{"event":"data","sid":"S1","value":"` + strings.Repeat("x", maxGitTraceLine) + "\"}\n" +
		event(`"event":"region_enter","sid":"S1","thread":"main","category":"c","label":"b"`) +
		event(`"event":"region_leave","sid":"S1","thread":"main","category":"c","label":"b","t_rel":0.001`)
	if got := parseGitTrace(strings.NewReader(trace)); len(got) != 1 || got[0].Label != "a" {
		t.Errorf("got %+v, want the region before the overlong line only", got)
	}
}
