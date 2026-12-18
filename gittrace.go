package ghkit

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// maxGitTraceBytes bounds the trace2 events read for one command: a
	// fetch writes a few KB, a clone a few hundred.
	maxGitTraceBytes = 16 << 20

	// maxGitTraceLine bounds one event; git writes each on one line.
	maxGitTraceLine = 1 << 20

	// maxGitRegions bounds the regions reported for one command.
	maxGitRegions = 1000
)

// GitCommand is a git command Git runs, for Trace. It carries no token.
type GitCommand struct {
	// InstallationID is the installation the command runs as.
	InstallationID int64
	// Args is a copy of git's arguments, starting with the subcommand.
	Args []string
	// Dir is the directory git runs in.
	Dir string
}

// GitRegion is a part of a git command that git's trace2 events timed.
type GitRegion struct {
	// Process is the git process that ran it, such as "fetch",
	// "remote-https" or "index-pack".
	Process string
	// Depth is 0 for the command itself, 1 for a process it started, and so
	// on.
	Depth int
	// Category and Label name the region as git does, such as "fetch" and
	// "fetch_refs". A lazy fetch is "promisor" and "fetch".
	Category, Label string
	// Start is when the region began, and Duration how long it took.
	Start    time.Time
	Duration time.Duration
	// LazyFetch marks a fetch of contents missing from a partial clone,
	// such as a blobless mirror, asked of the promisor remote while the
	// command ran; Objects is how many it asked for.
	LazyFetch bool
	Objects   int
}

// trace2Event holds the fields of a git trace2 event that regions and lazy
// fetches need. Its argv and values are never kept.
type trace2Event struct {
	Event    string          `json:"event"`
	SID      string          `json:"sid"`
	Thread   string          `json:"thread"`
	Time     string          `json:"time"`
	TRel     float64         `json:"t_rel"`
	Category string          `json:"category"`
	Label    string          `json:"label"`
	Key      string          `json:"key"`
	Value    json.RawMessage `json:"value"`
	Name     string          `json:"name"`
	ChildID  int             `json:"child_id"`
}

// openRegion is a region_enter waiting for its region_leave.
type openRegion struct {
	category, label string
	start           time.Time
}

// lastChild is the child a process started last, which a promisor
// fetch_count event that follows it names as a lazy fetch.
type lastChild struct {
	id    int
	start time.Time
}

// lazyFetch is the child process a promisor fetch started.
type lazyFetch struct {
	start   time.Time
	objects int
}

// gitTrace folds trace2 events into regions.
type gitTrace struct {
	root      string                       // the command's own session ID
	names     map[string]string            // session ID to its command name
	open      map[string][]openRegion      // session ID and thread to open regions
	asked     map[string]int               // session ID to the objects a child not yet started fetches
	last      map[string]lastChild         // session ID to the child it started last
	children  map[string]map[int]lazyFetch // session ID to its lazy fetch children
	regions   []GitRegion
	truncated bool
}

// readGitTrace returns at most maxGitTraceBytes of the trace2 events at
// path, or what it read before an error.
func readGitTrace(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	data, _ := io.ReadAll(io.LimitReader(f, maxGitTraceBytes))
	return data
}

// parseGitTrace returns the regions and lazy fetches of trace2 events. A
// malformed line is skipped, and an overlong one ends the parse.
func parseGitTrace(r io.Reader) []GitRegion {
	t := &gitTrace{
		names:    map[string]string{},
		open:     map[string][]openRegion{},
		asked:    map[string]int{},
		last:     map[string]lastChild{},
		children: map[string]map[int]lazyFetch{},
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), maxGitTraceLine)
	for scanner.Scan() && !t.truncated {
		var e trace2Event
		if json.Unmarshal(scanner.Bytes(), &e) != nil || e.SID == "" {
			continue
		}
		t.add(e)
	}
	return t.regions
}

func (t *gitTrace) add(e trace2Event) {
	if t.root == "" {
		t.root = e.SID
	}
	at, _ := time.Parse(time.RFC3339Nano, e.Time)
	thread := e.SID + "\x00" + e.Thread
	switch e.Event {
	case "cmd_name":
		t.names[e.SID] = e.Name
	case "region_enter":
		t.open[thread] = append(t.open[thread], openRegion{category: e.Category, label: e.Label, start: at})
	case "region_leave":
		stack := t.open[thread]
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].category == e.Category && stack[i].label == e.Label {
				t.emit(GitRegion{
					Process: t.names[e.SID], Depth: t.depth(e.SID),
					Category: e.Category, Label: e.Label,
					Start: stack[i].start, Duration: seconds(e.TRel),
				})
				t.open[thread] = stack[:i]
				break
			}
		}
	case "data":
		// git logs a promisor fetch's object count right after starting
		// the fetch, or, in other versions, right before.
		if e.Category == "promisor" && e.Key == "fetch_count" {
			if child, ok := t.last[e.SID]; ok {
				delete(t.last, e.SID)
				t.lazy(e.SID, child.id, child.start, count(e.Value))
			} else {
				t.asked[e.SID] = count(e.Value)
			}
		}
	case "child_start":
		if objects, ok := t.asked[e.SID]; ok {
			delete(t.asked, e.SID)
			t.lazy(e.SID, e.ChildID, at, objects)
		} else {
			t.last[e.SID] = lastChild{id: e.ChildID, start: at}
		}
	case "child_exit":
		if child, ok := t.last[e.SID]; ok && child.id == e.ChildID {
			delete(t.last, e.SID)
		}
		if fetch, ok := t.children[e.SID][e.ChildID]; ok {
			delete(t.children[e.SID], e.ChildID)
			t.emit(GitRegion{
				Process: t.names[e.SID], Depth: t.depth(e.SID),
				Category: "promisor", Label: "fetch",
				Start: fetch.start, Duration: seconds(e.TRel),
				LazyFetch: true, Objects: fetch.objects,
			})
		}
	}
}

// lazy records child as a lazy fetch of objects, reported when it exits.
func (t *gitTrace) lazy(sid string, child int, start time.Time, objects int) {
	if t.children[sid] == nil {
		t.children[sid] = map[int]lazyFetch{}
	}
	t.children[sid][child] = lazyFetch{start: start, objects: objects}
}

func (t *gitTrace) emit(r GitRegion) {
	if len(t.regions) == maxGitRegions {
		t.truncated = true
		return
	}
	t.regions = append(t.regions, r)
}

// depth counts the processes between the command and sid: a child's
// session ID is its parent's, a slash, and its own.
func (t *gitTrace) depth(sid string) int {
	rest, ok := strings.CutPrefix(sid, t.root)
	if !ok {
		return 0
	}
	return strings.Count(rest, "/")
}

func seconds(s float64) time.Duration {
	if s < 0 {
		return 0
	}
	return time.Duration(s * float64(time.Second))
}

// count parses a trace2 data value, a JSON string or number, or returns 0.
func count(raw json.RawMessage) int {
	text := strings.Trim(string(raw), `"`)
	n, err := strconv.Atoi(text)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
