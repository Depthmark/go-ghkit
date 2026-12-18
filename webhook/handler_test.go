package webhook_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/depthmark/go-ghkit/webhook"
)

// fakeService records what the Handler passes to it, and answers each call
// with its own status and body. A server calls it from its own goroutine.
type fakeService struct {
	mu         sync.Mutex
	deliveries []webhook.Delivery
	refusals   []refusal
	silent     bool // the RefusalFunc writes nothing
}

type refusal struct {
	status int
	err    error
}

func (s *fakeService) deliver(w http.ResponseWriter, _ *http.Request, d webhook.Delivery) {
	s.mu.Lock()
	s.deliveries = append(s.deliveries, d)
	s.mu.Unlock()
	w.Header().Set("X-Queued", d.ID)
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, `{"queued":true}`)
}

func (s *fakeService) refuse(w http.ResponseWriter, _ *http.Request, status int, err error) {
	s.mu.Lock()
	s.refusals = append(s.refusals, refusal{status: status, err: err})
	s.mu.Unlock()
	if s.silent {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"code":"refused","trace_id":"t-1"}`)
}

func newHandler(t *testing.T, s *fakeService) *webhook.Handler {
	t.Helper()
	h, err := webhook.NewHandler(newVerifier(t), s.deliver, s.refuse)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h
}

func TestHandler_PassesAVerifiedDelivery(t *testing.T) {
	for secret, want := range map[string]webhook.Secret{currentSecret: webhook.SecretCurrent, nextSecret: webhook.SecretNext} {
		t.Run(secret, func(t *testing.T) {
			s := &fakeService{}
			w := httptest.NewRecorder()
			newHandler(t, s).ServeHTTP(w, delivery(testPayload, secret))

			if len(s.deliveries) != 1 || len(s.refusals) != 0 {
				t.Fatalf("got %d deliveries and %d refusals, want 1 and 0", len(s.deliveries), len(s.refusals))
			}
			d := s.deliveries[0]
			if d.Event != testEvent || d.ID != testID || !bytes.Equal(d.Payload, testPayload) {
				t.Errorf("got %q, %q, %q, want %q, %q, %q", d.Event, d.ID, d.Payload, testEvent, testID, testPayload)
			}
			if d.Secret != want {
				t.Errorf("got secret %v, want %v", d.Secret, want)
			}
			if w.Code != http.StatusAccepted || w.Body.String() != `{"queued":true}` || w.Header().Get("X-Queued") != testID {
				t.Errorf("got %d %q, X-Queued %q, want the service's 202 answer", w.Code, w.Body, w.Header().Get("X-Queued"))
			}
		})
	}
}

func TestHandler_RefusalsReachTheRefusalFunc(t *testing.T) {
	over := bytes.Repeat([]byte("a"), testCap+1)
	tests := []struct {
		name       string
		request    func() *http.Request
		wantStatus int
		wantErr    error
	}{
		{name: "another secret", wantStatus: http.StatusUnauthorized, wantErr: webhook.ErrSignature,
			request: func() *http.Request { return delivery(testPayload, "another-secret") }},
		{name: "X-Hub-Signature alone", wantStatus: http.StatusUnauthorized, wantErr: webhook.ErrSignature,
			request: func() *http.Request {
				r := delivery(testPayload, currentSecret)
				r.Header.Del("X-Hub-Signature-256")
				r.Header.Set("X-Hub-Signature", "sha1=0000000000000000000000000000000000000000")
				return r
			}},
		{name: "body over the cap", wantStatus: http.StatusRequestEntityTooLarge, wantErr: webhook.ErrTooLarge,
			request: func() *http.Request {
				r := delivery(over, currentSecret)
				r.ContentLength = -1
				return r
			}},
		{name: "form-encoded", wantStatus: http.StatusUnsupportedMediaType, wantErr: webhook.ErrContentType,
			request: func() *http.Request {
				r := delivery(testPayload, currentSecret)
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return r
			}},
		{name: "malformed delivery ID", wantStatus: http.StatusBadRequest, wantErr: webhook.ErrMalformed,
			request: func() *http.Request {
				r := delivery(testPayload, currentSecret)
				r.Header.Set("X-GitHub-Delivery", "a/b")
				return r
			}},
	}
	for _, tt := range tests {
		for _, silent := range []bool{false, true} {
			name := tt.name
			if silent {
				name += ", silent refusal"
			}
			t.Run(name, func(t *testing.T) {
				s := &fakeService{silent: silent}
				w := httptest.NewRecorder()
				newHandler(t, s).ServeHTTP(w, tt.request())

				if len(s.refusals) != 1 || len(s.deliveries) != 0 {
					t.Fatalf("got %d refusals and %d deliveries, want 1 and 0", len(s.refusals), len(s.deliveries))
				}
				if got := s.refusals[0]; got.status != tt.wantStatus || !errors.Is(got.err, tt.wantErr) {
					t.Errorf("RefusalFunc got %d, %v, want %d, %v", got.status, got.err, tt.wantStatus, tt.wantErr)
				}
				wantBody := `{"code":"refused","trace_id":"t-1"}`
				if silent {
					wantBody = ""
				}
				if w.Code != tt.wantStatus || w.Body.String() != wantBody {
					t.Errorf("client got %d %q, want %d %q", w.Code, w.Body, tt.wantStatus, wantBody)
				}
			})
		}
	}
}

func TestHandler_RefusesAMethodOtherThanPOST(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			s := &fakeService{}
			r := delivery(testPayload, currentSecret)
			r.Method = method
			body := &countingReader{r: r.Body}
			r.Body = io.NopCloser(body)
			w := httptest.NewRecorder()
			newHandler(t, s).ServeHTTP(w, r)

			if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
				t.Errorf("got %d, Allow %q, want 405, POST", w.Code, w.Header().Get("Allow"))
			}
			if len(s.refusals) != 1 || !errors.Is(s.refusals[0].err, webhook.ErrMethod) {
				t.Errorf("RefusalFunc got %+v, want one %v", s.refusals, webhook.ErrMethod)
			}
			if len(s.deliveries) != 0 || body.n != 0 {
				t.Errorf("got %d deliveries and %d body bytes read, want 0 and 0", len(s.deliveries), body.n)
			}
		})
	}
}

func TestHandler_AnswersPing(t *testing.T) {
	ping := func(secret string) *http.Request {
		r := delivery([]byte(`{"zen":"Keep it logically awesome."}`), secret)
		r.Header.Set("X-GitHub-Event", "ping")
		return r
	}
	t.Run("signed", func(t *testing.T) {
		s := &fakeService{}
		w := httptest.NewRecorder()
		newHandler(t, s).ServeHTTP(w, ping(currentSecret))
		if w.Code != http.StatusOK || w.Body.Len() != 0 || len(s.deliveries) != 0 || len(s.refusals) != 0 {
			t.Errorf("got %d %q, %d deliveries, %d refusals, want 200 with no body and no call", w.Code, w.Body, len(s.deliveries), len(s.refusals))
		}
	})
	t.Run("another secret", func(t *testing.T) {
		s := &fakeService{}
		w := httptest.NewRecorder()
		newHandler(t, s).ServeHTTP(w, ping("another-secret"))
		if w.Code != http.StatusUnauthorized || len(s.refusals) != 1 {
			t.Errorf("got %d and %d refusals, want 401 and 1", w.Code, len(s.refusals))
		}
	})
}

// TestHandler_OverAServer sends deliveries through a real connection, where
// the length of a chunked body is unknown until it is read.
func TestHandler_OverAServer(t *testing.T) {
	s := &fakeService{}
	srv := httptest.NewServer(newHandler(t, s))
	t.Cleanup(srv.Close)

	send := func(body []byte) int {
		t.Helper()
		// A reader of unknown length makes the client send the body chunked.
		req, err := http.NewRequest(http.MethodPost, srv.URL, io.MultiReader(bytes.NewReader(body)))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header = delivery(body, currentSecret).Header
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := send(testPayload); got != http.StatusAccepted {
		t.Errorf("signed delivery: got %d, want 202", got)
	}
	if got := send(bytes.Repeat([]byte("a"), 4*testCap)); got != http.StatusRequestEntityTooLarge {
		t.Errorf("body over the cap: got %d, want 413", got)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.deliveries) != 1 {
		t.Errorf("got %d deliveries, want 1", len(s.deliveries))
	}
}

func TestNewHandler_Refused(t *testing.T) {
	s := &fakeService{}
	v := newVerifier(t)
	tests := []struct {
		name    string
		v       *webhook.Verifier
		deliver webhook.DeliveryFunc
		refuse  webhook.RefusalFunc
		want    string
	}{
		{name: "no verifier", deliver: s.deliver, refuse: s.refuse, want: "verifier"},
		{name: "no delivery function", v: v, refuse: s.refuse, want: "delivery function"},
		{name: "no refusal function", v: v, deliver: s.deliver, want: "refusal function"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, err := webhook.NewHandler(tt.v, tt.deliver, tt.refuse)
			if !errors.Is(err, webhook.ErrInvalidConfig) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got error %v, want %v naming the %s", err, webhook.ErrInvalidConfig, tt.want)
			}
			if h != nil {
				t.Error("got a Handler with the error, want nil")
			}
		})
	}
}
