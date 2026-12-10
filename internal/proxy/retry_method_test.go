package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"testing"

	"proxygw/internal/model"
	"proxygw/internal/protocol"
)

// readEOFStream accepts writes but returns EOF on reads, simulating a node that
// opened the stream and then vanished before the origin response arrived.
type readEOFStream struct{}

func (readEOFStream) Read([]byte) (int, error)    { return 0, io.EOF }
func (readEOFStream) Write(p []byte) (int, error) { return len(p), nil }
func (readEOFStream) Close() error                { return nil }
func (readEOFStream) CloseWrite() error           { return nil }

// TestHTTPRetryMethodSafety verifies that a transparent retry after the request
// may have reached the origin is limited to idempotent HTTP methods. POST with
// no body is the important regression case: no body bytes do not make it safe.
func TestHTTPRetryMethodSafety(t *testing.T) {
	cases := []struct {
		method       string
		wantAttempts int
	}{
		{http.MethodGet, 2},
		{http.MethodHead, 2},
		{http.MethodOptions, 2},
		{http.MethodPut, 2},
		{http.MethodDelete, 2},
		{http.MethodPost, 1},
		{http.MethodPatch, 1},
	}
	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			dialer := &fakeDialer{}
			dialer.setHandler(func(ctx context.Context, nodeID string, req protocol.OpenRequest) (StreamConn, error) {
				return readEOFStream{}, nil
			})
			selector := &fakeSelector{}
			selector.setPick(func(req SelectRequest, cands []*model.Node) (*model.Node, SelectionInfo, error) {
				for _, n := range cands {
					if !slices.Contains(req.Exclude, n.ID) {
						return n, SelectionInfo{Strategy: model.StrategyRandom, Reason: "strategy"}, nil
					}
				}
				return nil, SelectionInfo{}, fmt.Errorf("no candidates left")
			})
			opts := baseOptions()
			opts.Candidates = newFakeCandidates(mustNode("node-1"), mustNode("node-2"))
			opts.Selector = selector
			opts.Dialer = dialer
			opts.Settings = func() model.Settings {
				s := testSettings()
				s.Scheduler.Retry.Enabled = true
				s.Scheduler.Retry.MaxAttempts = 2
				return s
			}
			proxyAddr, _ := startHTTPProxy(t, opts)

			conn := dialTCP(t, proxyAddr)
			br := bufio.NewReader(conn)
			fmt.Fprintf(conn, "%s http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n", tc.method)
			resp, err := http.ReadResponse(br, &http.Request{Method: tc.method})
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_ = resp.Body.Close()
			_ = conn.Close()

			if got := dialer.callCount(); got != tc.wantAttempts {
				t.Fatalf("%s attempts = %d, want %d", tc.method, got, tc.wantAttempts)
			}
			if resp.StatusCode < 500 {
				t.Fatalf("%s status = %d, want a proxy error", tc.method, resp.StatusCode)
			}
		})
	}
}

// TestHTTPRetryMethodSafetyAfterWriteFailure verifies an idempotent method is
// retried when writing the upstream head fails, while a non-idempotent method
// is not replayed after any write attempt.
func TestHTTPRetryMethodSafetyAfterWriteFailure(t *testing.T) {
	cases := []struct {
		method       string
		wantAttempts int
	}{
		{http.MethodGet, 2},
		{http.MethodPost, 1},
	}
	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			dialer := &fakeDialer{}
			dialer.setHandler(func(ctx context.Context, nodeID string, req protocol.OpenRequest) (StreamConn, error) {
				return &writeFailStream{}, nil
			})
			selector := &fakeSelector{}
			selector.setPick(func(req SelectRequest, cands []*model.Node) (*model.Node, SelectionInfo, error) {
				for _, n := range cands {
					if !slices.Contains(req.Exclude, n.ID) {
						return n, SelectionInfo{Strategy: model.StrategyRandom, Reason: "strategy"}, nil
					}
				}
				return nil, SelectionInfo{}, fmt.Errorf("no candidates left")
			})
			opts := baseOptions()
			opts.Candidates = newFakeCandidates(mustNode("node-1"), mustNode("node-2"))
			opts.Selector = selector
			opts.Dialer = dialer
			opts.Settings = func() model.Settings {
				s := testSettings()
				s.Scheduler.Retry.Enabled = true
				s.Scheduler.Retry.MaxAttempts = 2
				return s
			}
			proxyAddr, _ := startHTTPProxy(t, opts)

			conn := dialTCP(t, proxyAddr)
			br := bufio.NewReader(conn)
			fmt.Fprintf(conn, "%s http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n", tc.method)
			resp, err := http.ReadResponse(br, &http.Request{Method: tc.method})
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_ = resp.Body.Close()
			_ = conn.Close()

			if got := dialer.callCount(); got != tc.wantAttempts {
				t.Fatalf("%s attempts = %d, want %d", tc.method, got, tc.wantAttempts)
			}
		})
	}
}

// writeFailStream fails every write, simulating a node stream that closed right
// before the request head was forwarded.
type writeFailStream struct{}

func (*writeFailStream) Read([]byte) (int, error)  { return 0, io.EOF }
func (*writeFailStream) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (*writeFailStream) Close() error              { return nil }
func (*writeFailStream) CloseWrite() error         { return nil }
