package mcpserver_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/offsetsecurity/cipherhorizon/internal/mcpserver"
)

// tarpit listens on a loopback port of the test's own, accepts every connection and never
// answers, noting when each arrived. It stops with the test.
func tarpit(t *testing.T) (addr string, accepted func() []time.Time) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var at []time.Time
	var conns []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			at = append(at, time.Now())
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return ln.Addr().String(), func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Time(nil), at...)
	}
}

type callResult struct {
	res *mcp.CallToolResult
	err error
}

// callAsync calls a tool from another goroutine; the answer arrives on the channel.
func callAsync(cs *mcp.ClientSession, name string, args any) <-chan callResult {
	done := make(chan callResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		done <- callResult{res, err}
	}()
	return done
}

func wait(t *testing.T, name string, done <-chan callResult) *mcp.CallToolResult {
	t.Helper()
	r := <-done
	if r.err != nil {
		t.Fatalf("%s: %v", name, r.err)
	}
	if r.res.IsError {
		t.Fatalf("%s: tool error: %s", name, text(r.res))
	}
	return r.res
}

// Ad-hoc scans share the server's slots whoever calls: with one slot, a TLS scan and an SSH scan
// called at once run one after the other, never side by side.
func TestScansShareTheServersSlots(t *testing.T) {
	a, acceptedA := tarpit(t)
	b, acceptedB := tarpit(t)
	opts := loopback()
	opts.Timeout, opts.Concurrency, opts.MaxConcurrent = 200*time.Millisecond, 1, 1
	cs := connect(t, mcpserver.Options{Scan: opts})

	tlsDone := callAsync(cs, "tls_scan", map[string]any{"target": a, "httpChecks": false})
	sshDone := callAsync(cs, "ssh_scan", map[string]any{"target": b})
	wait(t, "tls_scan", tlsDone)
	wait(t, "ssh_scan", sshDone)

	ta, tb := acceptedA(), acceptedB()
	if len(ta) == 0 || len(tb) == 0 {
		t.Fatalf("both targets should have been connected to: %d and %d connections", len(ta), len(tb))
	}
	if !ta[len(ta)-1].Before(tb[0]) && !tb[len(tb)-1].Before(ta[0]) {
		t.Errorf("the two scans connected at the same time with one slot: TLS %s to %s, SSH %s to %s",
			ta[0].Format(time.StampMicro), ta[len(ta)-1].Format(time.StampMicro), tb[0].Format(time.StampMicro), tb[len(tb)-1].Format(time.StampMicro))
	}
}

// A scan that outlasts the whole-scan time limit is stopped there and says so.
func TestScanTimeLimit(t *testing.T) {
	a, _ := tarpit(t)
	opts := loopback()
	opts.Timeout, opts.Concurrency, opts.ScanTimeout = 3*time.Second, 1, 300*time.Millisecond
	cs := connect(t, mcpserver.Options{Scan: opts})

	start := time.Now()
	res := call(t, cs, "tls_scan", map[string]any{"target": a, "httpChecks": false})
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("the scan took %s with a time limit of 300ms", took)
	}
	if res.IsError || !strings.Contains(text(res), "exceeded its time limit") {
		t.Errorf("want a result naming the time limit, got error=%v %s", res.IsError, text(res))
	}
}

// gatedZone is a findZone whose MX lookup, made once per run, holds each run until the gate
// opens, counting the runs inside.
type gatedZone struct {
	findZone
	gate         chan struct{}
	entered      chan struct{}
	inside, most atomic.Int32
}

func (z *gatedZone) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	n := z.inside.Add(1)
	defer z.inside.Add(-1)
	for {
		m := z.most.Load()
		if n <= m || z.most.CompareAndSwap(m, n) {
			break
		}
	}
	z.entered <- struct{}{}
	select {
	case <-z.gate:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return z.findZone.LookupMX(ctx, name)
}

// domain_find runs one at a time whoever calls, like the server's own discoveries: a second call
// waits for the first to finish, then runs.
func TestDomainFindOneAtATime(t *testing.T) {
	z := &gatedZone{findZone: findZone{a: map[string][]string{"example.com": {"192.0.2.1"}, "example.org": {"192.0.2.2"}}},
		gate: make(chan struct{}), entered: make(chan struct{}, 2)}
	var once sync.Once
	open := func() { once.Do(func() { close(z.gate) }) }
	t.Cleanup(open)
	find := mcpserver.FindOptions{
		Resolver: z,
		Dial:     func(context.Context, string, int) (net.Conn, error) { return nil, errors.New("refused") },
	}
	cs := connect(t, mcpserver.Options{Scan: loopback(), Find: find})

	first := callAsync(cs, "domain_find", map[string]any{"domain": "example.com"})
	select {
	case <-z.entered:
	case <-time.After(time.Minute):
		t.Fatal("the first run never started")
	}
	second := callAsync(cs, "domain_find", map[string]any{"domain": "example.org"})
	time.Sleep(300 * time.Millisecond) // time enough for a second run to start, were it allowed to
	if n := z.inside.Load(); n != 1 {
		t.Errorf("%d runs at once, want 1", n)
	}
	open()
	if out := structured[mcpserver.FindResult](t, wait(t, "first domain_find", first)); out.Domain != "example.com" {
		t.Errorf("first: %+v", out)
	}
	if out := structured[mcpserver.FindResult](t, wait(t, "second domain_find", second)); out.Domain != "example.org" {
		t.Errorf("second: %+v", out)
	}
	if m := z.most.Load(); m != 1 {
		t.Errorf("at most %d runs were inside at once, want 1", m)
	}
}
