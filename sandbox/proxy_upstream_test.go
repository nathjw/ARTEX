package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
)

func TestEgressProxyUpstreamRespectsTaskScope(t *testing.T) {
	var forwarded atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		if r.Method != http.MethodGet || r.URL.Host != "example.org" {
			t.Errorf("upstream request = %s %s", r.Method, r.URL)
		}
		_, _ = io.WriteString(w, "hello")
	}))
	defer upstream.Close()

	policy, err := NewEgressPolicy("test", []string{"example.org"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
	}
	upstreamURL, _ := url.Parse(upstream.URL)
	proxy := NewEgressProxy(policy)
	proxy.Upstream = upstreamURL
	service := httptest.NewServer(proxy)
	defer service.Close()
	serviceURL, _ := url.Parse(service.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(serviceURL)}}

	resp, err := client.Get("http://example.org/")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(got) != "hello" {
		t.Fatalf("allowed response = %d %q", resp.StatusCode, got)
	}
	resp, err = client.Get("http://blocked.example/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || forwarded.Load() != 1 {
		t.Fatalf("blocked response = %d, upstream calls = %d", resp.StatusCode, forwarded.Load())
	}
}

func TestEgressProxyUpstreamConnect(t *testing.T) {
	var target atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target.Store(r.Host)
		if r.Method != http.MethodConnect {
			t.Errorf("method = %s", r.Method)
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.Copy(conn, conn)
	}))
	defer upstream.Close()

	policy, err := NewEgressPolicy("test", []string{"example.org"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
	}
	proxy := NewEgressProxy(policy)
	proxy.Upstream, _ = url.Parse(upstream.URL)
	service := httptest.NewServer(proxy)
	defer service.Close()
	conn, err := net.Dial("tcp", service.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprint(conn, "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	_, _ = fmt.Fprint(conn, "hello")
	got := make([]byte, 5)
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" || target.Load() != "example.org:443" {
		t.Fatalf("tunnel = %q, target = %v", got, target.Load())
	}
}
