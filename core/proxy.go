package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProxyEngine forwards HTTP and WebSocket traffic to a dynamically updated upstream (iPhone CarWithin).
type ProxyEngine struct {
	mu          sync.RWMutex
	upstreamURL *url.URL
	rawUpstream string
	proxy       *httputil.ReverseProxy
}

type loggingResponseWriter struct {
	http.ResponseWriter
	statusCode int
	bytes      int64
	hijacked   bool
}

func (w *loggingResponseWriter) WriteHeader(code int) {
	if w.statusCode == 0 {
		w.statusCode = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *loggingResponseWriter) Write(b []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *loggingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *loggingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support Hijacker")
	}
	w.hijacked = true
	if w.statusCode == 0 {
		w.statusCode = http.StatusSwitchingProtocols
	}
	return hj.Hijack()
}

func (w *loggingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func NewProxyEngine(initialUpstream string) *ProxyEngine {
	e := &ProxyEngine{}
	transport := &http.Transport{
		Proxy: nil, // Never use system HTTP proxy for local LAN hotspot traffic
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // CarWithin on iPhone uses a local self-signed HTTPS certificate
		},
		TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper), // Force HTTP/1.1 over TLS so WebSocket 101 upgrades work reliably
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	e.proxy = &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // Zero-buffering for low-latency video/WebSocket streams
		Director: func(req *http.Request) {
			target := e.GetUpstream()
			if target == nil {
				return
			}
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			up := e.GetUpstreamString()
			log.Printf("[proxy] error remote=%s method=%s path=%s upstream=%s err=%v", r.RemoteAddr, r.Method, r.URL.RequestURI(), up, err)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprintf(w, waitingHTML, up, err.Error())
		},
	}

	if strings.TrimSpace(initialUpstream) != "" {
		_ = e.SetUpstream(initialUpstream)
	}
	return e
}

func (e *ProxyEngine) SetUpstream(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		e.mu.Lock()
		e.upstreamURL = nil
		e.rawUpstream = ""
		e.mu.Unlock()
		return nil
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid upstream url: %q", raw)
	}
	e.mu.Lock()
	changed := e.rawUpstream != parsed.String()
	e.upstreamURL = parsed
	e.rawUpstream = parsed.String()
	e.mu.Unlock()
	if changed {
		log.Printf("[proxy] upstream updated -> %s", parsed.String())
	}
	return nil
}

func (e *ProxyEngine) GetUpstream() *url.URL {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.upstreamURL
}

func (e *ProxyEngine) GetUpstreamString() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.rawUpstream
}

func (e *ProxyEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	isWS := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	upStr := e.GetUpstreamString()

	if e.GetUpstream() == nil {
		log.Printf("[proxy] no-upstream remote=%s method=%s path=%s ws=%v ua=%q", r.RemoteAddr, r.Method, r.URL.RequestURI(), isWS, truncateStr(r.UserAgent(), 80))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, waitingHTML, "未发现主 iPhone (CarWithin)", "请确认主 iPhone 已连接热点并打开 CarWithin（9888 端口）")
		return
	}

	if isWS {
		log.Printf("[proxy] ws-open remote=%s path=%s upstream=%s ua=%q", r.RemoteAddr, r.URL.RequestURI(), upStr, truncateStr(r.UserAgent(), 80))
	}

	lrw := &loggingResponseWriter{ResponseWriter: w}
	e.proxy.ServeHTTP(lrw, r)

	status := lrw.statusCode
	if status == 0 {
		status = http.StatusOK
	}
	durMs := time.Since(start).Milliseconds()
	if isWS {
		log.Printf("[proxy] ws-close remote=%s path=%s status=%d dur=%dms upstream=%s", r.RemoteAddr, r.URL.RequestURI(), status, durMs, upStr)
	} else {
		log.Printf("[proxy] http remote=%s method=%s path=%s status=%d bytes=%d dur=%dms upstream=%s", r.RemoteAddr, r.Method, r.URL.RequestURI(), status, lrw.bytes, durMs, upStr)
	}
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// ControlHandler exposes a localhost-only JSON API for the Android app to hot-swap upstream IP & query health.
func (e *ProxyEngine) ControlHandler(domain string, listenPort int) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "ok",
			"domain":      domain,
			"listen_port": listenPort,
			"upstream":    e.GetUpstreamString(),
		})
	})
	mux.HandleFunc("/upstream", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Upstream string `json:"upstream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := e.SetUpstream(req.Upstream); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"upstream": e.GetUpstreamString(),
		})
	})
	return mux
}

const waitingHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="3">
<title>CarWithin Gateway - 等待连接</title>
<style>
  body { background:#0b0f19; color:#e5e7eb; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }
  .card { background:#111827; border:1px solid #1f2937; border-radius:16px; padding:32px; max-width:520px; width:90%%; box-shadow:0 20px 50px rgba(0,0,0,.45); }
  h1 { margin:0 0 12px; font-size:22px; color:#60a5fa; }
  p { margin:8px 0; line-height:1.6; color:#9ca3af; font-size:15px; }
  code { background:#1f2937; color:#f9fafb; padding:2px 8px; border-radius:6px; font-size:14px; }
  .hint { margin-top:16px; padding:12px 14px; background:#0f172a; border-left:3px solid #3b82f6; border-radius:6px; font-size:13px; color:#cbd5e1; }
</style>
</head>
<body>
  <div class="card">
    <h1>CarWithin 本地网关已就绪</h1>
    <p>当前目标上游：<code>%s</code></p>
    <p>状态详情：%s</p>
    <div class="hint">页面每 3 秒自动刷新。请确认主 iPhone 已连接安卓 5 GHz 热点并启动 CarWithin。</div>
  </div>
</body>
</html>`
