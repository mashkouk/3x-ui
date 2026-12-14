package service

import (
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

// singlePortRouteCache holds the settings snapshot used to decide whether a
// request belongs to the subscription server. Reading every setting on each
// request would put a needless load on the panel, so the snapshot is reused
// for a few seconds.
type singlePortRouteCache struct {
	mu          sync.Mutex
	expires     time.Time
	enabled     bool
	prefixes    []string
	proxy       *httputil.ReverseProxy
	proxyTarget string
}

const singlePortRouteCacheTTL = 3 * time.Second

// NewSinglePortHandler wraps the panel handler and forwards subscription
// requests to the subscription server while single-port mode is enabled.
//
// Xray fallbacks match the request path exactly (and only for HTTP/1.1), so a
// fallback entry for "/sub/" never matches "/sub/<subId>". The managed inbound
// therefore forwards every HTTP request to the panel and this handler splits
// panel and subscription traffic by path prefix.
func NewSinglePortHandler(next http.Handler) http.Handler {
	cache := &singlePortRouteCache{}
	settingService := SettingService{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cache.matches(&settingService, r.URL.Path) {
			cache.forward(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// matches reports whether the path belongs to the subscription server,
// refreshing the cached settings when they are stale.
func (c *singlePortRouteCache) matches(s *SettingService, path string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().After(c.expires) {
		c.reload(s)
	}
	if !c.enabled {
		return false
	}
	for _, prefix := range c.prefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// forward proxies the request to the subscription server.
func (c *singlePortRouteCache) forward(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	proxy := c.proxy
	c.mu.Unlock()
	if proxy == nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	proxy.ServeHTTP(w, r)
}

func (c *singlePortRouteCache) reload(s *SettingService) {
	c.expires = time.Now().Add(singlePortRouteCacheTTL)
	c.enabled = false
	c.prefixes = nil

	enabled, err := s.GetSinglePortEnable()
	if err != nil || !enabled {
		return
	}
	subEnable, err := s.GetSubEnable()
	if err != nil || !subEnable {
		return
	}

	prefixes := make([]string, 0, 4)
	basePath, _ := s.GetBasePath()
	if basePath != "/" {
		// The panel serves its bundle under <basePath>assets/, so the bare
		// /assets/ prefix belongs to the subscription page.
		prefixes = append(prefixes, "/assets/")
	}
	addPrefix := func(path string) {
		prefix := normalizeRoutePrefix(path)
		if prefix == "/" || prefix == basePath {
			// Never take over the whole site or the panel base path.
			return
		}
		prefixes = append(prefixes, prefix)
	}
	if subJsonEnable, err := s.GetSubJsonEnable(); err == nil && subJsonEnable {
		if path, err := s.GetSubJsonPath(); err == nil {
			addPrefix(path)
		}
	}
	if subClashEnable, err := s.GetSubClashEnable(); err == nil && subClashEnable {
		if path, err := s.GetSubClashPath(); err == nil {
			addPrefix(path)
		}
	}
	if path, err := s.GetSubPath(); err == nil {
		addPrefix(path)
	}

	listen, err := s.GetSubListen()
	if err != nil {
		return
	}
	port, err := s.GetSubPort()
	if err != nil || port <= 0 {
		return
	}

	target := net.JoinHostPort(loopbackDialHost(listen), strconv.Itoa(port))
	if c.proxy == nil || c.proxyTarget != target {
		c.proxy = newSubscriptionProxy(target, port)
		c.proxyTarget = target
	}
	c.prefixes = prefixes
	c.enabled = true
}

// normalizeRoutePrefix makes sure a configured subscription path can be used
// with strings.HasPrefix.
func normalizeRoutePrefix(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return path
}

// loopbackDialHost converts a listen address into an address that is reachable
// from the panel process itself.
func loopbackDialHost(listen string) string {
	listen = strings.TrimSpace(listen)
	switch listen {
	case "", "0.0.0.0", "::", "[::]":
		return "127.0.0.1"
	}
	return strings.Trim(listen, "[]")
}

func newSubscriptionProxy(target string, port int) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: target})
	director := proxy.Director
	proxy.Director = func(req *http.Request) {
		host := req.Host
		director(req)
		// The subscription templates and the optional domain validator use the
		// public host, not the loopback address.
		req.Host = host
		req.Header.Set("X-Forwarded-Proto", "https")
		if ip, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
			req.Header.Set("X-Real-IP", ip)
		}
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		logger.Warning("single port: subscription server is not reachable on port", port, ":", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}
	return proxy
}
