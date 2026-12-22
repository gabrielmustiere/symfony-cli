/*
 * Copyright (c) 2021-present Fabien Potencier <fabien@symfony.com>
 *
 * This file is part of Symfony CLI project
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"html/template"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"
	"github.com/symfony-cli/cert"
	"github.com/symfony-cli/symfony-cli/local/html"
)

// Target is an arbitrary local HTTP(S) server exposed under a proxy domain
type Target struct {
	URL string `json:"url"`
	Dir string `json:"dir,omitempty"`
}

// ParseTarget accepts "3000", "localhost:3000", "http://..." and "https://..."
// The scheme is empty when it must be detected.
func ParseTarget(s string) (*url.URL, error) {
	raw := s
	if !strings.Contains(s, ":") {
		s = "localhost:" + s
	}
	if !strings.Contains(s, "://") {
		s = "auto://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	switch u.Scheme {
	case "auto":
		u.Scheme = ""
		if u.Port() == "" {
			return nil, errors.Errorf("target %q must have a port", raw)
		}
	case "http", "https":
	default:
		return nil, errors.Errorf("target %q must use http or https", raw)
	}
	if u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return nil, errors.Errorf("target %q must be an origin (host and port only)", raw)
	}
	return u, nil
}

// GetTarget returns the target exposed under a domain (with its TLD), or nil
func (c *Config) GetTarget(domain string) *url.URL {
	c.mu.RLock()
	defer c.mu.RUnlock()
	name, ok := strings.CutSuffix(strings.ToLower(domain), "."+c.TLD)
	if !ok {
		return nil
	}
	t, ok := c.Targets[name]
	if !ok {
		return nil
	}
	u, err := ParseTarget(t.URL)
	if err != nil {
		return nil
	}
	return u
}

// GetTargets returns the targets declared by a project, indexed by domain (with the TLD)
func (c *Config) GetTargets(dir string) map[string]string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	targets := map[string]string{}
	for name, t := range c.Targets {
		if t.Dir == dir {
			targets[name+"."+c.TLD] = t.URL
		}
	}
	return targets
}

func (c *Config) targetDirs() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	dirs := []string{}
	for _, t := range c.Targets {
		dirs = append(dirs, t.Dir)
	}
	return dirs
}

// TargetScheme returns the best scheme the proxy can offer for targets: HTTPS needs the local CA
func (c *Config) TargetScheme() string {
	ca, err := cert.NewCA(filepath.Join(filepath.Dir(c.path), "certs"))
	if err != nil || !ca.HasCA() {
		return "http"
	}
	return "https"
}

// ReplaceDirTargets makes targets the only ones declared by a project.
// Like for domains, the last project using a name wins; it returns the names taken
// from other projects, indexed by name with the directory they were used by.
func (c *Config) ReplaceDirTargets(dir string, targets map[string]string) (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// validate everything first to never apply a partial change
	wanted := map[string]Target{}
	for name, raw := range targets {
		if strings.HasSuffix(name, "."+c.TLD) {
			return nil, errors.Errorf(`domain "%s" must not end with the "%s" TLD, please remove the TLD`, name, c.TLD)
		}
		if name == "" || strings.Contains(name, "*") {
			return nil, errors.Errorf(`target domain "%s" must be an exact name, wildcards are not supported`, name)
		}
		u, err := ParseTarget(raw)
		if err != nil {
			return nil, err
		}
		if isLoopback(u.Hostname()) && u.Port() == strconv.Itoa(c.Port) {
			return nil, errors.Errorf(`target "%s" for domain "%s" is the proxy itself`, raw, name)
		}
		name = strings.ToLower(name)
		if _, ok := wanted[name]; ok {
			return nil, errors.Errorf(`target domain "%s" is defined more than once`, name)
		}
		wanted[name] = Target{URL: raw, Dir: dir}
	}

	taken := map[string]string{}
	changed := false
	for name, t := range c.Targets {
		if _, keep := wanted[name]; t.Dir == dir && !keep {
			delete(c.Targets, name)
			changed = true
		}
	}
	for domain, d := range c.domains {
		name := strings.ToLower(domain)
		if _, ok := wanted[name]; ok {
			if d != dir {
				taken[name] = d
			}
			delete(c.domains, domain)
			changed = true
		}
	}
	for name, t := range wanted {
		if previous, ok := c.Targets[name]; ok && previous.Dir != dir {
			taken[name] = previous.Dir
		}
		if c.Targets[name] != t {
			if c.Targets == nil {
				c.Targets = map[string]Target{}
			}
			c.Targets[name] = t
			changed = true
		}
	}
	if !changed {
		return taken, nil
	}
	return taken, c.Save()
}

type targetKey struct{}

// connListener feeds hijacked connections to an http.Server
type connListener chan net.Conn

func (l connListener) Accept() (net.Conn, error) { return <-l, nil }
func (l connListener) Close() error              { return nil }
func (l connListener) Addr() net.Addr            { return &net.TCPAddr{} }

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b) //nolint:wrapcheck // io.EOF must be returned as is
}

const schemeCacheDuration = 5 * time.Second

type detectedScheme struct {
	scheme  string
	expires time.Time
}

// schemeDetector finds out if servers talk HTTP or HTTPS, remembering answers for a short time
// as probing can be slow with plain HTTP servers that do not reject TLS handshakes right away
type schemeDetector struct {
	ttl   time.Duration
	cache sync.Map
}

func (s *schemeDetector) detect(ctx context.Context, addr string) string {
	if v, ok := s.cache.Load(addr); ok {
		if d := v.(detectedScheme); time.Now().Before(d.expires) {
			return d.scheme
		}
	}

	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		// not reachable, do not remember anything
		return "http"
	}
	defer conn.Close()

	scheme := "http"
	if err := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(ctx); err == nil {
		scheme = "https"
	}
	s.cache.Store(addr, detectedScheme{scheme, time.Now().Add(s.ttl)})
	return scheme
}

func (s *schemeDetector) forget(addr string) {
	s.cache.Delete(addr)
}

// isLoopback also accepts unspecified addresses (0.0.0.0 and ::) as connecting to them reaches this machine
func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || (ip != nil && (ip.IsLoopback() || ip.IsUnspecified()))
}

// withTargets intercepts requests for targets, everything else goes to next untouched
func (p *Proxy) withTargets(next http.Handler, tlsConfig *tls.Config, logger *log.Logger) http.Handler {
	strict := http.DefaultTransport.(*http.Transport).Clone()
	strict.Proxy = nil
	loopback := strict.Clone()
	// local servers usually have a self-signed certificate
	loopback.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	detector := &schemeDetector{ttl: schemeCacheDuration}
	rp := &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(r *httputil.ProxyRequest) {
			t := r.In.Context().Value(targetKey{}).(*url.URL)
			r.Out.URL.Scheme, r.Out.URL.Host = t.Scheme, t.Host
			// the server must see the domain, not its own address
			r.Out.Host = r.In.Host
			r.SetXForwarded()
			port := "80"
			if r.In.TLS != nil {
				port = "443"
			}
			r.Out.Header.Set("X-Forwarded-Port", port)
		},
		Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			if isLoopback(r.URL.Hostname()) {
				return loopback.RoundTrip(r)
			}
			return strict.RoundTrip(r)
		}),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			t := r.Context().Value(targetKey{}).(*url.URL)
			// the server might have been restarted with another scheme
			detector.forget(t.Host)
			// nothing is wrong with the server when the client leaves
			if !errors.Is(err, context.Canceled) {
				logger.Printf("unable to proxy %s to %s://%s: %s", r.Host, t.Scheme, t.Host, err)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, html.WrapHTML("Proxy Error", html.CreateErrorTerminal("# Unable to get a response from %s://%s\n# %s", t.Scheme, t.Host, template.HTMLEscapeString(err.Error()))+html.CreateAction("", "Retry"), ""))
		},
	}
	serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r.Host)
		t := p.GetTarget(host)
		if t == nil {
			http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
			return
		}
		if t.Scheme == "" {
			t.Scheme = detector.detect(r.Context(), t.Host)
		}
		rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), targetKey{}, t)))
	})

	plain, secure := make(connListener), make(connListener)
	// these servers never stop as their listeners never fail
	go func() { _ = (&http.Server{Handler: serve, ErrorLog: logger}).Serve(plain) }()
	if tlsConfig != nil {
		go func() {
			_ = (&http.Server{Handler: serve, TLSConfig: tlsConfig.Clone(), ErrorLog: logger}).ServeTLS(secure, "", "")
		}()
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.GetTarget(hostOnly(r.Host)) == nil {
			next.ServeHTTP(w, r)
			return
		}
		_, port, _ := net.SplitHostPort(r.Host)
		if r.Method != http.MethodConnect {
			// same rule as for the other domains
			if port != "" && port != "80" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, html.WrapHTML("Proxy Error", html.CreateErrorTerminal("You must use port 80 for HTTP requests (%s used)", template.HTMLEscapeString(port))+
					html.CreateAction(fmt.Sprintf("http://%s/", hostOnly(r.Host)), "Go to port 80"), ""))
				return
			}
			serve.ServeHTTP(w, r)
			return
		}
		l := plain
		if port == "443" {
			if tlsConfig == nil {
				http.Error(w, "no local CA, HTTPS is not available", http.StatusBadGateway)
				return
			}
			l = secure
		} else if port != "80" {
			http.Error(w, "use port 80 or 443", http.StatusBadGateway)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		fmt.Fprint(conn, "HTTP/1.1 200 OK\r\n\r\n")
		l <- bufferedConn{conn, rw.Reader}
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func (p *Proxy) targetsIndex() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.Targets) == 0 {
		return ""
	}
	scheme := p.TargetScheme()
	content := "<br><table><tr><th>Domain<th>Target"
	for _, name := range slices.Sorted(maps.Keys(p.Targets)) {
		u := template.HTMLEscapeString(fmt.Sprintf("%s://%s.%s/", scheme, name, p.TLD))
		content += fmt.Sprintf(`<tr><td><a href="%s">%s</a><td>%s`, u, u, template.HTMLEscapeString(p.Targets[name].URL))
	}
	return content + "</table>"
}
