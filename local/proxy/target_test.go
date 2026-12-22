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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/symfony-cli/cert"
	"github.com/symfony-cli/symfony-cli/util"
	. "gopkg.in/check.v1"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p) //nolint:wrapcheck // never fails
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (s *ProxySuite) TestParseTarget(c *C) {
	for raw, expected := range map[string]string{
		"3000":                   "//localhost:3000",
		"localhost:3000":         "//localhost:3000",
		"[::1]:3000":             "//[::1]:3000",
		"http://localhost:3000":  "http://localhost:3000",
		"https://localhost:3000": "https://localhost:3000",
	} {
		u, err := ParseTarget(raw)
		c.Assert(err, IsNil, Commentf(raw))
		c.Check(u.String(), Equals, expected)
	}
	for _, raw := range []string{"", "localhost", "ftp://localhost:21", "http://localhost:3000/foo", "http://"} {
		_, err := ParseTarget(raw)
		c.Check(err, NotNil, Commentf(raw))
	}
}

func (s *ProxySuite) TestReplaceDirTargets(c *C) {
	home := c.MkDir()
	p, err := Load(home)
	c.Assert(err, IsNil)
	c.Assert(p.AddDirDomains("/a", []string{"back", "moved"}), IsNil)

	replace := func(dir string, targets map[string]string) map[string]string {
		taken, err := p.ReplaceDirTargets(dir, targets)
		c.Assert(err, IsNil)
		return taken
	}

	c.Check(replace("/a", map[string]string{"Front": "3000", "moved": "3001"}), HasLen, 0)
	c.Check(p.GetTarget("front.wip").Host, Equals, "localhost:3000")
	c.Check(p.GetTarget("FRONT.wip"), NotNil)
	c.Check(p.GetTarget("front"), IsNil)
	c.Check(p.GetTarget("back.wip"), IsNil)
	c.Check(p.GetDomains("/a"), DeepEquals, []string{"back.wip"})

	// invalid values change nothing
	for target, expected := range map[[2]string]string{
		{"loop", "7080"}:             ".*proxy itself.*",
		{"loop", "0.0.0.0:7080"}:     ".*proxy itself.*",
		{"loop", "[::]:7080"}:        ".*proxy itself.*",
		{"loop", "LOCALHOST:7080"}:   ".*proxy itself.*",
		{"foo.wip", "4000"}:          ".*remove the TLD.*",
		{"*.foo", "4000"}:            ".*wildcards.*",
		{"foo", "ftp://localhost:1"}: ".*http or https.*",
	} {
		_, err := p.ReplaceDirTargets("/a", map[string]string{target[0]: target[1]})
		c.Check(err, ErrorMatches, expected)
	}
	_, err = p.ReplaceDirTargets("/a", map[string]string{"foo": "4000", "FOO": "4001"})
	c.Check(err, ErrorMatches, ".*more than once.*")

	// targets survive a reload
	p, err = Load(home)
	c.Assert(err, IsNil)
	c.Check(p.GetTargets("/a"), DeepEquals, map[string]string{"front.wip": "3000", "moved.wip": "3001"})

	// the last project wins, e.g. when a directory is renamed
	c.Check(replace("/b", map[string]string{"front": "3000", "back": "4000"}), DeepEquals, map[string]string{"front": "/a", "back": "/a"})
	c.Check(p.GetTargets("/a"), DeepEquals, map[string]string{"moved.wip": "3001"})
	c.Check(p.GetDir("back.wip"), Equals, "")
	c.Assert(p.ReplaceDirDomains("/c", []string{"Front"}), IsNil)
	c.Check(p.GetTarget("front.wip"), IsNil)
	c.Assert(p.AddDirDomains("/c", []string{"back"}), IsNil)
	c.Check(p.GetTarget("back.wip"), IsNil)

	// targets are removed when detached or not declared anymore
	c.Assert(p.RemoveDirDomains([]string{"moved"}), IsNil)
	c.Check(p.GetTarget("moved.wip"), IsNil)
	replace("/a", map[string]string{"front": "3000"})
	replace("/a", nil)
	c.Check(p.GetTargets("/a"), HasLen, 0)
}

func (s *ProxySuite) TestSchemeDetectorCache(c *C) {
	d := &schemeDetector{ttl: time.Hour}
	server := httptest.NewServer(http.NotFoundHandler())
	addr := server.Listener.Addr().String()
	c.Check(d.detect(context.Background(), addr), Equals, "http")
	server.Close()

	// same address, but with TLS now
	ln, err := net.Listen("tcp", addr)
	c.Assert(err, IsNil)
	server = httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Listener.Close()
	server.Listener = ln
	server.StartTLS()
	defer server.Close()
	c.Check(d.detect(context.Background(), addr), Equals, "http")
	d.forget(addr)
	d.ttl = 0
	c.Check(d.detect(context.Background(), addr), Equals, "https")

	// expired entries are not used
	server.Close()
	c.Check(d.detect(context.Background(), addr), Equals, "http")
}

func (s *ProxySuite) TestConfiguredProjectsWithTargets(c *C) {
	home := c.MkDir()
	defer util.OverrideHomeDir(home)()
	p, err := Load(home)
	c.Assert(err, IsNil)
	_, err = p.ReplaceDirTargets("/only-targets", map[string]string{"front": "3000"})
	c.Assert(err, IsNil)

	ps, err := ToConfiguredProjects()
	c.Assert(err, IsNil)
	c.Assert(ps["/only-targets"], NotNil)
	c.Check(ps["/only-targets"].Targets, DeepEquals, map[string]string{"front.wip": "3000"})
	c.Check(ps["/only-targets"].TargetScheme, Equals, "http")
}

func (s *ProxySuite) TestTargets(c *C) {
	ca, err := cert.NewCA(filepath.Join("testdata/certs"))
	c.Assert(err, IsNil)
	c.Assert(ca.LoadCA(), IsNil)

	echo := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Upgrade") == "websocket" {
				w.Header().Set("Connection", "Upgrade")
				w.Header().Set("Upgrade", "websocket")
				w.WriteHeader(http.StatusSwitchingProtocols)
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					fmt.Fprint(conn, "upgraded")
					conn.Close()
				}
				return
			}
			fmt.Fprint(w, strings.Join([]string{name, r.Host, r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Port")}, " "))
		})
	}
	plain := httptest.NewServer(echo("plain"))
	defer plain.Close()
	secure := httptest.NewTLSServer(echo("secure"))
	defer secure.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	c.Assert(err, IsNil)
	down := ln.Addr().String()
	ln.Close()

	logs := &lockedBuffer{}
	config := func() *Config {
		return &Config{
			TLD: "wip",
			Targets: map[string]Target{
				"plain":  {URL: plain.URL},
				"auto":   {URL: plain.Listener.Addr().String()},
				"secure": {URL: secure.Listener.Addr().String()},
				"down":   {URL: down},
			},
		}
	}
	newClient := func(ca *cert.CA) (*http.Client, func()) {
		front := httptest.NewServer(New(config(), ca, log.New(logs, "", 0), false, "1.2.3").handler)
		proxyURL, _ := url.Parse(front.URL)
		pool := x509.NewCertPool()
		if ca != nil {
			crt, err := x509.ParseCertificate(ca.AsTLS().Certificate[0])
			c.Assert(err, IsNil)
			pool.AddCert(crt)
		}
		tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}}
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}, func() {
			tr.CloseIdleConnections()
			front.Close()
		}
	}
	client, closeClient := newClient(ca)
	defer closeClient()

	for u, expected := range map[string]string{
		"https://plain.wip/":  "plain plain.wip https 443",
		"http://plain.wip/":   "plain plain.wip http 80",
		"https://auto.wip/":   "plain auto.wip https 443",
		"https://secure.wip/": "secure secure.wip https 443",
		"http://secure.wip/":  "secure secure.wip http 80",
	} {
		res, err := client.Get(u)
		c.Assert(err, IsNil, Commentf(u))
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		c.Check(string(body), Equals, expected)
	}

	res, err := client.Get("https://down.wip/")
	c.Assert(err, IsNil)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	c.Check(res.StatusCode, Equals, http.StatusBadGateway)
	// the reason is displayed and logged
	c.Check(string(body), Matches, "(?s).*dial tcp.*")
	c.Check(logs.String(), Matches, "(?s).*unable to proxy down.wip to http://"+down+": dial tcp.*")

	res, err = client.Get("http://plain.wip:8080/")
	c.Assert(err, IsNil)
	res.Body.Close()
	c.Check(res.StatusCode, Equals, http.StatusNotFound)

	// WebSockets
	for _, u := range []string{"https://plain.wip/", "http://plain.wip/", "https://secure.wip/"} {
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		res, err = client.Do(req)
		c.Assert(err, IsNil, Commentf(u))
		c.Check(res.StatusCode, Equals, http.StatusSwitchingProtocols)
		body, _ = io.ReadAll(res.Body)
		res.Body.Close()
		c.Check(string(body), Equals, "upgraded")
	}

	// without a CA, only HTTP is available
	noCA, closeNoCA := newClient(nil)
	defer closeNoCA()
	res, err = noCA.Get("http://plain.wip/")
	c.Assert(err, IsNil)
	res.Body.Close()
	c.Check(res.StatusCode, Equals, http.StatusOK)
	_, err = noCA.Get("https://plain.wip/")
	c.Check(err, NotNil)
}
