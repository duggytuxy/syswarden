package fleetconsole

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestPrivateBlockDeliveryRequiresBoundRequest(t *testing.T) {
	records, access, at := blockPageFixture(t)
	for _, phase := range []string{"active", "wrapped", "unexpected", "old", "host", "path", "query", "body", "method", "origin", "cross-site", "duplicate", "missing", "cleartext", "handshake", "revoked", "canceled", "changed", "late"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const path = "/review/block"
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
			req.TLS = &tls.ConnectionState{HandshakeComplete: true}
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			calls, reads := 0, 0
			h := BlockHandler{Host: req.Host, Current: func(bound context.Context) (BlockAccess, time.Time, error) {
				calls++
				if bound != ctx {
					t.Fatal("lost request binding")
				}
				a := access
				if phase == "old" {
					a.Grant.Selection.MaxAge = 5 * time.Second
				}
				if phase == "revoked" || phase == "late" && calls == 3 {
					a.Session.Revoked = true
				}
				return a, at, nil
			}, Resolve: func(bound context.Context, pins v5.BlockPins) (v5.BlockRecords, error) {
				reads++
				if bound != ctx || pins != access.Grant.Selection.Pins {
					t.Fatal("unapproved lookup")
				}
				v := records
				if phase == "changed" {
					v.Control.ObserverID = "changed"
				}
				return v, nil
			}}
			switch phase {
			case "host":
				req.Host = "other.invalid"
			case "path":
				req.URL.Path = "/other"
			case "query":
				req.RequestURI += "?id=other"
			case "wrapped":
				req.Body = io.NopCloser(strings.NewReader(""))
			case "unexpected":
				req.Body = io.NopCloser(strings.NewReader("x"))
			case "body":
				req.ContentLength = 1
			case "method":
				req.Method = http.MethodHead
			case "origin":
				req.Header.Set("Origin", "null")
			case "cross-site":
				req.Header.Set("Sec-Fetch-Site", "cross-site")
			case "duplicate":
				req.Header.Add("Sec-Fetch-Site", "same-origin")
			case "missing":
				req.Header.Del("Sec-Fetch-Site")
			case "cleartext":
				req.TLS = nil
			case "handshake":
				req.TLS.HandshakeComplete = false
			case "canceled":
				cancel()
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Header().Get("Cache-Control") != "private, no-store" || out.Header().Get("Referrer-Policy") != "no-referrer" ||
				out.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" || !strings.Contains(out.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
				t.Fatal("missing response policy")
			}
			if phase == "active" || phase == "wrapped" || phase == "old" {
				label := "<dd>Active</dd>"
				if phase == "old" {
					label = "The observation is too old."
				}
				if out.Code != http.StatusOK || calls != 3 || reads != 1 || !strings.Contains(out.Body.String(), label) {
					t.Fatal(out.Code, calls, reads, label)
				}
				return
			}
			if out.Code != http.StatusNotFound || out.Body.Len() != 0 {
				t.Fatal("disclosive refusal")
			}
			if phase == "changed" || phase == "late" {
				if reads != 1 {
					t.Fatal("missing final check")
				}
			} else if reads != 0 {
				t.Fatal("read before admission")
			}
		})
	}
}
