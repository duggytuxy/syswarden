package fleetconsole

import (
	"context"
	"io"
	"net/http"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// BlockHandler is an unmounted read-only endpoint for a private TLS origin.
// The outer server must authenticate the viewer and bind the selected grant
// to the request context. No browser field can supply a grant or record ID.
// Use no response cache, compression or middleware that records page bytes.
type BlockHandler struct {
	Host    string
	Current func(context.Context) (BlockAccess, time.Time, error)
	Resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)
}

func (h BlockHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "private, no-store")
	header.Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Cross-Origin-Resource-Policy", "same-origin")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	// Use a single empty refusal for unavailable, invalid and forbidden reads.
	if h.Host == "" || h.Current == nil || h.Resolve == nil || r.Host != h.Host || r.TLS == nil || !r.TLS.HandshakeComplete ||
		r.Method != http.MethodGet || r.RequestURI != "/review/block" || r.URL == nil || r.URL.Path != r.RequestURI ||
		r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		len(r.Header.Values("Origin")) != 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) != 1 || site[0] != "same-origin" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// Middleware and HTTP/2 can wrap even a body of zero length. Require
	// an immediate EOF under the embedding server's request read deadline.
	if r.Body != nil {
		var probe [1]byte
		if n, err := r.Body.Read(probe[:]); n != 0 || err != io.EOF {
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}
	ctx := r.Context()
	page, err := ReadBlockPage(ctx, func() (BlockAccess, time.Time, error) { return h.Current(ctx) }, h.Resolve)
	if err != nil || ctx.Err() != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	header.Set("Content-Type", "text/html; charset=utf-8")
	// Never retry or append an error message after a partial delivery.
	_, _ = w.Write(page)
}
