package feedreview

import (
	"bytes"
	"context"
	"net/http"
)

// ReviewedExchange has no default transport. The owner must independently
// constrain dial targets, TLS, credentials, response headers and timeouts.
// The transport must perform one exchange without redirects or retries.
// Verify authenticates the exact feed independently of transport metadata.
type ReviewedExchange struct {
	Binding   ReviewedEndpoint                                                `json:"-"`
	Endpoint  string                                                          `json:"-"`
	Transport http.RoundTripper                                               `json:"-"`
	Verify    func(context.Context, FeedSource, []byte) (VerifiedFeed, error) `json:"-"`
}

// AcquireForReview connects the checked publisher reservation to a single
// public-object request. Only the coordinator can release a changed part.
func (x ReviewedExchange) AcquireForReview(ctx context.Context, ledger AcquisitionLedger, source PublicationSource, policy NetworkAcquisitionPolicy, clock func() int64) (string, AcquiredPart, error) {
	if ctx == nil || ctx.Err() != nil || x.Transport == nil || x.Verify == nil ||
		x.Binding.Source != source.Lease.Source || !publicFeedPath(x.Endpoint) || fingerprint([]byte(x.Endpoint)) != x.Binding.URLSHA256 {
		return "", AcquiredPart{}, ErrUnavailable
	}
	if _, ok := ctx.Deadline(); !ok {
		return "", AcquiredPart{}, ErrUnavailable
	}
	return policy.AcquireForReview(ctx, ledger, source, clock, x.fetch)
}

func (x ReviewedExchange) fetch(ctx context.Context, source FeedSource, c Conditions) (FetchResponse, VerifiedFeed) {
	req, err := c.request(ctx, x.Endpoint)
	if err != nil {
		return FetchResponse{Source: source, Failed: true}, VerifiedFeed{}
	}
	// Use RoundTrip directly. A client following a redirect could contact
	// another origin with validators from this reservation.
	res, sendErr := x.Transport.RoundTrip(req)
	out := ReadAcquisitionResponse(ctx, source, res)
	if sendErr != nil || res == nil || res.Request != req || req.Method != http.MethodGet || req.URL == nil || req.URL.String() != x.Endpoint || req.Host != req.URL.Host {
		// Retain server retry hints, but do not attribute an uncertain response
		// to a different source or accept its bytes.
		out.Failed, out.RetryUncertain, out.Bytes = true, true, nil
		return out, VerifiedFeed{}
	}
	if out.Failed || out.Status != http.StatusOK {
		return out, VerifiedFeed{}
	}
	proof, err := x.Verify(ctx, source, bytes.Clone(out.Bytes))
	if err != nil || ctx.Err() != nil {
		out.Failed, out.Bytes = true, nil
		return out, VerifiedFeed{}
	}
	return out, proof
}
