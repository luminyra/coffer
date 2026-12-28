package coffer

import (
	"context"
	"net/http"

	adapteridentity "github.com/luminyra/coffer/internal/adapter/identity"
	"github.com/luminyra/coffer/internal/adapter/persistence"
	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/coffer/internal/domain"
	porthttp "github.com/luminyra/coffer/internal/port/http"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
)

// White-box test bridges delegating directly to the 4-layer packages so
// existing root unit and integration tests exercise the refactored layers.

const (
	maxWaiting   = domain.MaxWaiting
	maxBody      = porthttp.MaxBody
	maxToken     = porthttp.MaxToken
	readersKept  = adapteridentity.ReadersKept
	v030Checksum = persistence.V030Checksum
)

func resultData(tenant, id string) string { return persistence.ResultData(tenant, id) }
func manages(p authz.Principal) bool      { return domain.Manages(adapteridentity.FromAuthz(p)) }
func invokes(p authz.Principal) bool      { return domain.Invokes(adapteridentity.FromAuthz(p)) }

type caller struct {
	authz.Principal
	tenant, token string
}

type permit struct {
	ID      string
	Grantor string
}

func (s *Server) serve(ep porthttp.Endpoint, manager bool) http.Handler {
	if s.http != nil {
		return s.http.Serve(ep, manager)
	}
	svc := application.New(application.Options{
		Identity: &adapteridentity.Adapter{Provider: s.identity},
	})
	h, err := porthttp.New(svc, porthttp.Options{})
	if err != nil {
		panic(err)
	}
	return h.Serve(ep, manager)
}

func (s *Server) vouch(ctx context.Context, c caller, permits []permit, approver string) ([]permit, bool, error) {
	dc := domain.Caller{
		Principal: adapteridentity.FromAuthz(c.Principal),
		Tenant:    c.tenant,
		Token:     c.token,
	}
	dp := make([]domain.Permit, len(permits))
	for i, p := range permits {
		dp[i] = domain.Permit{ID: p.ID, Grantor: p.Grantor}
	}
	kept, approved, err := application.Vouch(ctx, &adapteridentity.Adapter{Provider: s.identity}, dc, dp, approver)
	out := make([]permit, len(kept))
	for i, p := range kept {
		out[i] = permit{ID: p.ID, Grantor: p.Grantor}
	}
	return out, approved, err
}

func (s *Server) identify(ctx context.Context, token string) (domain.Caller, error) {
	return s.svc.Identify(ctx, token)
}

func (s *Server) lookInvocation(ctx context.Context, c domain.Caller, id string) (coffersdk.Invocation, error) {
	return s.svc.Queries().LookInvocation(ctx, c, id)
}

func (s *Server) invoke(ctx context.Context, c domain.Caller, key string, in coffersdk.Call) (coffersdk.Invocation, error) {
	return s.svc.Invoke(ctx, c, key, in)
}
