package action

import (
	"context"
	"maps"
	"slices"

	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/coffer/internal/domain"
)

// Adapter adapts *Engine to the application.ActionRunner outbound port.
type Adapter struct {
	Engine *Engine
}

var _ application.ActionRunner = (*Adapter)(nil)

// ProviderNames returns the sorted names of all configured providers.
func (a *Adapter) ProviderNames() []string {
	return slices.Sorted(maps.Keys(a.Engine.Providers))
}

// Provider returns metadata for the named provider.
func (a *Adapter) Provider(name string) (application.ProviderInfo, bool) {
	p, ok := a.Engine.Providers[name]
	if !ok || p == nil {
		return application.ProviderInfo{}, false
	}
	return application.ProviderInfo{Name: name, Title: p.Title, Origin: p.Origin}, true
}

// ActionNames returns the sorted names of all compiled actions.
func (a *Adapter) ActionNames() []string { return a.Engine.Names() }

// Action returns the adapted action by name, or nil if unknown.
func (a *Adapter) Action(name string) application.Action {
	act := a.Engine.Action(name)
	if act == nil {
		return nil
	}
	return adaptedAction{act}
}

// Do performs act with params and secret via the underlying Engine.
func (a *Adapter) Do(ctx context.Context, act application.Action, params application.ActionParams, secret string) domain.ActionOutcome {
	raw := act.(adaptedAction).Action
	out := a.Engine.Do(ctx, raw, Params(params), secret)
	return domain.ActionOutcome{
		State:      domain.ActionState(out.State),
		Reason:     out.Reason,
		Result:     out.Result,
		Status:     out.Status,
		UpstreamID: out.UpstreamID,
		Wait:       out.Wait,
	}
}

// Check asks the provider whether it accepts secret.
func (a *Adapter) Check(ctx context.Context, provider, secret string) string {
	return a.Engine.Check(ctx, provider, secret)
}

// Resolve looks up the numeric ID behind a resolvable name.
func (a *Adapter) Resolve(ctx context.Context, act application.Action, param, value, secret string) (id, label, reason string) {
	raw := act.(adaptedAction).Action
	return a.Engine.Resolve(ctx, raw, param, value, secret)
}

type adaptedAction struct {
	*Action
}

func (a adaptedAction) Title() string               { return a.Action.Title }
func (a adaptedAction) Description() string         { return a.Action.Description }
func (a adaptedAction) Provider() string            { return a.Action.Provider }
func (a adaptedAction) Version() int64              { return a.Action.Version }
func (a adaptedAction) Effect() domain.ActionEffect { return domain.ActionEffect(a.Action.Effect) }
func (a adaptedAction) Bind(raw []byte) (application.ActionParams, error) {
	p, err := a.Action.Bind(raw)
	return application.ActionParams(p), err
}
