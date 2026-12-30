package coffer

import (
	"context"
	"errors"
	"time"
)

// WaitApproval waits only while a decision is outstanding. An approved
// invocation still requires the caller to repeat the original Invoke.
// A zero interval means two seconds. Without a deadline the wait is five minutes.
func (c *Client) WaitApproval(ctx context.Context, token, id string, interval time.Duration) (Invocation, error) {
	return c.wait(ctx, token, id, interval, true)
}

// WaitInvocation also waits through pending execution. It returns immediately
// on approved (caller action required), denied, success, failed or unknown.
// Neither wait retries a write. The timing defaults are those of WaitApproval.
func (c *Client) WaitInvocation(ctx context.Context, token, id string, interval time.Duration) (Invocation, error) {
	return c.wait(ctx, token, id, interval, false)
}
func (c *Client) wait(ctx context.Context, token, id string, interval time.Duration, approvalOnly bool) (Invocation, error) {
	if interval < 0 {
		return Invocation{}, ErrInvalid
	}
	if interval == 0 {
		interval = 2 * time.Second
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
	}
	for {
		if err := ctx.Err(); err != nil {
			return Invocation{}, err
		}
		inv, err := c.Invocation(ctx, token, id)
		if err != nil {
			return Invocation{}, err
		}
		if inv.ID != id {
			return Invocation{}, errors.New("coffer: mismatched invocation ID")
		}
		switch inv.State {
		case StateApproved, StateDenied, StateSuccess, StateFailed, StateUnknown:
			return inv, nil
		case StatePending:
			if approvalOnly {
				return inv, nil
			}
		case StateWaiting:
		default:
			return Invocation{}, errors.New("coffer: unrecognized invocation state")
		}
		select {
		case <-ctx.Done():
			return Invocation{}, ctx.Err()
		case <-time.After(interval):
		}
	}
}
