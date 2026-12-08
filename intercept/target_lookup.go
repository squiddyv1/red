package intercept

import (
	"context"
	"fmt"
)

// LookupAllowed decides whether the panel may resolve host on its own (the DNS
// lookup of asset enrichment) for the target scope ctx carries. It follows the
// gate's rule for resolving a name: no asset block rule matches it, and a pin of
// the scope on any port of it, a stored exemption on any port of it, or an
// operator-approved egress grant covers it. A lookup has no port, so an exemption
// on host:port approves the name on any port, as a pin does; a connection still
// needs its exact host and port. A derived exemption approves no lookup. A name
// nothing approved is refused and opens no approval request.
//
// Everything is read when it is called, so a pin or grant revoked before a queued
// lookup runs stops it.
//
// It fails closed: a nil context, no target scope, or a gated scope without its
// gate is refused. With the gate off the lookup may run; a non-name host is
// refused under a gated scope.
func LookupAllowed(ctx context.Context, host string) error {
	if ctx == nil {
		return lookupRefused(TargetGateUnavailable, host, "no target scope reached the lookup")
	}
	scope, ok := TargetScopeFromContext(ctx)
	switch {
	case !ok:
		return lookupRefused(TargetGateUnavailable, host, "no target scope reached the lookup")
	case scope.Enabled == nil || !scope.Enabled():
		return nil
	case scope.Interceptor == nil:
		return lookupRefused(TargetGateUnavailable, host, "the target scope carries no gate")
	}
	return scope.Interceptor.lookupAllowed(ctx, scope, host)
}

func (i *Interceptor) lookupAllowed(ctx context.Context, scope TargetScope, host string) error {
	kind, h, ok := normalizeHost(host, false)
	if !ok || kind != TargetDomain {
		return lookupRefused(TargetResolveFailed, host, "it is not a name")
	}
	c := &targetCheck{i: i, ctx: ctx, scope: scope}
	var err error
	if c.ref, err = scope.ref(); err != nil {
		return lookupRefused(TargetGateUnavailable, h, err.Error())
	}
	ct := &checkedTarget{Target: Target{Kind: kind, Host: h}}
	rules, err := i.targets.BlockRules(c.ref)
	if err != nil {
		return lookupRefused(TargetGateUnavailable, h, "the asset rules could not be read: "+err.Error())
	}
	if rule, hit := blockRule(rules, ct); hit {
		return lookupRefused(TargetRuleBlocked, h, "an asset rule blocks it. "+rule.Reason())
	}
	ex, err := i.loadExemptions()
	if err != nil {
		return lookupRefused(TargetGateUnavailable, h, "the exemption list could not be read: "+err.Error())
	}
	grants, err := i.targets.EgressGrants(c.ref)
	if err != nil {
		return lookupRefused(TargetGateUnavailable, h, "the egress grants could not be read: "+err.Error())
	}
	approved, err := c.nameApproved(ct, ex, grants)
	if err != nil {
		return lookupRefused(TargetGateUnavailable, h, "the pins could not be read: "+err.Error())
	}
	if !approved && !ex.storedName[h] {
		return lookupRefused(targetNotApproved, h, "it is not approved for "+scope.scopeName())
	}
	return nil
}

const targetNotApproved = "TARGET_NOT_APPROVED"

func lookupRefused(code, host, reason string) error {
	return fmt.Errorf("%s: %s is not looked up: %s", code, host, reason)
}
