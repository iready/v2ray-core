//go:build !confonly
// +build !confonly

package router

import (
	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/features/routing"
)

// TraceRoute evaluates routing rules in read-only mode without touching PickRoute's hot path
// or invoking DNS resolution. Callers pass domainOnlyCtx for domain-only matching and an
// optional withIPsCtx carrying pre-resolved target IPs for IpOnDemand / IpIfNonMatch strategies.
func (r *Router) TraceRoute(domainOnlyCtx, withIPsCtx routing.Context) (ruleIndex int, outboundTag string, matchedOnIPPass bool, err error) {
	if r == nil {
		return -1, "", false, common.ErrNoClue
	}

	firstCtx := domainOnlyCtx
	if r.domainStrategy == DomainStrategy_IpOnDemand && withIPsCtx != nil {
		firstCtx = withIPsCtx
	}

	if firstCtx != nil {
		for i, rule := range r.rules {
			if rule.Apply(firstCtx) {
				tag, tagErr := rule.GetTag()
				return i, tag, false, tagErr
			}
		}
	}

	if r.domainStrategy == DomainStrategy_IpIfNonMatch && withIPsCtx != nil {
		for i, rule := range r.rules {
			if rule.Apply(withIPsCtx) {
				tag, tagErr := rule.GetTag()
				return i, tag, true, tagErr
			}
		}
	}

	return -1, "", false, common.ErrNoClue
}
