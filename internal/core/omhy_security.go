package core

import (
	"errors"
	"fmt"

	omclient "github.com/zjl88858/oh-my-hysteria/core/v2/client"
	"github.com/zjl88858/oh-my-hysteria/core/v2/pqc"
)

// OMHYSecurityPolicy expresses requirements, not observed handshake results.
// The zero value preserves upstream compatibility and normal certificate checks.
// PQC key exchange and the server leaf's signature key are independent.
type OMHYSecurityPolicy struct {
	RequirePQC   bool   `json:"requirePQC,omitempty"`
	PQCGroup     string `json:"pqcGroup,omitempty"`
	RequireMLDSA bool   `json:"requireMLDSA,omitempty"`
}

// normalized rejects invalid group names; a group pin always requires PQC.
func (p OMHYSecurityPolicy) normalized() (OMHYSecurityPolicy, error) {
	group, err := pqc.ParseGroup(p.PQCGroup)
	if err != nil {
		// Do not echo imported text, which may be long, sensitive or hostile.
		return OMHYSecurityPolicy{}, errors.New("unsupported OMHY PQC key-exchange group")
	}
	if p.PQCGroup != "" {
		p.PQCGroup = group.CurvePreferences(false)[0].String()
		p.RequirePQC = true
	}
	return p, nil
}

// Merge takes the stricter value from a trusted local floor and a node's
// requested policy. A different explicit group is an error, not a downgrade.
func (floor OMHYSecurityPolicy) Merge(request OMHYSecurityPolicy) (OMHYSecurityPolicy, error) {
	base, err := floor.normalized()
	if err != nil {
		return OMHYSecurityPolicy{}, fmt.Errorf("local policy: %w", err)
	}
	node, err := request.normalized()
	if err != nil {
		return OMHYSecurityPolicy{}, fmt.Errorf("node policy: %w", err)
	}
	if base.PQCGroup != "" && node.PQCGroup != "" && base.PQCGroup != node.PQCGroup {
		return OMHYSecurityPolicy{}, errors.New("node PQC group conflicts with the local pin")
	}
	if base.PQCGroup == "" {
		base.PQCGroup = node.PQCGroup
	}
	base.RequirePQC = base.RequirePQC || node.RequirePQC
	base.RequireMLDSA = base.RequireMLDSA || node.RequireMLDSA
	return base, nil
}

// Both regular and TUN node connections pass here on initial connect and
// reconnect. Leave certificate chain and DNS-name verification to crypto/tls.
func configWithSecurity(sel Selection, cfg *omclient.Config) (*omclient.Config, error) {
	if cfg == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName == "" {
		return nil, errors.New("OMHY requires a verified server identity")
	}
	p, err := sel.SecurityFloor.Merge(sel.Node.Security)
	if err != nil {
		return nil, err
	}
	group, err := pqc.ParseGroup(p.PQCGroup)
	if err != nil {
		return nil, err
	}
	cfg.QUICConfig.RequirePQC, cfg.QUICConfig.PQCGroup = p.RequirePQC, group
	cfg.TLSConfig.RequireMLDSA = p.RequireMLDSA
	return cfg, nil
}
