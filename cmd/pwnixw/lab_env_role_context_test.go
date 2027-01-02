package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"pwnix/internal/domain"
)

type fakeEngGetter struct {
	engs map[string]domain.Engagement
	err  error
}

func (f *fakeEngGetter) GetEngagement(_ context.Context, id string) (*domain.Engagement, error) {
	if f.err != nil {
		return nil, f.err
	}
	e, ok := f.engs[id]
	if !ok {
		return nil, errors.New("not found")
	}
	return &e, nil
}

func TestLabEnvRoleContextProviderGrantsLabContextForEnvLab(t *testing.T) {
	p := &labEnvRoleContextProvider{store: &fakeEngGetter{engs: map[string]domain.Engagement{
		"lab-eng":  {ID: "lab-eng", Environment: domain.EnvironmentLab},
		"prod-eng": {ID: "prod-eng", Environment: domain.EnvironmentProduction},
	}}}

	// env=lab grants the lab context — lab_replay runs instead of failing.
	ctx := p.RoleCapabilityContext(context.Background(), &domain.Run{EngagementID: "lab-eng"}, nil)
	assert.True(t, ctx.HasLabContext, "env=lab must grant lab context")

	// env=production stays fail-closed.
	ctx = p.RoleCapabilityContext(context.Background(), &domain.Run{EngagementID: "prod-eng"}, nil)
	assert.False(t, ctx.HasLabContext, "env=production must not grant lab context")

	// Unknown engagement or store error fails closed.
	ctx = p.RoleCapabilityContext(context.Background(), &domain.Run{EngagementID: "missing"}, nil)
	assert.False(t, ctx.HasLabContext)

	// Nil store / nil run fail closed.
	var nilStore *labEnvRoleContextProvider
	assert.False(t, nilStore.RoleCapabilityContext(context.Background(), &domain.Run{EngagementID: "x"}, nil).HasLabContext)
	assert.False(t, p.RoleCapabilityContext(context.Background(), nil, nil).HasLabContext)
}
