package providers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"rtresearch/internal/domain"
)

type Registry struct {
	adapters map[domain.Protocol]Adapter
}

func NewRegistry() *Registry {
	return NewRegistryWith(map[domain.Protocol]Adapter{
		domain.ProtocolAnthropicMessages: NewAnthropicAdapter(),
		domain.ProtocolOpenAIResponses:   NewOpenAIResponsesAdapter(),
		domain.ProtocolOpenAIChat:        NewOpenAIChatAdapter(),
	})
}

func NewRegistryWith(adapters map[domain.Protocol]Adapter) *Registry {
	cp := make(map[domain.Protocol]Adapter, len(adapters))
	for k, v := range adapters {
		cp[k] = v
	}
	return &Registry{adapters: cp}
}

func (r *Registry) Adapter(p domain.Protocol) (Adapter, error) {
	a, ok := r.adapters[p]
	if !ok {
		return nil, fmt.Errorf("unsupported provider protocol %q", p)
	}
	return a, nil
}

func (r *Registry) TestConnection(ctx context.Context, profile domain.ProviderProfile, creds Credentials, model string) (Usage, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	adapter, err := r.Adapter(profile.Protocol)
	if err != nil {
		return Usage{}, err
	}
	if model == "" {
		model = strings.TrimSpace(profile.DefaultModel)
	}
	if model == "" {
		return Usage{}, errors.New("model is required")
	}
	req := Request{
		Model:     model,
		MaxTokens: 16,
		Messages:  []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "ping"}}}},
	}
	ch, err := adapter.Stream(ctx, profile, creds, req)
	if err != nil {
		return Usage{}, err
	}
	var usage *Usage
	for ev := range ch {
		switch ev.Type {
		case EventError:
			return Usage{}, errors.New(ev.Error)
		case EventUsage:
			u := *ev.Usage
			usage = &u
		}
	}
	if usage == nil {
		return Usage{Estimated: true}, nil
	}
	return *usage, nil
}
