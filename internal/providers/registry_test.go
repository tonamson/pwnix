package providers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
)

type fakeAdapter struct {
	protocol domain.Protocol
	events   []StreamEvent
	err      error
}

func (f fakeAdapter) Protocol() domain.Protocol { return f.protocol }
func (f fakeAdapter) Stream(_ context.Context, _ domain.ProviderProfile, _ Credentials, _ Request) (<-chan StreamEvent, error) {
	if f.err != nil {
		return nil, f.err
	}
	ch := make(chan StreamEvent, len(f.events))
	for _, ev := range f.events {
		ch <- ev
	}
	close(ch)
	return ch, nil
}

func TestRegistryTestConnectionReturnsUsage(t *testing.T) {
	adapter := fakeAdapter{protocol: domain.ProtocolAnthropicMessages, events: []StreamEvent{
		{Type: EventTextDelta, Text: "pong"},
		{Type: EventUsage, Usage: &Usage{InputTokens: 3, OutputTokens: 2, TotalTokens: 5}},
		{Type: EventDone},
	}}
	reg := NewRegistryWith(map[domain.Protocol]Adapter{domain.ProtocolAnthropicMessages: adapter})
	usage, err := reg.TestConnection(context.Background(), domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, DefaultModel: "m"}, Credentials{APIKey: "k"}, "")
	require.NoError(t, err)
	require.Equal(t, 5, usage.TotalTokens)
}

func TestRegistryTestConnectionErrors(t *testing.T) {
	adapter := fakeAdapter{protocol: domain.ProtocolOpenAIChat, events: []StreamEvent{{Type: EventError, Error: "boom"}}}
	reg := NewRegistryWith(map[domain.Protocol]Adapter{domain.ProtocolOpenAIChat: adapter})
	_, err := reg.TestConnection(context.Background(), domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, DefaultModel: "m"}, Credentials{}, "")
	require.ErrorContains(t, err, "boom")
	_, err = NewRegistry().Adapter(domain.Protocol("unknown"))
	require.Error(t, err)
}
