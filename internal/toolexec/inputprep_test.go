package toolexec

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeInputPreparer struct{ called bool }

func (f *fakeInputPreparer) PrepareToolInput(_ context.Context, req PrepareRequest) (PrepareResult, error) {
	f.called = true
	return PrepareResult{PreparedFields: map[string]string{"endpoint": "assigned.example"}}, nil
}

func TestInputPreparerRegistry(t *testing.T) {
	require.Error(t, RegisterInputPreparer("", &fakeInputPreparer{}))
	require.Error(t, RegisterInputPreparer("m10_test", nil))
	f := &fakeInputPreparer{}
	require.NoError(t, RegisterInputPreparer("m10_test", f))
	require.Error(t, RegisterInputPreparer("m10_test", f), "duplicate preparer rejected")
	res, err := PrepareToolInput(context.Background(), PrepareRequest{ToolName: "m10_test"})
	require.NoError(t, err)
	require.True(t, f.called)
	require.Equal(t, "assigned.example", res.PreparedFields["endpoint"])
}
