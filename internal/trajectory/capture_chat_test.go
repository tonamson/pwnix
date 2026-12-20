package trajectory_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/trajectory"
)

func chatRecord(source domain.TrajectorySource, threadID, engagementID string) gateway.CallCapture {
	rec := fullCaptureRecord("")
	rec.ThreadSource = source
	rec.ThreadID = threadID
	rec.EngagementID = engagementID
	return rec
}

func TestCaptureServiceSupervisorChatModes(t *testing.T) {
	ctx := context.Background()
	forbidden := []string{"Sup3rSecret!", "sk-1234567890abcdef", "sid=abc123"}

	t.Run("full", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureFull)
		rec := chatRecord(domain.TrajectorySourceSupervisor, "sup-thread-1", h.engagementID)
		require.NoError(t, h.svc.CaptureCall(ctx, rec))
		require.NoError(t, h.svc.CaptureCall(ctx, rec))

		tr, err := h.st.GetChatTrajectory(ctx, domain.TrajectorySourceSupervisor, "sup-thread-1")
		require.NoError(t, err)
		require.Equal(t, h.engagementID, tr.EngagementID)
		require.Empty(t, tr.RunID)
		require.Equal(t, domain.EngagementProfileWeb, tr.Profile)
		require.Equal(t, domain.EnvironmentLab, tr.Environment)
		// One trajectory per (source, thread_id); both calls join it.
		require.Equal(t, 1, captureCountRows(t, h.st, "trajectories"))
		calls, err := h.st.ListLLMCallsByTrajectory(ctx, tr.ID)
		require.NoError(t, err)
		require.Len(t, calls, 2)
		require.Equal(t, "sup-thread-1", calls[0].ThreadID)
		require.Equal(t, h.engagementID, calls[0].EngagementID)
		require.Empty(t, calls[0].RunID)
		require.NotEmpty(t, calls[0].RequestArtifactID)

		steps, err := h.st.ListTrajectorySteps(ctx, tr.ID)
		require.NoError(t, err)
		require.NotEmpty(t, steps)
		var toolStep *domain.TrajectoryStep
		for i := range steps {
			require.NotEmpty(t, steps[i].ContentArtifactID)
			if steps[i].Kind == domain.TrajectoryStepTool && toolStep == nil {
				toolStep = &steps[i]
			}
		}
		require.NotNil(t, toolStep)
		content, err := h.blobs.Get(ctx, toolStep.ContentArtifactID)
		require.NoError(t, err)
		require.Contains(t, string(content), "[REDACTED]")
		assertNoForbiddenInDBAndBlobs(t, h.dbPath, h.blobsDir, forbidden)
	})

	t.Run("metadata", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureMetadata)
		require.NoError(t, h.svc.CaptureCall(ctx, chatRecord(domain.TrajectorySourceSupervisor, "sup-thread-2", h.engagementID)))
		tr, err := h.st.GetChatTrajectory(ctx, domain.TrajectorySourceSupervisor, "sup-thread-2")
		require.NoError(t, err)
		calls, err := h.st.ListLLMCallsByTrajectory(ctx, tr.ID)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Empty(t, calls[0].RequestArtifactID)
		require.Len(t, calls[0].RequestHash, 64)
		_, err = os.Stat(filepath.Join(h.blobsDir, "objects"))
		require.ErrorIs(t, err, os.ErrNotExist)
		assertNoForbiddenInDBAndBlobs(t, h.dbPath, h.blobsDir, forbidden)
	})

	t.Run("off", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureOff)
		require.NoError(t, h.svc.CaptureCall(ctx, chatRecord(domain.TrajectorySourceSupervisor, "sup-thread-3", h.engagementID)))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "llm_calls"))
	})

	t.Run("fails closed without redactor", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureFull)
		h.svc.Redactor = nil
		require.ErrorIs(t, h.svc.CaptureCall(ctx, chatRecord(domain.TrajectorySourceSupervisor, "sup-thread-4", h.engagementID)), trajectory.ErrRedactorRequired)
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "llm_calls"))
	})
}

func TestCaptureServiceAssistantChatUsesGlobalSetting(t *testing.T) {
	ctx := context.Background()
	// The engagement mode is full, but the assistant ignores it.
	h := newCaptureHarness(t, domain.TraceCaptureFull)
	rec := chatRecord(domain.TrajectorySourceAssistant, "asst-thread-1", "")

	// An explicit operator "off" override still suppresses assistant capture.
	require.NoError(t, h.st.PutSetting(ctx, domain.AssistantTraceCaptureModeSetting, "off", time.Now()))
	require.NoError(t, h.svc.CaptureCall(ctx, rec))
	require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))

	// Default (setting unset) is full: capture is always-on.
	require.NoError(t, h.st.DeleteSetting(ctx, domain.AssistantTraceCaptureModeSetting))
	require.NoError(t, h.svc.CaptureCall(ctx, rec))
	tr, err := h.st.GetChatTrajectory(ctx, domain.TrajectorySourceAssistant, "asst-thread-1")
	require.NoError(t, err)
	require.Empty(t, tr.EngagementID)
	require.Equal(t, "asst-thread-1", tr.ThreadID)
	calls, err := h.st.ListLLMCallsByTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, calls, 1)
	require.NotEmpty(t, calls[0].ResponseArtifactID)
	assertNoForbiddenInDBAndBlobs(t, h.dbPath, h.blobsDir, []string{"Sup3rSecret!", "sk-1234567890abcdef"})

	// An injected resolver (server ceiling) wins over the stored setting.
	h.svc.AssistantMode = func(context.Context) domain.TraceCaptureMode { return domain.TraceCaptureOff }
	require.NoError(t, h.svc.CaptureCall(ctx, chatRecord(domain.TrajectorySourceAssistant, "asst-thread-2", "")))
	_, err = h.st.GetChatTrajectory(ctx, domain.TrajectorySourceAssistant, "asst-thread-2")
	require.Error(t, err)

	// Chat records without a thread id are rejected.
	require.Error(t, h.svc.CaptureCall(ctx, chatRecord(domain.TrajectorySourceAssistant, "", "")))
}

func TestCaptureServiceRunCaptureIgnoresThreadAttribution(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureFull)
	rec := fullCaptureRecord(h.runID)
	// A RunID always wins: run capture behaves exactly as before.
	rec.ThreadSource = domain.TrajectorySourceAssistant
	rec.ThreadID = "ignored"
	require.NoError(t, h.svc.CaptureCall(ctx, rec))
	trs, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trs, 1)
	require.Equal(t, domain.TrajectorySourceRun, trs[0].Source)
	require.Empty(t, trs[0].ThreadID)
	require.Len(t, captureEventsOfKind(captureEvents(t, h), "trajectory_captured"), 1)
}
