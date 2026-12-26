package policy_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func TestPolicyCryptoPackClassesAndStepUp(t *testing.T) {
	require.Equal(t, "crypto", policy.PackCrypto)
	require.Equal(t, policy.ToolClass("crypto_discovery"), policy.ClassCryptoDiscovery)
	require.Equal(t, policy.ToolClass("crypto_transfer"), policy.ClassCryptoTransfer)
	require.True(t, policy.ValidPack(policy.PackCrypto))
	require.True(t, policy.ValidApprovalClass("crypto_discovery"))
	require.True(t, policy.ValidApprovalClass("crypto_transfer"))
	require.True(t, policy.IsCryptoApprovalClass("crypto_discovery"))
	require.True(t, policy.IsCryptoApprovalClass("crypto_transfer"))
	require.False(t, policy.IsDangerousApprovalClass("crypto_discovery"))
	require.True(t, policy.IsDangerousApprovalClass("crypto_transfer"))

	// DefaultStepUpClasses appends crypto_transfer additively and preserves the
	// existing seven defaults in order.
	base := domain.DefaultStepUpClasses()
	require.Equal(t, []string{
		"c2_listener", "credential_dump", "persistence", "destructive",
		"cloud_write", "l2_poisoning", "pivot_tunnel",
		"exfiltration", "defense_impairment", "impact", "initial_access",
		"identity_cloud", "kubernetes_access", "endpoint_access", "mobile_dynamic",
	}, base)
	require.Equal(t, append(append([]string(nil), base...), "crypto_transfer"), policy.DefaultStepUpClasses())

	// crypto_transfer requires explicit approval/step-up in every mode and
	// cannot be auto-allowed by a campaign rule.
	for _, pol := range []domain.EngagementPolicy{riskPolicy(), strictPolicy()} {
		got := policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
			Name: "crypto_sweep_execute", Pack: policy.PackCrypto, Class: policy.ClassCryptoTransfer,
			Risk: "low", ApprovalClass: "crypto_transfer",
		}, testNow)
		require.Equal(t, policy.DecisionRequireApproval, got.Kind)
	}
	eng := v2Engagement()
	pol := v2Policy(`[{"id":"allow","action_class":"crypto_transfer","decision":"auto_allow"}]`)
	d := policy.EvaluateV2(policy.ActionContext{
		Tool: "crypto_sweep_execute", ActionClass: "crypto_transfer", Risk: "low",
		Engagement: eng, Policy: pol,
	})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	d = policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "crypto_sweep_execute", Pack: policy.PackCrypto, ActionClass: "crypto_transfer",
		ApprovalClass: "crypto_transfer", Risk: "low",
		Engagement: eng, Policy: pol, Now: testNow,
	})
	require.Equal(t, policy.DecisionStepUp, d.Decision)

	// crypto_discovery is read-only low/medium: low risk is auto-allowed under
	// risk_based policy, medium still requires approval, strict always requires.
	discovery := policy.ToolMeta{
		Name: "crypto_wallet_inspect", Pack: policy.PackCrypto, Class: policy.ClassCryptoDiscovery,
		Risk: "low", ApprovalClass: "crypto_discovery",
	}
	require.Equal(t, policy.DecisionAllow, policy.Evaluate(activeEngagement(), riskPolicy(), discovery, testNow).Kind)
	discovery.Risk = "medium"
	require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(activeEngagement(), riskPolicy(), discovery, testNow).Kind)
	discovery.Risk = "low"
	require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(activeEngagement(), strictPolicy(), discovery, testNow).Kind)

	// Crypto pack participates in the existing pack allowlist without weakening
	// unrelated pack denial.
	allowCrypto := riskPolicy()
	allowCrypto.AllowedPacksTools = []string{policy.PackCrypto}
	require.Equal(t, policy.DecisionAllow, policy.Evaluate(activeEngagement(), allowCrypto, discovery, testNow).Kind)
	require.Equal(t, policy.DecisionDeny, policy.Evaluate(activeEngagement(), allowCrypto, policy.ToolMeta{
		Name: "other_tool", Pack: policy.PackAPTInternal, Class: policy.ClassInternal, Risk: "low",
	}, testNow).Kind)
	require.Equal(t, policy.DecisionDeny, policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
		Name: "crypto_bad_class", Pack: policy.PackCrypto, Class: policy.ToolClass("unknown"), Risk: "low",
	}, testNow).Kind)
}

func TestPolicyCryptoCapsDefaults(t *testing.T) {
	caps := policy.DefaultCryptoCaps()
	require.Equal(t, 20, caps.MaxProofRunsPerDay)
	require.Equal(t, 200, caps.MaxFindingsPerProof)
	require.Equal(t, 50, caps.MaxPlansPerDay)
	require.Equal(t, 10, caps.MaxTransfersPerPlan)
	require.Equal(t, 1000, caps.MaxRPCCallsPerRun)
	require.Equal(t, 30, caps.MaxRunMinutes)
	require.Equal(t, int64(8<<20), caps.MaxCaptureBytes)
	require.Equal(t, int64(256<<20), caps.MaxRunEvidenceBytes)
	require.Equal(t, 10, caps.MaxDestinations)
	require.Equal(t, 3, caps.MaxChains)

	require.Equal(t, map[string]string{
		"evm": "100000000000000000000", "solana": "1000000000000", "bitcoin": "1000000000",
	}, caps.AmountCaps["lab_local"])
	require.Equal(t, map[string]string{
		"evm": "10000000000000000000", "solana": "100000000000", "bitcoin": "100000000",
	}, caps.AmountCaps["testnet"])
	require.Equal(t, map[string]string{
		"evm": "0", "solana": "0", "bitcoin": "0",
	}, caps.AmountCaps["mainnet"])

	evmLab := caps.FeeCaps["evm"]["lab_local"]
	require.Equal(t, "100000000000", evmLab.MaxFeeAtomic)
	require.Equal(t, "10000000000", evmLab.MaxPriorityFeeAtomic)
	require.Equal(t, "100000000000000000", evmLab.MaxTotalFeeAtomic)
	require.Equal(t, 10, evmLab.MaxFeePercent)
	evmTestnet := caps.FeeCaps["evm"]["testnet"]
	require.Equal(t, "10000000000", evmTestnet.MaxFeeAtomic)
	require.Equal(t, "1000000000", evmTestnet.MaxPriorityFeeAtomic)
	require.Equal(t, "10000000000000000", evmTestnet.MaxTotalFeeAtomic)
	evmMainnet := caps.FeeCaps["evm"]["mainnet"]
	require.Equal(t, "0", evmMainnet.MaxFeeAtomic)
	require.Equal(t, "0", evmMainnet.MaxPriorityFeeAtomic)
	require.Equal(t, "0", evmMainnet.MaxTotalFeeAtomic)

	solLab := caps.FeeCaps["solana"]["lab_local"]
	require.Equal(t, "5000", solLab.MaxFeeAtomic)
	require.Equal(t, "", solLab.MaxPriorityFeeAtomic)
	require.Equal(t, "50000", solLab.MaxTotalFeeAtomic)
	require.Equal(t, "500", caps.FeeCaps["solana"]["testnet"].MaxFeeAtomic)
	require.Equal(t, "0", caps.FeeCaps["solana"]["mainnet"].MaxFeeAtomic)
	require.Equal(t, 50, caps.FeeCaps["bitcoin"]["lab_local"].MaxSatPerVbyte)
	require.Equal(t, 5, caps.FeeCaps["bitcoin"]["testnet"].MaxSatPerVbyte)
	require.Equal(t, 0, caps.FeeCaps["bitcoin"]["mainnet"].MaxSatPerVbyte)
	for network, entry := range map[string]policy.CryptoFeeCap{
		"evm": evmLab, "solana": solLab, "bitcoin": caps.FeeCaps["bitcoin"]["lab_local"],
	} {
		require.Equal(t, 10, entry.MaxFeePercent, network)
	}
}

func TestPolicyCryptoEffectiveCapsAndOverrides(t *testing.T) {
	baseCfg := domain.CryptoProofConfig{EngagementID: "eng-1", CapsJSON: "{}"}
	caps, err := policy.EffectiveCryptoCaps(baseCfg)
	require.NoError(t, err)
	require.Equal(t, policy.DefaultCryptoCaps().MaxRunMinutes, caps.MaxRunMinutes)

	cfg := domain.CryptoProofConfig{
		EngagementID: "eng-1",
		CapsJSON: `{
			"max_proof_runs_per_day": 5,
			"max_transfers_per_plan": 2,
			"max_run_minutes": 4,
			"max_capture_bytes": 1048576,
			"max_destinations_per_engagement": 3,
			"amount_caps": {"mainnet": {"evm": "5000000000000000000"}},
			"fee_caps": {"evm": {"mainnet": {
				"max_fee_atomic": "20000000000",
				"max_priority_fee_atomic": "2000000000",
				"max_total_fee_atomic": "10000000000000000"
			}}}
		}`,
	}
	caps, err = policy.EffectiveCryptoCaps(cfg)
	require.NoError(t, err)
	require.Equal(t, 5, caps.MaxProofRunsPerDay)
	require.Equal(t, 2, caps.MaxTransfersPerPlan)
	require.Equal(t, 4, caps.MaxRunMinutes)
	require.Equal(t, int64(1048576), caps.MaxCaptureBytes)
	require.Equal(t, 3, caps.MaxDestinations)
	require.Equal(t, "5000000000000000000", caps.AmountCaps["mainnet"]["evm"])
	require.Equal(t, "0", caps.AmountCaps["mainnet"]["solana"])
	require.Equal(t, "20000000000", caps.FeeCaps["evm"]["mainnet"].MaxFeeAtomic)
	require.Equal(t, "2000000000", caps.FeeCaps["evm"]["mainnet"].MaxPriorityFeeAtomic)
	require.Equal(t, "10000000000000000", caps.FeeCaps["evm"]["mainnet"].MaxTotalFeeAtomic)
	require.Equal(t, 10, caps.FeeCaps["evm"]["mainnet"].MaxFeePercent)
	// Unspecified networks/chains keep their defaults.
	require.Equal(t, "100000000000000000000", caps.AmountCaps["lab_local"]["evm"])

	for name, raw := range map[string]string{
		"unknown field":     `{"max_native_atomic_total":1}`,
		"negative count":    `{"max_proof_runs_per_day":-1}`,
		"negative amount":   `{"amount_caps":{"lab_local":{"evm":"-1"}}}`,
		"non-atomic amount": `{"amount_caps":{"lab_local":{"evm":"1.5"}}}`,
		"unknown chain":     `{"amount_caps":{"cosmos":{"lab_local":"1"}}}`,
		"unknown network":   `{"amount_caps":{"evm":{"devnet":"1"}}}`,
		"bad fee percent":   `{"fee_caps":{"evm":{"lab_local":{"max_fee_percent":101}}}}`,
		"negative fee":      `{"fee_caps":{"evm":{"lab_local":{"max_fee_atomic":"-1"}}}}`,
		"negative sat":      `{"fee_caps":{"bitcoin":{"lab_local":{"max_sat_per_vbyte":-1}}}}`,
		"malformed json":    `{`,
		"non object":        `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := policy.EffectiveCryptoCaps(domain.CryptoProofConfig{EngagementID: "eng-1", CapsJSON: raw})
			require.Error(t, err)
		})
	}
	require.Error(t, policy.CheckCryptoMainnetCaps(policy.DefaultCryptoCaps(), "evm"))
	caps.FeeCaps["evm"]["mainnet"] = policy.CryptoFeeCap{
		MaxFeeAtomic: "20000000000", MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10,
	}
	require.NoError(t, policy.CheckCryptoMainnetCaps(caps, "evm"))
	require.Error(t, policy.CheckCryptoMainnetCaps(caps, "solana"))
}

func TestPolicyCryptoCapsEvaluation(t *testing.T) {
	caps := policy.DefaultCryptoCaps()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	base := policy.CryptoCapEvaluation{
		Caps: caps, EngagementID: "eng-1", ProofRunID: "proof-1",
		Chain: "evm", Network: "lab_local",
		Now: now, ProofCreatedAt: now.Add(-time.Minute),
		ProofRunsToday: 1, FindingsForProof: 1, PlansToday: 1,
		TransfersForPlan: 2, RPCCallsForRun: 10,
		CaptureBytes: 1024, RunEvidenceBytes: 2048,
		DestinationsForEngagement: 1, ChainsForRun: 1,
		NativeSweptAtomic: "1000000000000000000",
		FeePolicy: policy.CryptoFeePolicy{
			MaxFeeAtomic: "20000000000", MaxPriorityFeeAtomic: "2000000000",
			MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10, MaxSatPerVbyte: 50,
		},
	}
	require.NoError(t, policy.EvaluateCryptoCaps(base))

	// Each numeric/count cap fails closed.
	for name, mutate := range map[string]func(*policy.CryptoCapEvaluation){
		"proof runs":    func(e *policy.CryptoCapEvaluation) { e.ProofRunsToday = 21 },
		"findings":      func(e *policy.CryptoCapEvaluation) { e.FindingsForProof = 201 },
		"plans":         func(e *policy.CryptoCapEvaluation) { e.PlansToday = 51 },
		"transfers":     func(e *policy.CryptoCapEvaluation) { e.TransfersForPlan = 11 },
		"rpc calls":     func(e *policy.CryptoCapEvaluation) { e.RPCCallsForRun = 1001 },
		"run minutes":   func(e *policy.CryptoCapEvaluation) { e.ProofCreatedAt = now.Add(-31 * time.Minute) },
		"capture bytes": func(e *policy.CryptoCapEvaluation) { e.CaptureBytes = 8<<20 + 1 },
		"run evidence":  func(e *policy.CryptoCapEvaluation) { e.RunEvidenceBytes = 256<<20 + 1 },
		"destinations":  func(e *policy.CryptoCapEvaluation) { e.DestinationsForEngagement = 11 },
		"chains":        func(e *policy.CryptoCapEvaluation) { e.ChainsForRun = 4 },
		"amount":        func(e *policy.CryptoCapEvaluation) { e.NativeSweptAtomic = "100000000000000000001" },
		"fee unit cap":  func(e *policy.CryptoCapEvaluation) { e.FeePolicy.MaxFeeAtomic = "100000000001" },
		"fee total cap": func(e *policy.CryptoCapEvaluation) { e.FeePolicy.MaxTotalFeeAtomic = "100000000000000001" },
		"fee percent":   func(e *policy.CryptoCapEvaluation) { e.FeePolicy.MaxFeePercent = 11 },
		"actual fee %":  func(e *policy.CryptoCapEvaluation) { e.TotalFeeAtomic = "100000000000000001" },
	} {
		t.Run(name, func(t *testing.T) {
			e := base
			mutate(&e)
			err := policy.EvaluateCryptoCaps(e)
			require.Error(t, err)
			require.ErrorIs(t, err, policy.ErrCapExceeded)
		})
	}

	// Mainnet is disabled until explicitly enabled with positive caps.
	mainnet := base
	mainnet.Network = "mainnet"
	mainnet.Caps = caps
	err := policy.EvaluateCryptoCaps(mainnet)
	require.Error(t, err)
	require.ErrorIs(t, err, policy.ErrCryptoMainnetDisabled)
	mainnet.MainnetEnabled = true
	err = policy.EvaluateCryptoCaps(mainnet)
	require.Error(t, err)
	require.ErrorIs(t, err, policy.ErrCryptoMainnetDisabled)

	mainnetCaps := caps
	mainnetCaps.AmountCaps["mainnet"] = map[string]string{"evm": "5000000000000000000", "solana": "0", "bitcoin": "0"}
	mainnetCaps.FeeCaps["evm"]["mainnet"] = policy.CryptoFeeCap{
		MaxFeeAtomic: "20000000000", MaxPriorityFeeAtomic: "2000000000",
		MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10,
	}
	mainnet.Caps = mainnetCaps
	mainnet.NativeSweptAtomic = "1000000000000000000"
	require.NoError(t, policy.EvaluateCryptoCaps(mainnet))

	// Bitcoin sat/vB cap and Solana signature cap.
	btc := base
	btc.Chain, btc.Network = "bitcoin", "testnet"
	btc.NativeSweptAtomic = "100000000"
	btc.FeePolicy = policy.CryptoFeePolicy{MaxSatPerVbyte: 5, MaxFeePercent: 10, MaxTotalFeeAtomic: "10000000"}
	require.NoError(t, policy.EvaluateCryptoCaps(btc))
	btc.FeePolicy.MaxSatPerVbyte = 6
	require.ErrorIs(t, policy.EvaluateCryptoCaps(btc), policy.ErrCapExceeded)

	sol := base
	sol.Chain, sol.Network = "solana", "testnet"
	sol.NativeSweptAtomic = "100000000000"
	sol.FeePolicy = policy.CryptoFeePolicy{MaxFeeAtomic: "500", MaxTotalFeeAtomic: "5000", MaxFeePercent: 10}
	require.NoError(t, policy.EvaluateCryptoCaps(sol))
	sol.FeePolicy.MaxFeeAtomic = "501"
	require.ErrorIs(t, policy.EvaluateCryptoCaps(sol), policy.ErrCapExceeded)
}
