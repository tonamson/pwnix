package impactverify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
)

const maxToolArtifactRead = int64(8 << 20)

func decodeJSONDocument(data []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return value, true
}

func scalarString(v any) (string, bool) {
	switch tv := v.(type) {
	case string:
		return tv, true
	case json.Number:
		return tv.String(), true
	case bool:
		return strconv.FormatBool(tv), true
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64), true
	default:
		return "", false
	}
}

func findJSONScalars(doc any, aliases ...string) []string {
	aliasSet := make(map[string]bool, len(aliases))
	for _, alias := range aliases {
		aliasSet[strings.ToLower(alias)] = true
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			for key, value := range tv {
				if aliasSet[strings.ToLower(key)] {
					if s, ok := scalarString(value); ok {
						out = append(out, s)
					}
				}
				walk(value)
			}
		case []any:
			for _, item := range tv {
				walk(item)
			}
		}
	}
	walk(doc)
	return out
}

func jsonHasExactScalar(doc any, expected string) bool {
	var found bool
	var walk func(any)
	walk = func(v any) {
		if found {
			return
		}
		switch tv := v.(type) {
		case map[string]any:
			for _, value := range tv {
				walk(value)
			}
		case []any:
			for _, item := range tv {
				walk(item)
			}
		default:
			if s, ok := scalarString(v); ok && strings.TrimSpace(s) == strings.TrimSpace(expected) {
				found = true
			}
		}
	}
	walk(doc)
	return found
}

func numbersEqual(a, b string) bool {
	ai, aerr := strconv.ParseInt(strings.TrimSpace(a), 10, 64)
	bi, berr := strconv.ParseInt(strings.TrimSpace(b), 10, 64)
	if aerr == nil && berr == nil {
		return ai == bi
	}
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

func canonicalJSONBytes(v any) ([]byte, error) {
	return json.Marshal(v)
}

func jsonValuesContain(doc any, aliases []string, expected string, numeric bool) (present bool, match bool) {
	values := findJSONScalars(doc, aliases...)
	if len(values) == 0 {
		return false, false
	}
	for _, value := range values {
		if numeric {
			if numbersEqual(value, expected) {
				return true, true
			}
		} else if strings.TrimSpace(value) == strings.TrimSpace(expected) {
			return true, true
		}
	}
	return true, false
}

func crosscheckToolResult(ctx context.Context, deps Deps, claim Claim, fields map[string]string) (string, error) {
	needsTool := false
	for key := range toolSpecificFields {
		if _, ok := fields[key]; ok {
			needsTool = true
			break
		}
	}
	if claim.ToolResultRef == "" {
		if needsTool {
			return ReasonToolResultMissing, fmt.Errorf("%w: tool-backed claim fields require a tool result reference", ErrToolResultMissing)
		}
		return "", nil
	}
	inv, err := deps.Store.GetToolInvocation(ctx, claim.ToolResultRef)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return ReasonToolResultMismatch, fmt.Errorf("%w: tool invocation lookup failed", ErrToolResultMismatch)
		}
		// Also accept a tool result artifact ID reference for callers that cite
		// the stored result artifact directly; it must be linked as the stdout
		// artifact of an actual invocation in the same engagement.
		art, aerr := deps.Store.GetArtifact(ctx, claim.ToolResultRef)
		if aerr != nil {
			if errors.Is(aerr, store.ErrNotFound) {
				return ReasonToolResultMissing, fmt.Errorf("%w: cited tool result does not exist", ErrToolResultMissing)
			}
			return ReasonToolResultMismatch, fmt.Errorf("%w: tool result lookup failed", ErrToolResultMismatch)
		}
		invs, lerr := deps.Store.ListToolInvocationsByRun(ctx, art.RunID)
		if lerr != nil {
			return ReasonToolResultMismatch, fmt.Errorf("%w: tool invocation lookup failed", ErrToolResultMismatch)
		}
		var matched *domain.ToolInvocation
		for i := range invs {
			if invs[i].StdoutArtifactID == art.ID {
				matched = &invs[i]
				break
			}
		}
		if matched == nil {
			return ReasonForgedToolArtifact, fmt.Errorf("%w: tool artifact is not linked to an invocation", ErrForgedToolArtifact)
		}
		inv = matched
	}
	if inv.ID == "" || inv.RunID == "" {
		return ReasonToolResultMissing, fmt.Errorf("%w: tool invocation is incomplete", ErrToolResultMissing)
	}
	run, err := deps.Store.GetRun(ctx, inv.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ReasonToolResultMissing, fmt.Errorf("%w: tool result run is missing", ErrToolResultMissing)
		}
		return ReasonToolResultMismatch, fmt.Errorf("%w: tool result run lookup failed", ErrToolResultMismatch)
	}
	if run.EngagementID != claim.EngagementID {
		return ReasonCrossEngagement, ErrCrossEngagement
	}
	if inv.Status != domain.InvocationDone && inv.Status != domain.InvocationFailed {
		return ReasonToolResultMismatch, fmt.Errorf("%w: tool invocation did not complete", ErrToolResultMismatch)
	}
	artifactID := strings.TrimSpace(inv.StdoutArtifactID)
	if artifactID == "" {
		return ReasonToolResultMissing, fmt.Errorf("%w: tool invocation has no result artifact", ErrToolResultMissing)
	}
	art, err := deps.Store.GetArtifact(ctx, artifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ReasonForgedToolArtifact, fmt.Errorf("%w: tool result artifact record is missing", ErrForgedToolArtifact)
		}
		return ReasonToolResultMismatch, fmt.Errorf("%w: tool result artifact lookup failed", ErrToolResultMismatch)
	}
	if art.ID != artifactID || art.RunID != inv.RunID {
		return ReasonForgedToolArtifact, fmt.Errorf("%w: tool artifact is not bound to the invocation run", ErrForgedToolArtifact)
	}
	if strings.TrimSpace(art.Provenance) == "" {
		return ReasonForgedToolArtifact, fmt.Errorf("%w: tool artifact provenance is missing", ErrForgedToolArtifact)
	}
	if art.Trust != domain.ArtifactUntrusted {
		return ReasonForgedToolArtifact, fmt.Errorf("%w: tool artifact trust is invalid", ErrForgedToolArtifact)
	}
	claimHash := normalizeHashValue(claim.ArtifactSHA256)
	artifactHash := normalizeHashValue(art.SHA256)
	if !validSHA256Hash(artifactHash) || claimHash != artifactHash {
		return ReasonForgedToolArtifact, fmt.Errorf("%w: %w: tool artifact hash does not match claim", ErrForgedToolArtifact, evidence.ErrEvidenceHashMismatch)
	}
	data, rec, err := deps.Artifacts.Read(ctx, artifactID, maxToolArtifactRead)
	if err != nil {
		return ReasonForgedToolArtifact, fmt.Errorf("%w: tool artifact content is unavailable", ErrForgedToolArtifact)
	}
	if rec == nil || rec.ID != art.ID || rec.RunID != art.RunID || rec.Trust != domain.ArtifactUntrusted {
		return ReasonForgedToolArtifact, fmt.Errorf("%w: tool artifact record changed during read", ErrForgedToolArtifact)
	}
	if art.Size < 0 || int64(len(data)) != art.Size || int64(len(data)) != rec.Size {
		return ReasonForgedToolArtifact, fmt.Errorf("%w: %w: tool artifact size mismatch", ErrForgedToolArtifact, evidence.ErrEvidenceHashMismatch)
	}
	sum := sha256.Sum256(data)
	actualHash := hex.EncodeToString(sum[:])
	if actualHash != artifactHash || actualHash != claimHash {
		return ReasonForgedToolArtifact, fmt.Errorf("%w: %w: tool artifact content hash mismatch", ErrForgedToolArtifact, evidence.ErrEvidenceHashMismatch)
	}

	doc, jsonValid := decodeJSONDocument(data)
	var argsDoc any
	argsValid := false
	if strings.TrimSpace(inv.ArgsJSON) != "" {
		argsDoc, argsValid = decodeJSONDocument([]byte(inv.ArgsJSON))
	}

	if value, ok := fields["status"]; ok {
		if value != string(inv.Status) {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim status does not match tool invocation", ErrToolResultMismatch)
		}
		if jsonValid {
			if present, match := jsonValuesContain(doc, []string{"status"}, value, false); present && !match {
				return ReasonToolResultMismatch, fmt.Errorf("%w: claim status does not match tool output", ErrToolResultMismatch)
			}
		}
	}
	if value, ok := fields["tool_name"]; ok {
		if value != inv.ToolName {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim tool name does not match tool invocation", ErrToolResultMismatch)
		}
		if jsonValid {
			if present, match := jsonValuesContain(doc, []string{"tool_name", "tool"}, value, false); present && !match {
				return ReasonToolResultMismatch, fmt.Errorf("%w: claim tool name does not match tool output", ErrToolResultMismatch)
			}
		}
	}
	if value, ok := fields["exit_code"]; ok {
		if !numbersEqual(value, strconv.Itoa(inv.ExitCode)) {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim exit code does not match tool invocation", ErrToolResultMismatch)
		}
		if jsonValid {
			if present, match := jsonValuesContain(doc, []string{"exit_code", "exitcode", "exit_status"}, value, true); present && !match {
				return ReasonToolResultMismatch, fmt.Errorf("%w: claim exit code does not match tool output", ErrToolResultMismatch)
			}
		}
	}
	if value, ok := fields["run_id"]; ok && value != inv.RunID {
		return ReasonToolResultMismatch, fmt.Errorf("%w: claim run does not match tool invocation", ErrToolResultMismatch)
	}
	if value, ok := fields["node_id"]; ok && value != inv.NodeID {
		return ReasonToolResultMismatch, fmt.Errorf("%w: claim node does not match tool invocation", ErrToolResultMismatch)
	}
	if value, ok := fields["invocation_id"]; ok && value != inv.ID {
		return ReasonToolResultMismatch, fmt.Errorf("%w: claim invocation does not match tool invocation", ErrToolResultMismatch)
	}
	if value, ok := fields["target"]; ok {
		if value != claim.TargetRef {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim target does not match target reference", ErrToolResultMismatch)
		}
		matched := false
		backed := false
		if jsonValid {
			present, match := jsonValuesContain(doc, []string{"target", "target_ref", "host", "hostname", "asset"}, value, false)
			if present {
				backed = true
				if match {
					matched = true
				}
			}
		}
		if argsValid {
			present, match := jsonValuesContain(argsDoc, []string{"target", "target_ref", "url", "host", "hostname"}, value, false)
			if present {
				backed = true
				if match {
					matched = true
				}
			}
		}
		if !backed && bytes.Contains(data, []byte(value)) {
			matched = true
			backed = true
		}
		if !backed || !matched {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim target does not match tool result", ErrToolResultMismatch)
		}
	}
	if value, ok := fields["url"]; ok {
		matched := false
		backed := false
		if jsonValid {
			present, match := jsonValuesContain(doc, []string{"url", "uri", "endpoint", "link"}, value, false)
			if present {
				backed = true
				if match {
					matched = true
				}
			}
			if !backed && jsonHasExactScalar(doc, value) {
				backed = true
				matched = true
			}
		} else if bytes.Contains(data, []byte(value)) {
			backed = true
			matched = true
		}
		if !backed || !matched {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim URL does not match tool output", ErrToolResultMismatch)
		}
	}
	if value, ok := fields["file"]; ok {
		matched := false
		backed := false
		if jsonValid {
			present, match := jsonValuesContain(doc, []string{"file", "path", "filename"}, value, false)
			if present {
				backed = true
				if match {
					matched = true
				}
			}
		}
		if !backed && bytes.Contains(data, []byte(value)) {
			backed = true
			matched = true
		}
		if !backed || !matched {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim file does not match tool output", ErrToolResultMismatch)
		}
	}
	if value, ok := fields["line"]; ok {
		if !jsonValid {
			matched := false
			if file, fok := fields["file"]; fok && file != "" && bytes.Contains(data, []byte(file+":"+value)) {
				matched = true
			}
			if !matched {
				return ReasonToolResultMismatch, fmt.Errorf("%w: claim line has no structured tool output", ErrToolResultMismatch)
			}
		} else {
			present, match := jsonValuesContain(doc, []string{"line", "line_number"}, value, true)
			if !present || !match {
				return ReasonToolResultMismatch, fmt.Errorf("%w: claim line does not match tool output", ErrToolResultMismatch)
			}
		}
	}
	if value, ok := fields["file_line"]; ok {
		matched := false
		backed := false
		if jsonValid {
			if present, match := jsonValuesContain(doc, []string{"file_line", "location"}, value, false); present {
				backed = true
				if match {
					matched = true
				}
			}
			if !backed {
				files := findJSONScalars(doc, "file", "path", "filename")
				lines := findJSONScalars(doc, "line", "line_number")
				for _, f := range files {
					for _, l := range lines {
						backed = true
						if strings.TrimSpace(f+":"+l) == strings.TrimSpace(value) {
							matched = true
						}
					}
				}
			}
		}
		if !backed || !matched {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim file/line does not match tool output", ErrToolResultMismatch)
		}
	}
	if value, ok := fields["location"]; ok && jsonValid {
		if present, match := jsonValuesContain(doc, []string{"location"}, value, false); present && !match {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim location does not match tool output", ErrToolResultMismatch)
		}
	}
	if value, ok := fields["method"]; ok {
		if !jsonValid {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim method has no structured tool output", ErrToolResultMismatch)
		}
		present, match := jsonValuesContain(doc, []string{"method", "http_method"}, value, false)
		if !present || !match {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim method does not match tool output", ErrToolResultMismatch)
		}
	}
	if value, ok := fields["status_code"]; ok {
		if !jsonValid {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim status code has no structured tool output", ErrToolResultMismatch)
		}
		present, match := jsonValuesContain(doc, []string{"status_code", "statuscode", "http_status"}, value, true)
		if !present || !match {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim status code does not match tool output", ErrToolResultMismatch)
		}
	}
	if value, ok := fields["parsed_json"]; ok {
		if !jsonValid {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim parsed JSON has no structured tool output", ErrToolResultMismatch)
		}
		claimed, ok := decodeJSONDocument([]byte(value))
		if !ok {
			return ReasonInvalidClaim, fmt.Errorf("%w: claim parsed JSON is malformed", ErrInvalidClaim)
		}
		claimedCanonical, cerr := canonicalJSONBytes(claimed)
		outputCanonical, oerr := canonicalJSONBytes(doc)
		if cerr != nil || oerr != nil || !bytes.Equal(claimedCanonical, outputCanonical) {
			return ReasonToolResultMismatch, fmt.Errorf("%w: claim parsed JSON does not match tool output", ErrToolResultMismatch)
		}
	}
	return "", nil
}

func trustedProofVerifierMode(proof *domain.CryptoProofRun) bool {
	if proof == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(proof.VerifierStatus))
	switch mode {
	case impactproof.VerificationModeIndependentRPC:
		return true
	case impactproof.VerificationModeSharedNode:
		return proof.Network == domain.NetworkLabLocal
	default:
		return false
	}
}

func parseProofEvidenceRefs(raw string) ([]string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil, false
	}
	var refs []string
	if err := json.Unmarshal([]byte(trimmed), &refs); err != nil {
		return nil, false
	}
	if len(refs) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return nil, false
		}
		out = append(out, ref)
	}
	return out, true
}

func proofEvidenceRefsValid(ctx context.Context, deps Deps, engagementID string, refs []string) (bool, error) {
	if len(refs) == 0 {
		return false, nil
	}
	var domainEvidence map[string]bool
	valid := false
	for _, ref := range refs {
		capture, err := deps.Store.GetEvidenceCapture(ctx, ref)
		if err == nil {
			if capture.EngagementID != engagementID {
				return false, ErrCrossEngagement
			}
			if capture.Class == domain.SecretClassTargetEvidence &&
				validSHA256Hash(capture.PlaintextSHA256) &&
				capture.PurgedAt.IsZero() {
				valid = true
			}
			continue
		}
		if !errors.Is(err, store.ErrNotFound) {
			return false, fmt.Errorf("%w: proof evidence lookup failed", ErrCryptoProofInvalid)
		}
		if domainEvidence == nil {
			domainEvidence = map[string]bool{}
			rows, lerr := deps.Store.ListEvidenceByEngagement(ctx, engagementID)
			if lerr != nil {
				return false, fmt.Errorf("%w: proof evidence lookup failed", ErrCryptoProofInvalid)
			}
			for _, row := range rows {
				if row.EngagementID == engagementID && validSHA256Hash(row.SHA256) {
					domainEvidence[row.ID] = true
				}
			}
		}
		if domainEvidence[ref] {
			valid = true
		}
	}
	return valid, nil
}

func collectStoredJSONScalars(rows ...string) []string {
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			for _, value := range tv {
				walk(value)
			}
		case []any:
			for _, item := range tv {
				walk(item)
			}
		default:
			if s, ok := scalarString(v); ok {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	for _, raw := range rows {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		doc, ok := decodeJSONDocument([]byte(raw))
		if !ok {
			continue
		}
		walk(doc)
	}
	return out
}

func crosscheckCryptoClaim(ctx context.Context, deps Deps, claim Claim, fields map[string]string) (string, error) {
	proofID := strings.TrimSpace(fields["proof_run_id"])
	if proofID == "" {
		return ReasonCryptoProofRequired, fmt.Errorf("%w: proof_run_id is required", ErrCryptoProofRequired)
	}
	proof, err := deps.Store.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ReasonCryptoProofRequired, fmt.Errorf("%w: cited V5 proof run does not exist", ErrCryptoProofRequired)
		}
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: V5 proof lookup failed", ErrCryptoProofInvalid)
	}
	if proof.EngagementID != claim.EngagementID {
		return ReasonCrossEngagement, ErrCrossEngagement
	}
	if err := proof.Validate(); err != nil {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: stored V5 proof is malformed", ErrCryptoProofInvalid)
	}
	if proof.Status != domain.ProofVerified {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: stored V5 proof is not verified", ErrCryptoProofInvalid)
	}
	if !trustedProofVerifierMode(proof) {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: stored V5 proof verifier mode is not trusted", ErrCryptoProofInvalid)
	}
	refs, ok := parseProofEvidenceRefs(proof.EvidenceRefsJSON)
	if !ok {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: stored V5 proof has no valid evidence references", ErrCryptoProofInvalid)
	}
	validRefs, err := proofEvidenceRefsValid(ctx, deps, claim.EngagementID, refs)
	if err != nil {
		if errors.Is(err, ErrCrossEngagement) {
			return ReasonCrossEngagement, ErrCrossEngagement
		}
		return ReasonCryptoProofInvalid, err
	}
	if !validRefs {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: stored V5 proof evidence references are not local and hash-backed", ErrCryptoProofInvalid)
	}
	if value, ok := fields["chain"]; ok && value != string(proof.Chain) {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: claim chain does not match stored proof", ErrCryptoProofInvalid)
	}
	if value, ok := fields["network"]; ok && value != string(proof.Network) {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: claim network does not match stored proof", ErrCryptoProofInvalid)
	}
	if value, ok := fields["address"]; ok && proof.WalletAddress != "" && value != proof.WalletAddress {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: claim address does not match stored proof", ErrCryptoProofInvalid)
	}

	transfers, err := deps.Store.ListCryptoTransfersByProofRun(ctx, proof.ID)
	if err != nil {
		return ReasonCryptoProofInvalid, fmt.Errorf("%w: stored V5 transfers are unavailable", ErrCryptoProofInvalid)
	}
	type txFact struct {
		txHash  string
		receipt string
		before  string
		after   string
		validAt bool
	}
	var txs []txFact
	for _, transfer := range transfers {
		if transfer.EngagementID != claim.EngagementID {
			return ReasonCrossEngagement, ErrCrossEngagement
		}
		rows, terr := deps.Store.ListCryptoTxEvidence(ctx, transfer.ID)
		if terr != nil {
			return ReasonCryptoProofInvalid, fmt.Errorf("%w: stored V5 transaction evidence is unavailable", ErrCryptoProofInvalid)
		}
		for _, row := range rows {
			txs = append(txs, txFact{
				txHash: row.TxHash, receipt: row.ReceiptJSON, before: row.BeforeBalancesJSON,
				after: row.AfterBalancesJSON, validAt: !row.VerifiedAt.IsZero(),
			})
		}
	}

	if value, ok := fields["tx_hash"]; ok {
		backed := false
		for _, transfer := range transfers {
			if transfer.Status == domain.TransferConfirmed && strings.TrimSpace(transfer.TxHash) == value {
				backed = true
				break
			}
		}
		if !backed {
			for _, tx := range txs {
				if tx.validAt && strings.TrimSpace(tx.txHash) == value {
					backed = true
					break
				}
			}
		}
		if !backed {
			return ReasonCryptoProofInvalid, fmt.Errorf("%w: claim transaction hash is not backed by stored proof records", ErrCryptoProofInvalid)
		}
	}
	if value, ok := fields["receipt"]; ok {
		claimed, claimedJSON := decodeJSONDocument([]byte(value))
		backed := false
		for _, tx := range txs {
			if strings.TrimSpace(tx.receipt) == strings.TrimSpace(value) {
				backed = true
				break
			}
			if claimedJSON {
				stored, ok := decodeJSONDocument([]byte(tx.receipt))
				if ok {
					a, aerr := canonicalJSONBytes(claimed)
					b, berr := canonicalJSONBytes(stored)
					if aerr == nil && berr == nil && bytes.Equal(a, b) {
						backed = true
						break
					}
				}
			}
		}
		if !backed {
			return ReasonCryptoProofInvalid, fmt.Errorf("%w: claim receipt is not backed by stored proof records", ErrCryptoProofInvalid)
		}
	}
	for _, key := range []string{"balance", "amount"} {
		value, ok := fields[key]
		if !ok {
			continue
		}
		storedScalars := collectStoredJSONScalars(proof.ResultJSON)
		for _, transfer := range transfers {
			storedScalars = append(storedScalars, strings.TrimSpace(transfer.AmountAtomic), strings.TrimSpace(transfer.FeeAmountAtomic))
		}
		for _, tx := range txs {
			storedScalars = append(storedScalars, collectStoredJSONScalars(tx.receipt, tx.before, tx.after)...)
		}
		backed := false
		for _, stored := range storedScalars {
			if stored == strings.TrimSpace(value) {
				backed = true
				break
			}
		}
		if !backed {
			return ReasonCryptoProofInvalid, fmt.Errorf("%w: claim %s is not backed by stored proof records", ErrCryptoProofInvalid, key)
		}
	}
	return "", nil
}
