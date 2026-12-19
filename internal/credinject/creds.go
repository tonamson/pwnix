package credinject

import (
	"context"
	"errors"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
	"rtresearch/internal/vault"
)

// Injector is the M6 CredentialResolver and U2 CredentialPreparer backed by
// the encrypted U1 vault. It resolves metadata through Store.GetCredential and
// secret bytes through vault.Service.Resolve; the store never decrypts.
type Injector struct {
	Store *store.Store
	Vault *vault.Service
	Now   func() time.Time
}

var _ toolexec.CredentialResolver = (*Injector)(nil)
var _ toolexec.CredentialPreparer = (*Injector)(nil)

func (i *Injector) now() time.Time {
	if i != nil && i.Now != nil {
		return i.Now().UTC()
	}
	return time.Now().UTC()
}

// ResolveCredential implements the M6 resolver contract. It returns logical
// file names (ccache, keytab, cert.pfx) and never records a secret use; the
// executor's Prepare path adds invocation-linked audit rows.
func (i *Injector) ResolveCredential(ctx context.Context, engagementID, credentialRef string) (toolexec.CredentialMaterial, error) {
	_, material, _, err := i.resolve(ctx, engagementID, credentialRef)
	return material, err
}

func (i *Injector) resolve(ctx context.Context, engagementID, credentialRef string) (domain.Credential, toolexec.CredentialMaterial, []byte, error) {
	if i == nil || i.Store == nil || i.Vault == nil {
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_injector_not_configured")
	}
	if strings.TrimSpace(engagementID) == "" {
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_engagement_required")
	}
	if err := normalizeCredentialRef(credentialRef); err != nil {
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, err
	}
	cred, err := i.Store.GetCredential(ctx, credentialRef)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_missing")
		}
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_metadata_failed")
	}
	if cred == nil {
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_missing")
	}
	if cred.EngagementID != engagementID {
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_engagement_mismatch")
	}
	switch cred.Status {
	case domain.CredentialStatusActive:
	case domain.CredentialStatusRevoked:
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_revoked")
	case domain.CredentialStatusExpired:
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_expired")
	default:
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_status_invalid")
	}
	if credentialExpired(*cred, i.now()) {
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_expired")
	}
	secret, err := i.Vault.Resolve(ctx, credentialRef, engagementID)
	if err != nil {
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, unavailable("credential_decrypt_failed")
	}
	material, err := credentialMaterialFor(*cred, secret)
	if err != nil {
		return domain.Credential{}, toolexec.CredentialMaterial{}, nil, err
	}
	return *cred, material, secret, nil
}

// Prepare resolves the primary credential and optional secondary key/cert
// password references, stages runtime-only files under /work/.rt/, builds a
// non-secret environment pointer set and registers every resolved secret with
// a cloned invocation redactor. One secret_uses row is recorded per resolved
// credential after all material validates.
func (i *Injector) Prepare(ctx context.Context, in PrepareInput) (Prepared, error) {
	primary, material, primarySecret, err := i.resolve(ctx, in.EngagementID, in.CredentialRef)
	if err != nil {
		return Prepared{}, err
	}
	redactor := in.BaseRedactor.Clone()
	secrets := [][]byte{primarySecret}
	credentialIDs := []string{primary.ID}

	if in.KeyCredentialRef != "" {
		keyCred, keyMaterial, keySecret, err := i.resolve(ctx, in.EngagementID, in.KeyCredentialRef)
		if err != nil {
			return Prepared{}, err
		}
		if err := mergeCredentialMaterial(&material, keyMaterial); err != nil {
			return Prepared{}, err
		}
		if keyCred.ID != primary.ID {
			credentialIDs = append(credentialIDs, keyCred.ID)
			secrets = append(secrets, keySecret)
		}
	}

	certPassword := ""
	if in.CertPasswordCredentialRef != "" {
		if primary.Kind != domain.CredentialCertificate {
			return Prepared{}, unavailable("cert_password_requires_certificate")
		}
		certCred, certMaterial, certSecret, err := i.resolve(ctx, in.EngagementID, in.CertPasswordCredentialRef)
		if err != nil {
			return Prepared{}, err
		}
		if certCred.Kind != domain.CredentialPassword {
			return Prepared{}, unavailable("cert_password_requires_password")
		}
		certPassword = certMaterial.Password
		if certCred.ID != primary.ID {
			credentialIDs = append(credentialIDs, certCred.ID)
			secrets = append(secrets, certSecret)
		}
	}

	credJSON, err := buildCredentialJSON(material, primary.Kind, certPassword)
	if err != nil {
		return Prepared{}, err
	}
	files := map[string][]byte{credJSONPath: credJSON}
	if data := material.Files["ccache"]; len(data) > 0 {
		files[ccachePath] = cloneBytes(data)
	}
	if data := material.Files["keytab"]; len(data) > 0 {
		files[keytabPath] = cloneBytes(data)
	}
	if data := material.Files["cert.pfx"]; len(data) > 0 {
		files[certPath] = cloneBytes(data)
	}
	if err := validateStagedFiles(files); err != nil {
		return Prepared{}, err
	}

	env := map[string]string{"RT_CRED_KIND": string(primary.Kind)}
	if material.User != "" {
		env["RT_CRED_USER"] = material.User
	}
	if material.Domain != "" {
		env["RT_CRED_DOMAIN"] = material.Domain
	}
	if _, ok := files[ccachePath]; ok {
		env["KRB5CCNAME"] = ccachePath
	}
	if _, ok := files[keytabPath]; ok {
		env["KRB5_KTNAME"] = keytabPath
	}

	for _, secret := range secrets {
		redactor.AddSecretBytes(secret)
	}
	for _, value := range []string{material.User, material.Domain, material.Password, material.NTHash, certPassword} {
		redactor.AddSecret(value)
	}
	for _, name := range []string{credJSONPath, ccachePath, keytabPath, certPath} {
		if data := files[name]; len(data) > 0 {
			redactor.AddSecretBytes(data)
		}
	}

	purpose := strings.TrimSpace(in.Purpose)
	if purpose == "" {
		purpose = "tool"
	}
	if !strings.HasPrefix(purpose, "tool:") {
		purpose = "tool:" + purpose
	}
	now := i.now()
	for _, credentialID := range credentialIDs {
		use := domain.SecretUse{
			CredentialID: credentialID,
			EngagementID: in.EngagementID,
			RunID:        in.RunID,
			NodeID:       in.NodeID,
			SessionID:    in.SessionID,
			InvocationID: in.InvocationID,
			Purpose:      purpose,
			UsedAt:       now,
		}
		if err := i.Vault.RecordUse(ctx, use); err != nil {
			return Prepared{}, unavailable("credential_secret_use_failed")
		}
	}

	return Prepared{
		Material: toolexec.CredentialMaterial{
			User:     material.User,
			Domain:   material.Domain,
			Password: material.Password,
			NTHash:   material.NTHash,
			Files:    cloneFileMap(material.Files),
		},
		Files:    files,
		Env:      env,
		Redactor: redactor,
	}, nil
}

func cloneFileMap(in map[string][]byte) map[string][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		out[k] = cloneBytes(v)
	}
	return out
}
