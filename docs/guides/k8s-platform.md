# Pwnix M10 — Kubernetes Platform Guide

## Assigned target
M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.

Kubernetes targets use only `assigned_sandbox` mode with fields: endpoint (HTTPS API server inside allowed_hosts), allowed_hosts, cluster_fingerprint, namespace_allowlist, label_allowlist, credential_ref (kubeconfig sealed in vault), assigned_by and authorization_note. Kubeconfig must contain exactly one cluster/context/user, embedded CA/client cert/key, matching server and cluster fingerprint, and no exec/auth-provider, path credentials, insecure TLS or proxy-url. Access uses the existing proxy/HTTPS seam, never raw gateway or port-forward.

## Credentials, approvals and cleanup
Kubeconfig is staged at `/work/creds/kubeconfig` (0400); secrets from get_secrets/exec_pod go only to `/work/secret-out/secrets.jsonl` and CredentialSink. Scenario manifests are embedded, namespaced `rt-*`, labelled `rt.engagement`, and cleaned with attestation.

## Skips
`kubelet_exposure_unavailable`, `peirates_action`, `kube_hunter_scan`, `cdk_action`, `etcd_unauth_exposure` are documented skips.

## Permanent non-goals
ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.
