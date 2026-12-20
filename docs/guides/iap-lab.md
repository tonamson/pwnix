# Game/IAP lab fixture (V4 Task 10)

The `lab-iap` Compose service is an opt-in, internal-only mock game IAP ledger
and receipt verifier (`docker/lab-iap`). It has no real payment-provider
credentials, no host mounts, a read-only root filesystem, and no internet NAT
egress.

## Execution topology

`iap_server_replay` is executed **host-side in the trusted `rtw` worker**, not
inside an inner dind `rt-offline` container. Inner `lab_isolated` containers
cannot route to the `lab-v4-iap` bridge, so the executor performs the HTTP
replay from `rtw` (which shares the internal `lab-v4-iap` network with
`lab-iap`) and persists proof evidence directly into the platform encrypted
Task 5 store.

- Default endpoint inside Compose: `PWNIX_IAP_ENDPOINT=http://lab-iap:8080`.
- Loopback endpoint for host runs/tests: `http://127.0.0.1:18090`
  (the Compose publish is loopback-only and disables IP masquerading).
- `Executor.IAPEndpoint` overrides `PWNIX_IAP_ENDPOINT`; only loopback,
  `lab-iap`, or RFC1918 lab-private HTTP endpoints are accepted. Missing,
  invalid or unreachable endpoints fail closed with a `capability_skip` event.

Policy evaluation, `iap_replay` approval resolution, validated `game_iap`
artifact/scope binding, and `ScopeCaptureBinder` validation all happen before
the mutation. Raw proof state is captured only as encrypted target evidence;
model-facing stdout and stdout artifacts contain only the sanitized proof
(no raw ledger JSON, receipt token or internal SQL query).

## Live check

```sh
docker compose --profile lab-v4-iap up -d lab-iap
PWNIX_V4_IAP_LIVE=1 go test ./internal/iaplab -run TestIAPLive -count=1
# Inside the Compose gotool container the shared internal network is used:
docker compose run --rm --env PWNIX_V4_IAP_LIVE=1 gotool \
  go test ./internal/iaplab -run TestIAPLive -count=1
```
