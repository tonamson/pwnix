# Anonymized Tor Egress (M11)

Partner engagements run with mandatory Tor-only egress:

- `rtguard` routes all proxy HTTP/CONNECT and DNS through the Tor container (`pwnix-tor:local`), with no direct dial fallback and no system resolver.
- Public targets use plane `tor`; private targets require an operator-approved `tor_or_jump` jump host that is public and in scope. Mixed/private/forbidden addresses fail closed.
- Session and tool runs use loopback DNS `127.0.0.1`, the anonymous engagement network and rtguard proxy; gateway/L3 modes are rejected (`tor_unsupported_network_mode`).
- Anonymity profiles are pushed with targeted `POST /admin/anonymity` (no snapshot clobber); all checks require `tor_profile_required`/`tor_unavailable` fail-closed behavior when Tor is disabled.

Settings UI: **Settings → Anonymity** (`/settings/anonymity`) shows Tor status, toggles control password generation/clear, accepts write-only bridges, and runs the Tor health check without contacting targets. Raw bridge/control/SOCKS secrets are never returned by the API.

## M12 L4/L5 mode supersession note
M12 autonomous APT mode (`docs/guides/autonomous-apt-l4-l5.md`) reuses this mandatory Tor-only egress boundary for every Internet-facing M12 path (C2 relay/session transport, exfil destinations and Tor-only telemetry endpoints) and adds no direct fallback. Non-M12 M11 non-goals remain unchanged; M12 only operates inside an explicit operator-confirmed `AutonomousAPTProfile` on an assigned target.
