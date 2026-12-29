# UI glossary and terminology

This glossary is the shared vocabulary for the Pwnix web console in English and Vietnamese. Copy uses these terms consistently across navigation, status labels, empty states, confirmations, reports and evidence surfaces.

| Concept | English | Vietnamese | Notes |
|---|---|---|---|
| Engagement | Engagement | Dự án | The single top-level concept (a project). It absorbed the former "campaign": the two shared one id and are now one thing in the UI. |
| Workflow | Workflow | Quy trình | The automated, operator-guided workflow inside a project (formerly "Campaign Concierge"): Supervisor chat, brief, plan, coverage, labs and the report gate. Shown as a tab on the engagement. |
| Impact run | Impact run | Đợt tác động | A bounded autonomous impact run against confirmed goals (formerly "impact campaign"). |
| Fuzz session | Fuzz session | Đợt fuzz | A sandboxed fuzzing session (formerly "fuzz campaign"). |
| Run | Run | Lượt chạy | One execution of an approved plan. |
| Approval | Approval | Phê duyệt | Operator decision record; only `/approvals` is the decision surface. |
| Finding | Finding | Phát hiện | Verified or candidate result; candidates are never promoted to proof without evidence. |
| Evidence | Evidence | Bằng chứng | Captured proof; target evidence is readable on authorized detail/report surfaces, operator secrets never render. |
| Lab seed | Lab seed | Hạt giống lab | Lab-only fixture; masked and non-revealable in UI. |
| Operator secret | Operator secret | Bí mật vận hành | Provider, cloud, Telegram, Tor and auth secrets; write-only and never displayed. |
| Scope | Scope | Phạm vi | Authorized target boundary. |
| Target | Target | Mục tiêu | Assigned target system or service. |
| Coverage | Coverage | Độ phủ | ATT&CK technique coverage; `mapped` is not `executable` or covered. |
| Report | Report | Báo cáo | Generated report artifact; final vs interim is derived from run status. |
| Settings | Settings | Cài đặt | Configuration pages under the grouped settings shell. |
| Retention | Retention | Lưu giữ | Data cleanup policy; real cleanup requires typed confirmation. |
| Curator | Curator | Bộ tuyển chọn | CVE research scheduler; settings are edited only in CVE Research. |
| Vault | Vault | Kho bí mật | Credential and loot storage; credentials use write-only SecretField. |

## Copy rules

- Use status keys from `web/lib/status.mjs` and `Common.status`; never render raw API enum values.
- Never claim invisibility: Tor changes the network origin, not tool fingerprints, target logs or operator mistakes.
- Prefer plain-language labels ("Not set", "Unlimited", "No reports returned") over invented defaults.
- Vietnamese copy is written independently and naturally, not word-for-word; keep diacritics in all user-facing sentences.
- Confirmation copy names the exact consequence and required typed word where applicable (for example `PURGE`).
- Evidence copy distinguishes target proof (readable) from operator secrets (never rendered) and lab seeds (masked).
