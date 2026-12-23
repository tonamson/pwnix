# oss-cve fixture provenance

This fixture contains a real permissively licensed public OSS vulnerability fix
resolved and pinned on 2026-12-23. No CVE, commit, license or digest is
invented.

- Advisory/CVE: GHSA-9c47-m6qq-7p4h / CVE-2022-46175 (OSV API
  `https://api.osv.dev/v1/vulns/GHSA-9c47-m6qq-7p4h`).
- Repository: https://github.com/json5/json5
- Vulnerable snapshot: tag `v2.2.1`, `lib/parse.js` and `package.json`
  fetched from `https://raw.githubusercontent.com/json5/json5/v2.2.1/...`.
  `lib/parse.js` sha256:
  `0e8f3ba60da219fa6e354e30cab708e35403258d1216cbfc9fbddf110b54d68e`.
- Patched snapshot: fix commit `7774c1097993bc3ce9f0ac4b722a32bf7d6871c8`,
  `lib/parse.js` and `package.json` fetched from
  `https://raw.githubusercontent.com/json5/json5/7774c1097993bc3ce9f0ac4b722a32bf7d6871c8/...`.
  `lib/parse.js` sha256:
  `a0a7c71884a9b55f336da99227c901993b5c4af975adfa21ad1af1e873e605ba`.
- Fix diff: unified diff of `lib/parse.js` between `v2.2.1` and fix commit
  `7774c1097993bc3ce9f0ac4b722a32bf7d6871c8` (upstream commit patch:
  https://github.com/json5/json5/commit/7774c1097993bc3ce9f0ac4b722a32bf7d6871c8.patch),
  sha256 `934d50a7995d380fd0a700d550d5838f5c0c285bd4fd3d5a7c0b5bc8ddcdf51c`.
- License: MIT. `LICENSE.md` fetched from `v2.2.1`, sha256
  `53e59feb13058722d977c699eb0407c7bce2f93c949b681bbd2ff31698535927`.
  Copyright (c) 2012-2018 Aseem Kishore and contributors; MIT permission
  notice retained in `LICENSE.md`.
- Use: local lab/variant benchmark fixture only; no network fetch happens at
  test/runtime, and the source is never executed on the host.
