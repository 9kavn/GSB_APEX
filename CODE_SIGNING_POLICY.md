# Code Signing Policy — GSB APEX

**Repository:** `https://github.com/9kavn/GSB_APEX`  
**License:** MIT ([LICENSE](LICENSE))  
**Privacy Policy:** [PRIVACY.md](PRIVACY.md)  
**Security Policy:** [SECURITY.md](SECURITY.md)

---

## Signing Attribution & Program
* **Build Provenance:** Official release binaries (`GSB_APEX.exe`) are built exclusively inside GitHub Actions (`windows-latest`) from tagged commits (`v*`) via [`.github/workflows/build-release.yml`](.github/workflows/build-release.yml) and accompanied by `SHA256SUMS.txt`, `version.json`, and GitHub Build Provenance Attestation.
* **Windows Code Signing (SignPath Foundation):** Once approved under the SignPath Foundation Open-Source Program, official Windows releases will be signed via SignPath.io:
  > *Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).*

## Team Roles & Approval Separation
* **Project Maintainer / Committer:** `@9kavn`
* **Security & Release Approver:** `@9kavn` (protected by [`.github/CODEOWNERS`](.github/CODEOWNERS) on `security_guard.py`, `updater.py`, `.github/workflows/`, `integrity_manifest.json`, and `SECURITY.md`).
* **Automated Release Gates (must all pass before any artifact is built or submitted for signing):**
  1. Frontend JavaScript syntax gate (`node --check ui/app.js`)
  2. Full automated security & regression test suite (`python -m unittest discover -s tests -v`)
  3. Static Python AST security gate (`SecurityGuardEngine.run_anti_rat_code_scan()` must return `clean=True` and `score=100`)
  4. Reproducible SHA-256 manifest generation (`integrity_manifest.json`)

## Scope of Signed Artifacts
* Only the official single-file Windows executable `GSB_APEX.exe` produced by the `verify-and-build` job on signed/annotated release tags (`refs/tags/v*`) is eligible for release signing.
* Pull requests and local developer builds are **never** signed (`permissions: contents: read` on `verify-and-build`; release/signing permissions are strictly scoped to the tag-only `release-and-attest` job).

## Privacy & User Data Guarantee
This program will **not** transfer any user data, credentials, or telemetry to other networked systems unless explicitly requested by the user (official GSB Wi-Fi portal login, user-triggered diagnostics, or optional GitHub Releases update check). See [PRIVACY.md](PRIVACY.md) for full details.
