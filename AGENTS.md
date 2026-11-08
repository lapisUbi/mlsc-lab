# MLSC lab
Preserve evidence, existing matching keys and project identity. Work sequentially.
Use Python 3.12 and project .venv; install only the hash-pinned requirements.lock.
Run scripts/test and scripts/demo after security changes. Never load before staging
and the selected admission gate. C2 is default; C0/C1 are explicit research modes.
Do not trust a key or policy from a release. Do not commit private keys or generated
artifacts. Never rewrite training source identity. Reports must use actual logs.
Do not push or publish without an explicit owner-approved exception.
One-time owner-approved exception for the 2026-11-08 AIT task: commit and push
the reviewed manual AIT UI/security and read-only GitHub Actions integration,
including the already prepared AIT release pipeline, to the existing private
lapisUbi/mlsc-lab repository on feature/linux-cli-live-demo. Manually dispatch
ait-release.yml once for that pushed revision after its CI passes. This exception
expires when those actions complete; it is not standing permission for later work.
Do not publish publicly, deploy, use privileged containers, or change host security.
All evidence, key handling, admission and source-identity restrictions above remain.
