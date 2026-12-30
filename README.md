# Nexus Core

Nexus Core is an open-source foundation for keeping data that belongs to different
organizations separate, encrypted, and traceable, even when they share the same
software and infrastructure. This repository holds its first design, called
Architecture One.

## Why this matters

Related organizations often share tools and people. Some are businesses and some
are nonprofits, and their data has to stay legally separate. Nexus Core is designed
so that every record is tagged with the organization that owns it, and data cannot
move from one organization to another unless a current agreement, approved by two
different reviewers, allows that exact flow. When anything is missing or unclear,
the answer is "no".

In the code, each organization is called an **entity**, and the schema field that
marks which entity owns a record is its **namespace**.

**Status: early, pre-release.** The building blocks below are implemented and
tested. There are no running services or deployments yet, the pieces are not yet
wired into a live data path, and the code has not been independently audited or
used in production.

## What works today

| Area | What it does | Where |
|---|---|---|
| Wire contracts | The shared data formats (Protobuf, `nexus.core.v1`) for owned, encrypted records, content provenance (including AI disclosure), and event messages. Frozen as v1: changes may only add, never remove or renumber. | `proto/nexus/core/v1/core.proto` |
| Schema safety | A backward-compatibility checker that fails on any breaking schema change (deleted or renumbered fields, type changes, reused field numbers). Runs alongside `buf breaking` on pull requests, comparing against `main`. | `python/nexus_tools/proto_compat.py` |
| Encryption | AES-256-GCM envelope encryption: each payload gets its own fresh key, which is in turn locked by a key held in the key service. The owning entity (namespace), the node ID, and the key ID are bound into the ciphertext as authenticated data, so data sealed for one entity or node cannot be opened as another. | `python/nexus_crypto/envelope.py` |
| Key service | Locks and unlocks data keys only over TLS 1.3 with mutual certificate authentication. A node, identified by its client certificate, can only lock or unlock data keys for its own node ID; the service builds the authenticated context itself. | `python/nexus_crypto/keyservice.py` |
| Entity firewall | An Open Policy Agent (Rego) policy. Access within one entity is allowed. Every cross-entity flow is denied unless an active agreement exists that names exactly those two entities, covers that action and time window, is marked fair-market-value verified, and carries sign-offs from a system operator and a compliance reviewer who are two different people. (Sign-offs are recorded entries; they are not yet cryptographically verified.) | `policies/nexus/firewall/` |
| Policy client | A "fail-closed" client for the firewall: timeouts, errors, redirects, or malformed answers all mean "deny". | `python/nexus_policy/firewall_client.py` |
| Reference check | A Python mirror of the Rego policy, checked against the same shared test cases, so the decision logic can be tested where OPA is not installed. The Rego policy itself is verified by `opa test`. | `python/nexus_policy/firewall_ref.py` |

## Tests and CI

Every push to `main` and every pull request runs four jobs (`.github/workflows/ci.yml`):

- **proto**: `buf lint`; on pull requests, also `buf breaking` and the compatibility checker
- **python**: 75 pytest tests, and a `bandit` security scan
- **policy**: `opa test` on the firewall policy (4 Rego tests, one of which runs all 38 shared cases in `policies/testdata/firewall/data.json`)
- **entity-hygiene**: fails the build if any name on a private, maintainer-kept blocklist appears in the repository. The blocklist is stored as a CI secret, so this job also fails where that secret is unavailable, such as pull requests from forks.

Run the Python tests locally (Python 3.12):

```bash
pip install -r requirements-dev.txt
cd python
PYTHONPATH=. python -m pytest tests -q
```

Run the policy tests (requires [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa)):

```bash
opa test policies -v
```

## Keeping real names out of the code

The public schema uses generic slots (`ENTITY_NAMESPACE_COMMERCIAL_1`,
`ENTITY_NAMESPACE_NONPROFIT_1`, and so on). Real legal names live only in a private,
git-ignored file. To set it up, copy `config/entity_map.example.yaml` to
`config/entity_map.local.yaml` and fill it in. Never commit the `.local` file.

## Repository layout

```
proto/       Protobuf wire contracts (nexus.core.v1)
python/      Python packages: nexus_crypto, nexus_policy, nexus_tools, and tests
policies/    OPA/Rego firewall policy, its tests, and shared test data
config/      Example entity map (the real one stays private)
.github/     CI workflow
```

## How it is built

Nexus Core is developed by its maintainer with the help of AI coding assistants.
Every change is reviewed and approved by the maintainer before it is merged.

## License

Apache License 2.0. See [LICENSE](LICENSE).
