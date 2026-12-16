# Nexus Core

Nexus Core (Architecture One) is an open-source foundation for keeping data that
belongs to different organizations separate, encrypted, and traceable, even when
it runs on shared infrastructure. Every record is tagged with the entity that owns
it. Data cannot cross from one entity to another unless a signed, current
agreement allows that exact flow, and the system refuses by default when anything
is missing or unclear.

**Status: early, pre-release.** The core building blocks below are implemented and
tested. There are no running services or deployments yet.

## What works today

| Area | What it does | Where |
|---|---|---|
| Wire contracts | Protobuf schema (`nexus.core.v1`) for owned, encrypted memory records, content provenance (AI disclosure), and event envelopes. Frozen as v1; changes must be additive. | `proto/nexus/core/v1/core.proto` |
| Schema safety | A backward-compatibility checker that fails on any breaking schema change (deleted or renumbered fields, type changes, reused tags). Runs alongside `buf breaking` in CI. | `python/nexus_tools/proto_compat.py` |
| Encryption | AES-256-GCM envelope encryption. Each payload gets a fresh key, and the owning entity and record are bound into the ciphertext, so data sealed for one entity cannot be opened as another. | `python/nexus_crypto/envelope.py` |
| Key service | Wraps and unwraps keys only over TLS 1.3 with mutual certificate authentication. A node can only use keys bound to itself. | `python/nexus_crypto/keyservice.py` |
| Entity firewall | An Open Policy Agent (Rego) policy that allows same-entity access and blocks every cross-entity flow unless an active, signed, two-party agreement covers that exact action and time window. | `policies/nexus/firewall/` |
| Policy client | A fail-closed client for the firewall: timeouts, errors, redirects, or malformed answers all mean "deny". | `python/nexus_policy/firewall_client.py` |
| Reference check | A Python mirror of the Rego policy that runs the same shared test cases, so the policy can be checked where OPA is not installed. | `python/nexus_policy/firewall_ref.py` |

## Tests and CI

Every push to `main` and every pull request runs four jobs (`.github/workflows/ci.yml`):

- **proto**: `buf lint`, plus breaking-change checks on pull requests
- **python**: 75 pytest tests, and a `bandit` security scan
- **policy**: `opa test` on the firewall policy (4 Rego tests over 38 shared cases)
- **entity-hygiene**: fails the build if any real organization name appears in the repository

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
