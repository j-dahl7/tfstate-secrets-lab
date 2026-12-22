<p align="center">
  <a href="https://nineliveszerotrust.com/"><img src="https://raw.githubusercontent.com/j-dahl7/j-dahl7/7f740e91fb563554111dc37f13e59f8d0e969581/assets/nine-lives-banner.png" width="100%" alt="Nine Lives, Zero Trust — Curiosity Verified." /></a>
</p>

# Terraform State Secrets Lab

This is the companion lab for [Terraform 1.11 Write-Only Arguments: Keep
Supported Secrets Out of State](https://nineliveszerotrust.com/blog/terraform-secrets-write-only/).
It contrasts traditional state-persisted secrets with ephemeral resources and
Terraform 1.11 write-only provider arguments.

> **Safety boundary:** The `00` and `02` examples are intentionally insecure.
> Run them only in a disposable, access-restricted lab account with synthetic
> values. Never commit a state file, upload one as a CI artifact, paste one into
> a ticket, or print its attributes to prove the leak.
>
> **Cleanup can be irreversible.** Both AWS examples set the recovery window
> to zero. Both Azure examples disable purge protection and request a purge of
> soft-deleted vaults during destruction. Never use an existing vault, shared
> state or real secrets in these examples.

## Layout

| Directory | Cloud | Behavior |
|---|---|---|
| `00-bad-secret-in-state` | AWS | Traditional `random_password` and `secret_string`; value persists in state |
| `01-good-write-only` | AWS | Ephemeral password and `secret_string_wo`; value is not persisted |
| `02-azure-traditional` | Azure | Traditional password and Key Vault `value`; value persists in state |
| `03-azure-write-only` | Azure | Ephemeral password and `value_wo`; value is not persisted |

The secure examples are guarded against regression by
`scripts/check_terraform_security.py`. This source check targets the syntax
of these four examples and cannot replace Terraform validation. The state
scanner checks nested output objects and lists as well as resource attributes.
It reports only resource, instance or output positions and never displays
attribute names or values.
Known Key Vault permission lists and boolean authorization settings are not
secret material; that exception is restricted to the relevant resource schema
and valid setting types. Actual secret values and unknown secret-like fields
still produce findings.

## Prerequisites

- Terraform 1.11.0 or newer
- Random provider 3.7.0 or newer for ephemeral `random_password`
- AWS provider 5.88.0 or newer for `secret_string_wo`
- AzureRM provider 4.23.0 or newer for `value_wo`
- Python 3.12 or newer (use a supported interpreter)
- Bash
- AWS CLI or Azure CLI only if you apply the corresponding cloud example
- A disposable subscription/account and a protected, encrypted state backend

AzureRM 4.x requires an explicit subscription selection for plan/apply. Before
running either Azure example, set `ARM_SUBSCRIPTION_ID` to the exact disposable
subscription ID and verify that selection with `az account show`; do not rely
on whichever account happens to be active.

The checked-in lock files select the reviewed builds used by this revision:
AWS 5.100.0, AzureRM 4.25.0, and Random 3.7.2. `.terraform-version`
selects Terraform 1.14.9 for version managers, while the configuration retains
the documented Terraform 1.11 compatibility floor.

## Run the examples

The checked-in examples default to local state. Supply a protected, encrypted
backend declaration separately in a private working copy before initializing.
Use a separate state key per example, configure authentication outside source
control and verify the selected backend and workspace. Keep state, backups and
saved plans private. The traditional examples intentionally persist a synthetic
secret even when the backend is encrypted.

Choose just one directory. The commands below select the AWS write-only example.
For Azure, first set the subscription and operator address as described below.

```bash
example=01-good-write-only
terraform -chdir="$example" init -lockfile=readonly
terraform -chdir="$example" plan
```

Review the scope, cost, state location and planned changes. Only then run the
separate apply step, which creates a fresh plan. Check it again before approving.

```bash
terraform -chdir="$example" apply
```

**Both** Azure examples use a default-deny Key Vault firewall with an explicit
trusted Azure services exception (`bypass = "AzureServices"`). They require
the exact globally routable public IPv4 address of the trusted operator. Supply
one canonical `/32` only. Private, shared, loopback, link-local, documentation,
benchmarking, multicast, reserved, IPv6, and broad network ranges are rejected.
Azure Key Vault IP rules support public IPv4 addresses; use a private endpoint
or virtual-network design instead of trying to place a private address in this
IP rule. The network posture is deliberately identical across the two, keeping
the secret state-handling mechanism as the security behavior under comparison:

```bash
export TF_VAR_operator_ip_cidr="YOUR_CURRENT_PUBLIC_IPV4/32" # replace before running

# Select one Azure example in place of the AWS directory above.
example=03-azure-write-only
```

For the traditional comparison, use `02-azure-traditional` separately and
repeat the same review with a distinct backend key.

The intentionally leaky example is firewalled too, on purpose. It is the vault
whose secret is recoverable from state, so it is the one that least deserves an
open data plane.

For the intentionally traditional example, use the same lifecycle but do not
print or query state attributes. A metadata-only view is enough to show which
resource types are persisted:

```bash
terraform -chdir=00-bad-secret-in-state state list
```

The scanner provides the safe comparison:

```bash
bash scripts/leak-check.sh 00-bad-secret-in-state  # exit 1: leak fields found
bash scripts/leak-check.sh 01-good-write-only      # exit 0: heuristic scan clean
```

You can also scan an already-protected local export without invoking Terraform:

```bash
bash scripts/leak-check.sh --state-file /protected/path/terraform.tfstate
```

The scanner's contract is:

| Exit | Meaning |
|---:|---|
| `0` | No likely secret-bearing values detected |
| `1` | One or more likely secret-bearing fields detected; values remain redacted |
| `2` | Tool, usage, pull, empty-state, JSON-parse or state-structure failure |

Exit `2` is deliberately fail-closed. An unavailable or malformed state is not
evidence that the state is clean.

The scanner checks raw state from `terraform state pull`. It flags populated
`value_wo` and `secret_string_wo` in the lab resources while allowing null
fields and version metadata. Resource entries need a type and an instances
list. Each instance needs a nonempty attributes object and each output
needs a value field. An empty instances list is allowed only when other
attributes or outputs are available to inspect. Duplicate JSON keys are
rejected. These checks cover the structures inspected by the scanner.

## Confirm the cloud object without retrieving the secret

Use metadata-only projections. Do not request `SecretString`, `value`, or an
equivalent payload.

```bash
# AWS: returns identifiers and version metadata only
aws secretsmanager describe-secret \
  --secret-id demo-db-password-good-EXAMPLE \
  --query '{Name:Name,ARN:ARN,VersionIdsToStages:VersionIdsToStages}'

# Azure: returns object metadata only
az keyvault secret list-versions \
  --vault-name kv-demo-wo-EXAMPLE \
  --name db-password \
  --query '[].{id:id,enabled:attributes.enabled,updated:attributes.updated}'
```

## Local validation

The fixtures contain synthetic sentinel strings solely to prove the scanner
redacts values. The test suite asserts those strings never reach stdout or
stderr.

```bash
python3 -m unittest discover -s tests -v
python3 scripts/check_terraform_security.py
bash scripts/leak-check.sh --state-file tests/fixtures/clean-state.json
terraform fmt -check -recursive
python3 scripts/check_trivy_config.py --trivy /path/to/trivy
```

The last command requires the same Trivy **0.74.0** used in CI. It executes
the real CLI against synthetic bad/good Terraform fixtures and a deliberately
misnested config control, proving `misconfiguration.raw-config-scanners` is
effective. It does not initialize providers, apply resources, or read state.
The custom Rego rule is a test fixture, not a comprehensive secret policy;
`scripts/check_terraform_security.py` remains the secure examples' source gate.

CI runs the same tests, explicitly requires the leaky fixture to exit `1`,
initializes each directory with `-lockfile=readonly`, validates all four
Terraform directories, and runs Trivy with `exit-code: 1` against both secure
examples at **HIGH,CRITICAL** severity. For equivalent local scans, use:

```bash
trivy config 01-good-write-only --config trivy.yaml --severity HIGH,CRITICAL --exit-code 1
trivy config 03-azure-write-only --config trivy.yaml --severity HIGH,CRITICAL --exit-code 1
```

The repository configuration also displays MEDIUM findings when no severity
override is supplied. In particular, disposable Azure cleanup leaves purge
protection disabled; that MEDIUM finding is not a secret-state leak. Do not
enable irreversible retention merely to make a disposable example pass a
different scan threshold. Intentional insecure examples remain teaching fixtures and are not
used as the passing security baseline.

## Cleanup

Destroy the exact example you applied, confirm the named cloud resources are
gone, then retire the corresponding state and backups through your approved
secure-data process:

```bash
terraform -chdir="$example" destroy
```

AWS examples set a zero-day recovery window for disposable cleanup; that is
not a production recommendation. Azure examples disable purge protection for
the same lab-only reason.

## License

MIT. Use the lab for demos and education. See [LICENSE](LICENSE).
