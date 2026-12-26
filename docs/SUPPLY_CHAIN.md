# Supply chain and deployment boundaries

## Verify a change

Use a disposable checkout. Match the pull request head to CI. Review dependency and workflow diffs, including changes to hashes and the scanner itself. Check the commit verification indicator separately from the release attestation.

```sh
python -m pip install --require-hashes -r requirements.txt
python tools/quality_inventory.py --sbom > runtime-check.json
cmp runtime-check.json docs/runtime.cdx.json
python tools/quality_inventory.py
```

The runtime SBOM covers pinned Python packages. It excludes the operating system, scanner tools, optional models and separately installed clients. The inventory checks installed versions and declared license metadata. It accepts the existing permissive Python and MIT-0 declarations alongside MIT, BSD-3-Clause and Apache-2.0. No packages were added for this change.

CI checks the inventory, selected source SPDX headers and matching whitespace-normalized windows of 120 words. Cross-file matches are printed for review. A match against a supplied tools/restricted.sha256 digest list blocks the job. No external reference corpus ships here. This cannot identify the origin of unlabelled code. Require source and license evidence on each contribution.

The main workflow runs on changes and weekly on Monday UTC. Dependabot checks Python dependencies and workflow actions weekly. Review and test proposed updates before merging. The Go collector uses trimpath builds. The dependency inventory is deterministic for the same inputs. Reproducible release archives across toolchains have not been demonstrated.

## Models

Confirm the publisher, license, model name including tag, and independently trusted manifest SHA-256 before enabling a model. Record the source and review date in your change record. Configure NYX4R4_MODEL_DIGESTS as a JSON object mapping exact Ollama names to lowercase 64-character digests. Restart the service after changing the environment. With pins set, the local chat path checks the reported tag digest before use and after a managed pull. Unexpected or absent entries fail closed. The compatible chat fallback is disabled for pinned calls. Without pins this check is off. Pinning trusts the local daemon and does not verify publisher signatures or independently hash model layers. No model weights are bundled.

## Release trust

[Release workflow](../.github/workflows/provenance.yml) covers checksums on publication. Verify artifacts and expected repository identity separately. A signed merge does not sign an individual contributor commit, tag or download. Stable promotion requires a controlled signer and verified artifacts. No new signed version is declared here.
