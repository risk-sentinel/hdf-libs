# ADR-0028: License findings — the controls they evidence, their status, and their package

- **Status:** Accepted (the owner ruled on all six decisions, 2026-12-26)
- **Date:** 2026-12-23
- **Card:** hdf-libs-l5w9j

## Context

### Why this matters

A license finding is software-composition evidence: it says which license governs a component that ships in an image or a build. SP 800-53 has a control for exactly that, and an assessor reading HDF expects the finding to say so. Today `trivy-to-hdf` turns every license it sees into a failed requirement tagged as a vulnerability scan. On a real image, those requirements outnumber the vulnerabilities two to one and bury them.

### What Trivy reports

Trivy 0.74.0 (`trivy image --format json --scanners vuln,license`) writes license findings as separate `Results[]` entries with `Class: "license"`. The `Target` is `OS Packages` for OS packages and the language name (such as `Java`) for language packages. Each finding has eight keys: `Category`, `Confidence`, `FilePath`, `Link`, `Name`, `PkgName`, `Severity` and `Text`. None of them is a version, a purl or a package identifier.

**Category is policy, not fact.** `pkg/licensing/expression/category.go` (v0.74.0) defines seven categories, and `pkg/flag/license_flags.go` makes every list except unknown configurable (`license.forbidden`, `license.restricted`, `license.reciprocal`, `license.notice`, `license.permissive`, `license.unencumbered`). The defaults are ported from Google's `licenseclassifier`. Trivy's own definitions:

| Category | Trivy's definition (source comment) | Default list | Severity (`categoryToSeverity`) |
|---|---|---|---|
| forbidden | "Licenses that are forbidden to be used" | AGPL, CC-BY-NC*, Commons Clause, Facebook, WTFPL | CRITICAL |
| restricted | "require mandatory source distribution if we ship a product that includes third-party code protected by such a license" | GPL, LGPL families | HIGH |
| reciprocal | "allow usage … freely in *unmodified* form. If the third-party source code is modified … these modifications … must be made available" | APSL, CDDL, CPL, EPL, MPL, Ruby, … | MEDIUM |
| notice | "contain few restrictions, allowing original or modified third-party software to be shipped in any product"; distributions "must include the notice or clause specified" | BSD, MIT, Apache, ISC, … | LOW |
| permissive | "even more lenient than a 'notice' license … even a copyright notice is not required" | empty by default | LOW |
| unencumbered | "basically declare that the code is 'free for any use'" | CC0-1.0, Unlicense, 0BSD | LOW |
| unknown | a name not in any list | (not configurable) | UNKNOWN |

For a compound expression, `detectCategory` takes the most severe category for `AND` and the least severe for `OR`. Any unknown operand makes the result unknown.

**A real scan (2026-12-23):** `trivy image --format json --scanners vuln,license` of `nginx:latest` (digest `sha256:d7651a0b…`, Debian 13.8). Trivy reported 934 license findings across 133 packages, alongside 461 vulnerabilities:

| Category | Findings | Severity |
|---|---|---|
| forbidden | 0 | — |
| restricted | 412 | HIGH |
| reciprocal | 2 | MEDIUM |
| notice | 240 | LOW |
| permissive | 0 | — |
| unencumbered | 8 | LOW |
| unknown | 272 | UNKNOWN |

The 272 unknowns include `public-domain` (35), `FSFULLR` (10), `BSLA` (9), `FSFAP` (9) and `Beerware` (7). These are names outside Trivy's lists, not licenses that are risky.

**The package is in the same report.** In that scan, all 934 findings name a `PkgName` that the report's package inventory lists with `Version` and `Identifier.PURL`, for example `apt` 3.0.4, `pkg:deb/debian/apt@3.0.4?arch=amd64&distro=debian-13.8`. This holds with Trivy's default output (152 packages listed, no `--list-all-pkgs` needed). No name maps to two different purls. The repo's `image-webgoat.json` fixture cannot show this: its trim kept only the packages its kept vulnerabilities reference, so none of its six license findings has its package.

### What HDF does with them today

Measured by converting the scan above with `hdf convert --from trivy` (the #717 branch at `68fced48`, which changes only references):

- **Status:** all 934 license requirements are `failed`. Together with the 461 failed vulnerabilities, license findings make up 67% of the document's 1,395 failed requirements.
- **Controls:** each is tagged `nist: [SA-11, RA-5]` and `cci: [CCI-001643, CCI-003173]`, the shared static-analysis default (`buildTags` → `DefaultStaticAnalysisNIST`). SA-11 is Developer Testing and Evaluation, and RA-5 is Vulnerability Monitoring and Scanning; a license is neither. The card's statement that the findings carry no NIST tag was wrong, and this measurement replaces it.
- **controlType:** null, because SA-11 + RA-5 is a fallback bundle (`nistFallbackBundles`).
- **Impact:** follows Trivy's severity: 0.7 for 412, 0.5 for 274 (reciprocal and unknown), and 0.3 for 248.
- **Package:** no `affectedPackages`. The package name is carried only in `tags.package`, the title and the description.

`trivy-to-hdf` is the only importer that emits license findings:

- `cyclonedx-to-hdf` prints a component's licenses into the result's component summary;
- `grype-to-hdf` declares a `licenses` field and never reads it;
- `ionchannel-to-hdf` keeps non-dependency scan types raw, and its fixtures contain no license scan.

### What SP 800-53 Rev 5 says

Quoted from the OSCAL catalog *NIST SP 800-53 Rev 5.2.0 Controls and SP 800-53A Rev 5.2.0 Assessment Procedures*, version 5.2.0, last-modified 2026-10-22 (`usnistgov/oscal-content`, `nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json`).

- **CM-10 Software Usage Restrictions.**
  - a: "Use software and associated documentation in accordance with contract agreements and copyright laws".
  - Guidance: "Software license tracking can be accomplished by manual or automated methods … Examples of contract agreements include software license agreements".
  - CCIs: CCI-001726 "Use software in accordance with contract agreements"; CCI-001728 "Use software in accordance with copyright laws".
- **CM-10(1) Open-source Software.**
  - Statement: "Establish the following restrictions on the use of open-source software: [organization-defined]".
  - Guidance: "There may also be licensing issues associated with open-source software, including the constraints on derivative use of such software".
  - CCI: CCI-001735 "Establish organization-defined restrictions on the use of open source software".
- **CM-8 System Component Inventory.** Guidance lists "software license information" among the information needed for component accountability.
- **CM-7(2) Prevent Program Execution.** "Prevent program execution in accordance with [parameter]". The guidance's restrictions include "terms and conditions imposed by the developer or manufacturer, including software licensing and copyrights".
- **SR-4 Provenance and SR-4(4) Pedigree.** SR-4(4) guidance: "For software this includes the composition of open-source and proprietary code, including the version of the component at a given point in time". The assessment objects of both list a bill of materials.
- **Signing and authenticity controls:** SR-11, CM-14, SI-7(15), SR-4(3) and CM-7(8). They cover whether a component is genuine and signed, not under what terms it is licensed.

### What GitLab does with licenses

GitLab reads license data from a CycloneDX SBOM published as `artifacts: reports: cyclonedx`. Its license approval policies evaluate those licenses (`doc/user/compliance/license_scanning_of_cyclonedx_files/_index.md`, gitlab-org/gitlab at `0b51bdd9`, 2026-11-26: "The License Scanning uses the licenses field of the CycloneDX JSON SBOM when available"). The legacy license-scanning report was removed in GitLab 17.0. Container Scanning and Dependency Scanning reports have no license field. This repo has no HDF-to-CycloneDX SBOM exporter; `hdf-to-cyclonedx-vex` writes VEX.

The GitLab Container Scanning and Dependency Scanning exporters (#689 to #714, not yet merged) skip license findings today with `SkipNoPackage`, which reads "no affected package (as with a license finding)". Their identifiers come from the requirement id, CWEs and CVEs (`identifiers()` in `shared/go/gitlabreport/report.go`). So once license findings carry `affectedPackages`, a failed one would be exported to GitLab as a container vulnerability named `Trivy/license/apt/GPL-2.0-or-later`.

## Decisions

Each decision lists its options with what they produce on the nginx scan, then the owner's ruling.

### Decision 1 — which controls a license finding evidences

| Option | Tags | Assessment |
|---|---|---|
| 1a | `CM-10` | CM-10 a is the control the finding tests directly. |
| **1b (chosen)** | `CM-10`, `CM-10 (1)` | Adds the open-source restriction. Every license Trivy categorises is an open-source license on the SPDX list, and Trivy's configurable lists are the organization-defined restrictions the enhancement asks for. |
| 1c | 1b + `CM-8` | CM-8 is the inventory. License information is one field of an inventory record, but one finding is not the inventory; an SBOM is. CM-8 alone is also a fallback bundle (below). |
| 1d | 1c + `CM-7 (2)`, `SR-4`, `SR-4 (4)` | CM-7(2) is about preventing execution, which a scan does not do. SR-4 and SR-4(4) are provenance and pedigree, which an SBOM evidences, not a per-license verdict. |

**Ruling:** 1b. Its CCIs are CCI-001726, CCI-001728 and CCI-001735. CCI-001734 ("Defines the restrictions") is left out: it is about defining a policy, which no scan evidences.

Excluded under every option: SA-11 and RA-5 (which the findings carry today), and the signing and authenticity set.

### Decision 2 — status by category

| Option | Rule | failed | notReviewed | passed |
|---|---|---|---|---|
| 2a (today) | every license fails | 934 | 0 | 0 |
| 2b | by Trivy's severity: CRITICAL, HIGH and MEDIUM fail; LOW passes; UNKNOWN is notReviewed | 414 | 272 | 248 |
| 2c | forbidden fails; restricted, reciprocal and unknown are notReviewed; notice, permissive and unencumbered pass | 0 | 686 | 248 |
| **2c′ (chosen)** | as 2c, but notice is also notReviewed | 0 | 926 | 8 |

**Ruling:** 2c′, by the owner's choice. The reasons come from Trivy's definitions and the HDF specification:

- **forbidden → failed.** It is the one category that names a use the policy disallows. That policy is the organization's own (`license.forbidden`), which is exactly CM-10(1)'s "organization-defined restrictions". An organization that wants GPL to fail moves it into `license.forbidden`, and the finding then fails without any converter change.
- **restricted and reciprocal → notReviewed.** Trivy defines them by obligations that apply only *if* the product is shipped or the source modified. The scan cannot know either. Under CM-10 a, having GPL code installed does not violate it; whether the obligation is met is a review question. The specification's `notReviewed` "says only what is true … nothing was established about it", and it lands in the compliance denominator rather than the numerator, so unreviewed obligations lower the score. An attestation amendment records the review.
- **unknown → notReviewed.** The classifier did not recognise the name, so nothing was established. In the real scan these are mostly public-domain and FSF all-permissive grants.
- **notice → notReviewed.** Trivy says a distribution "must include the notice or clause specified". That is an obligation the scan cannot check, so it is reviewed like restricted and reciprocal.
- **permissive and unencumbered → passed.** The scan checked the license against the policy, and it imposes nothing that needs review. That is the specification's "we checked and you're compliant".

`impact` keeps following Trivy's severity in every option. Status says whether the requirement is met; impact says how much it would matter.

### Decision 3 — the package

**Ruling:** set `affectedPackages[0].purl` from the report's own inventory. Match `PkgName` against `Packages[].Name` in the results of the same kind: `OS Packages` to the `os-pkgs` result, and a language target to the `lang-pkgs` result with the same `Target`. If the name matches no purl, or more than one distinct purl, leave `affectedPackages` out and keep the name in `tags.package`. A version is never invented. On the nginx scan, 934 of 934 match exactly one purl.

### Decision 4 — controlType

The existing rule (`nistFallbackBundles`) gives no controlType to a fixed default bundle, because a list applied to every finding "carries no real per-finding signal". A license list is fixed too, but it is chosen by what the finding is, not applied because no mapping was found.

**Ruling:** do not add the license list to `nistFallbackBundles`. License findings then derive `operational` from the CM family, as the card's first test expects. The rejected alternative was to treat the license list like the other defaults and leave controlType null.

### Decision 5 — the GitLab exporters

**Ruling:** the Container Scanning and Dependency Scanning exporters skip a license finding by name, with a new skip reason ("a license finding"), whether or not it now has a package. They recognise one by its NIST tags equalling the shared license list. Because that list is the same in Go and TS, the rule needs no converter-specific tag.

GitLab reads licenses only from an SBOM, so a license finding in a vulnerability report would put it in the wrong GitLab view. The rejected alternative was to let failed (forbidden) license findings export as vulnerabilities.

This change lands with the exporter, so its timing depends on #714. If #714 merges first, it is a follow-up change. If this card's code lands first, it goes into #714.

### Decision 6 — an SBOM path to GitLab

**Ruling:** a separate card. Exporting licenses to GitLab means a new HDF-to-CycloneDX SBOM exporter: a document type, a fixture policy and GitLab's CycloneDX property taxonomy. That is a feature of its own. SR-4 and SR-4(4), left out of Decision 1, are the controls that exporter's output would evidence.

## Alternatives considered

- **Do nothing.** License findings keep failing as a vulnerability scan (SA-11, RA-5). They hide the vulnerabilities and evidence nothing about license use. Rejected.
- **Drop license findings from the import.** This loses CM-10 evidence that the scanner produced. Rejected.
- **Use `applicability: advisory` for low-risk categories instead of a status.** Applicability is "within-baseline applicability … distinct from severity and status". It says whether a requirement is in scope, not whether it is met. Rejected.
- **`notApplicable` for permissive licenses.** The specification reserves it for "we didn't check this one". Trivy did check. Rejected.

## Consequences

- With 2c′, a stock image no longer shows hundreds of failed license requirements. On nginx, failures drop from 934 to 0, 926 obligations await review and 8 pass. Scores change for every existing Trivy document that is re-converted. The release notes must say so.
- Trivy goldens change: the tags, CCIs, controlType and status of every license requirement, plus `affectedPackages` where the fixture has the package. Each diff is read before it is accepted.
- Users control failure through Trivy's own license configuration, not through HDF.
- `image-webgoat.json` cannot test Decision 3, because its packages were trimmed away. A real scan that keeps the licensed packages is needed, trimmed by whole elements under the fixture policy.

## Implementation plan

Every phase inherits CLAUDE.md's rules: TDD with the failing test first, Go and TS byte-identical goldens, zero lint, coverage above 90%, and real fixtures only.

1. **Shared list (sp:2).** Add `DefaultLicenseNIST` and its CCI list, per Decision 1, to `hdf-converters/shared/go/converterutil.go` and the TS twin, with a parity test. Leave `nistFallbackBundles` unchanged, per Decision 4.
2. **Fixture (sp:3).** Add a real Trivy 0.74.0 image scan with `--scanners vuln,license`, trimmed to cover each category the scan carries, with the licensed packages' inventory entries kept. Record it in `provenance.txt` with the source digest and sha256.
3. **trivy-to-hdf (sp:5).** Go and TS: the tags from phase 1, the status per Decision 2, and `affectedPackages` per Decision 3. Regenerate the goldens and read the diffs. Live test: `hdf convert`, then `hdf summary`, on the phase 2 fixture.
4. **Exporter skip (sp:2).** Per Decision 5, in `shared/go/gitlabreport` and `shared/typescript/gitlabreport.ts`, timed with #714.
5. **CHANGELOG and docs (sp:1).** The status change and how to make a license fail through `license.forbidden`, in the Trivy converter docs under `site/docs/`.

Decision 6 becomes its own card.
