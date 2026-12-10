# CWE coverage

Every weakness in MITRE's CWE research view (CWE-1000) with the rules
that detect it. A weakness is `"rule"` when at least one rule reports it
(directly, or for a category-level CWE through the rules of the
weaknesses it groups), `"checklist"` when it cannot be decided from code
and needs a person to answer the question in `question`, and
`"not covered"` otherwise.

## Usage

``` r
rcanary_cwe()
```

## Value

A data frame: `cwe`, `name`, `abstraction`, `status`, `rules`
(comma-separated rule ids) and `question`.

## Details

CWE is copyright The MITRE Corporation and used under the CWE Terms of
Use; see `system.file("cwe", "LICENSE", package = "rcanary")`.

## Examples

``` r
cwe <- rcanary_cwe()
table(cwe$status)
#> 
#> checklist      rule 
#>         6       950 
cwe[cwe$status == "checklist", c("cwe", "question")]
#>          cwe
#> 186  CWE-213
#> 568  CWE-671
#> 832 CWE-1248
#> 881 CWE-1297
#> 898 CWE-1319
#> 919 CWE-1351
#>                                                                                                                                                                                                                                                                                                                                              question
#> 186               Do any users, administrators or data subjects treat information that the product exposes by design (per its own policy) as sensitive under their own policies (privacy law, institutional data agreements)? Evidence: a data inventory or privacy review listing each exposed field and the stakeholder policies checked against it
#> 568 Can an administrator change the product's security settings (TLS versions/ciphers, auth providers, lockout, session lifetime, allowed origins) through configuration (options(), env vars, config file) without editing code? Evidence: documented config keys or getOption/Sys.getenv calls feeding each security parameter, and an admin guide.
#> 832                                                                                   Are security-sensitive hardware modules covered by manufacturing test (scan/BIST/burn-in) with defect coverage targets, and are field failures of those modules tracked? Evidence: DFT coverage reports, ATE test program results, RMA/failure analysis records
#> 881                                                                        Question: Are confidential assets (keys, test patterns, fuse data) protected or provisioned after OSAT handoff, with OSAT test-mode access disabled/authenticated? Evidence: OSAT contract/security addendum, provisioning flow docs, lifecycle state at shipment to OSAT.
#> 898                                                                                                Question: Has the device been evaluated against EM fault injection (sensors, redundancy, shielding) and what were the results? Evidence: EM-FI test report, presence of glitch/EM detectors in the design spec, certification (e.g. CC AVA_VAN.5).
#> 919                                                            Question: Has the hardware been characterised at low temperature (memory remanence, PUF/TRNG stability, sensor thresholds) and do security functions fail safe when cold? Evidence: temperature qualification report, cold-boot test results, temperature sensor tamper response spec.
```
