# RC7713: Dependency on Vulnerable Third-Party Component

- **Rule:** `RC7713`
- **Slug:** `vulnerable-dependency`
- **CWE:** CWE-1395
- **Severity:** error
- **Precision:** low
- **Languages:** xml, json, text

## What it reports

Dependency versions/ranges in DESCRIPTION (Imports/Depends/LinkingTo,
renv.lock), package.json/lockfiles, requirements, Cargo.lock, go.sum,
pom.xml matched against OSV advisories; flag when the allowed range
includes an affected version. Checked here: xml, json, text.

## Reported

```
<project><dependency><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></project>
```

## Not reported

```
<project><dependency><artifactId>log4j-core</artifactId><version>2.24.3</version></dependency></project>
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC7713` in a comment on the line, or on the line above.

