# RC7014: Incorrect Privilege Assignment

- **Rule:** `RC7014`
- **Slug:** `over-broad-privilege-grant`
- **CWE:** CWE-266
- **Severity:** warning
- **Precision:** medium
- **Languages:** yaml, json, sql

## What it reports

Config: privilege grants broader than role needs: ClusterRoleBinding to
cluster-admin for a ServiceAccount, IAM Action "*"/Resource "*", GRANT
ALL ON *.* / TO PUBLIC, Actions `permissions: write-all`, Dockerfile
without USER (runs as root). Checked here: yaml, json, sql.

## Reported

```
permissions: write-all
```

## Not reported

```
permissions:
  contents: read
```

## Suppress it

Put `rkanary: ignore RC7014` in a comment on the line, or on the line above.

