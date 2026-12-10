# RC7015: Privilege Defined With Unsafe Actions

- **Rule:** `RC7015`
- **Slug:** `unsafe-privilege-definition`
- **CWE:** CWE-267
- **Severity:** warning
- **Precision:** medium
- **Languages:** yaml, json, sql

## What it reports

Role definitions that include dangerous verbs: Role rules with verbs
["*"] or escalate/bind/impersonate, IAM iam:PassRole/iam:* in a
non-admin policy, SQL GRANT ... WITH GRANT OPTION / CREATE ROLE ...
SUPERUSER. Checked here: yaml, json, sql.

## Reported

```
rules: [{verbs: ["*"], resources: ["secrets"]}]
```

## Not reported

```
rules: [{verbs: ["get"], resources: ["configmaps"]}]
```

## Suppress it

Put `rcanary: ignore RC7015` in a comment on the line, or on the line above.

