# RC7016: Privilege Chaining

- **Rule:** `RC7016`
- **Slug:** `privilege-chaining`
- **CWE:** CWE-268
- **Severity:** warning
- **Precision:** low
- **Languages:** yaml

## What it reports

Cross-grant chaining: a subject holding both pods/create (or
deployments write) and secrets/get, or iam:PassRole plus
ec2:RunInstances / lambda:CreateFunction, computed over all bindings
in the repo. Checked here: yaml.

## Reported

```
rules: [{verbs: [create], resources: [pods]}, {verbs: [get], resources: [secrets]}]
```

## Not reported

```
rules: [{verbs: [get], resources: [configmaps]}]
```

## Suppress it

Put `rcanary: ignore RC7016` in a comment on the line, or on the line above.

