# RC7033: Improper Authorization of Index Containing Sensitive Information

- **Rule:** `RC7033`
- **Slug:** `search-index-no-auth`
- **CWE:** CWE-612
- **Severity:** warning
- **Precision:** medium
- **Languages:** yaml, dockerfile

## What it reports

elasticsearch.yml/opensearch.yml or compose env sets
xpack.security.enabled: false / plugins.security.disabled: true; Solr
deployment without security.json authentication/authorization plugins;
index port 9200/8983 published on 0.0.0.0 in compose Checked here:
yaml, dockerfile.

## Reported

```
environment: ["xpack.security.enabled=false"]
```

## Not reported

```
environment: ["xpack.security.enabled=true"]
```

## Suppress it

Put `rcanary: ignore RC7033` in a comment on the line, or on the line above.

