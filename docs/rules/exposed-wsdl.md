# RC7035: Exposure of WSDL File Containing Sensitive Information

- **Rule:** `RC7035`
- **Slug:** `exposed-wsdl`
- **CWE:** CWE-651
- **Severity:** note
- **Precision:** low
- **Languages:** xml, repo

## What it reports

*.wsdl files under served directories (www/, inst/www, public/,
static/, webapp/) and JAX-WS @WebService classes or WCF
serviceMetadata httpGetEnabled="true", flagged when operations are
named admin|debug|internal|test|exec or bindings point to internal
hosts Checked here: xml, repo.

## Reported

```
<behavior><serviceMetadata httpGetEnabled="true"/></behavior>
```

## Not reported

```
<behavior><serviceMetadata httpGetEnabled="false"/></behavior>
```

## Suppress it

Put `rcanary: ignore RC7035` in a comment on the line, or on the line above.

