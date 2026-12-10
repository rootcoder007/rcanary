# RC7004: J2EE Misconfiguration: Entity Bean Declared Remote

- **Rule:** `RC7004`
- **Slug:** `j2ee-remote-entity-bean`
- **CWE:** CWE-8
- **Severity:** warning
- **Precision:** high
- **Languages:** xml, java

## What it reports

ejb-jar.xml <entity> element declaring <remote>/<home> interfaces; or
Java EntityBean class implementing an interface annotated @Remote
Checked here: xml, java.

## Reported

```
<ejb-jar><entity><ejb-name>Acct</ejb-name><remote>AcctRemote</remote></entity></ejb-jar>
```

## Not reported

```
<ejb-jar><entity><ejb-name>Acct</ejb-name><local>AcctLocal</local></entity></ejb-jar>
```

## Suppress it

Put `rcanary: ignore RC7004` in a comment on the line, or on the line above.

