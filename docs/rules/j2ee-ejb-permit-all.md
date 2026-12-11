# RC7005: J2EE Misconfiguration: Weak Access Permissions for EJB Methods

- **Rule:** `RC7005`
- **Slug:** `j2ee-ejb-permit-all`
- **CWE:** CWE-9
- **Severity:** warning
- **Precision:** medium
- **Languages:** xml, java

## What it reports

ejb-jar.xml <method-permission> containing <unchecked/> or
<role-name>*</role-name>, or Java @PermitAll on EJB business methods
Checked here: xml, java.

## Reported

```
<ejb-jar><method-permission><unchecked/><method><ejb-name>Admin</ejb-name><method-name>*</method-name></method></method-permission></ejb-jar>
```

## Not reported

```
<ejb-jar><method-permission><role-name>admin</role-name><method><ejb-name>Admin</ejb-name><method-name>*</method-name></method></method-permission></ejb-jar>
```

## Suppress it

Put `rkanary: ignore RC7005` in a comment on the line, or on the line above.

