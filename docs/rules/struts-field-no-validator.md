# RC7514: Struts: Form Field Without Validator

- **Rule:** `RC7514`
- **Slug:** `struts-field-no-validator`
- **CWE:** CWE-105, CWE-107, CWE-108, CWE-110
- **Severity:** warning
- **Precision:** medium
- **Languages:** repo

## What it reports

ActionForm field with a public setter whose name has no <field
property=...> in the form's validation.xml entry Checked here: repo.

## Reported

```
==> LoginForm.java <==
public class LoginForm extends ValidatorForm { private String email; public void setEmail(String e) { email = e; } }
==> WEB-INF/validation.xml <==
<form-validation><formset><form name="loginForm"><field property="user" depends="required"/></form></formset></form-validation>
==> WEB-INF/struts-config.xml <==
<struts-config><form-beans><form-bean name="loginForm" type="LoginForm"/></form-beans><action-mappings><action path="/login" name="loginForm"/></action-mappings></struts-config>
```

## Not reported

```
==> LoginForm.java <==
public class LoginForm extends ValidatorForm { private String email; public void setEmail(String e) { email = e; } }
==> WEB-INF/validation.xml <==
<form-validation><formset><form name="loginForm"><field property="email" depends="required"/></form></formset></form-validation>
==> WEB-INF/struts-config.xml <==
<struts-config><form-beans><form-bean name="loginForm" type="LoginForm"/></form-beans><action-mappings><action path="/login" name="loginForm"/></action-mappings></struts-config>
```

## Suppress it

Put `rkanary: ignore RC7514` in a comment on the line, or on the line above.

