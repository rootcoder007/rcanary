# RC6808: Execution After Redirect (EAR)

- **Rule:** `RC6808`
- **Slug:** `execution-after-redirect`
- **CWE:** CWE-698
- **Severity:** warning
- **Precision:** high
- **Languages:** php, java, ruby

## What it reports

redirect not followed by termination: PHP header("Location: ...") not
followed by exit/die in the same block; Rails redirect_to without and
return; Java sendRedirect without return; plumber handler setting
res$status 30x + Location header and continuing to state-changing
calls Checked here: php, java, ruby.

## Reported

```
if (!$auth) { header("Location: /login"); } delete_user($id);
```

## Not reported

```
if (!$auth) { header("Location: /login"); exit; } delete_user($id);
```

## Suppress it

Put `rcanary: ignore RC6808` in a comment on the line, or on the line above.

