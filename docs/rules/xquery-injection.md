# RC6442: Improper Neutralization of Data within XQuery Expressions

- **Rule:** `RC6442`
- **Slug:** `xquery-injection`
- **CWE:** CWE-652
- **Severity:** error
- **Precision:** medium
- **Languages:** java, csharp, python

## What it reports

taint: untrusted source -> XQuery execution built by
concatenation/format: javax.xml.xquery
XQExpression.executeQuery(String), Saxon XQueryCompiler.compile, BaseX
Session.query/execute (Python BaseXClient, Java), MarkLogic xdmp eval;
R calls passing a pasted string to BaseX/XQuery clients Checked here:
java, csharp, python.

## Reported

```
session.query("for $u in //user[name='" + name + "'] return $u")
```

## Not reported

```
q = session.query("declare variable $n external; for $u in //user[name=$n] return $u"); q.bind("$n", name)
```

## Suppress it

Put `rkanary: ignore RC6442` in a comment on the line, or on the line above.

