# RC6444: Improper Neutralization of Special Elements used in an Expression Language Statement

- **Rule:** `RC6444`
- **Slug:** `expression-language-injection`
- **CWE:** CWE-917
- **Severity:** error
- **Precision:** high
- **Languages:** java, python

## What it reports

tainted string used as an expression/template: Java
ExpressionFactory.createValueExpression/ELProcessor.eval/SpelExpressionParser.parseExpression/OGNL;
R glue::glue()/glue_data() with tainted template (evaluates {code});
Python jinja2 Environment.from_string/Template(tainted); JS template
engines compiling tainted source Checked here: java, python.

## Reported

```
Expression e = parser.parseExpression(request.getParameter("expr"));
```

## Not reported

```
Expression e = parser.parseExpression("amount * rate");
```

## Suppress it

Put `rcanary: ignore RC6444` in a comment on the line, or on the line above.

