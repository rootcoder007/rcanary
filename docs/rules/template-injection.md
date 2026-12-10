# RC4250: Improper Neutralization of Special Elements Used in a Template Engine

- **Rule:** `RC4250`
- **Slug:** `template-injection`
- **CWE:** CWE-1336
- **Severity:** error
- **Precision:** high
- **Languages:** python, javascript, typescript, php, r

## What it reports

Taint: untrusted input used as the template (not as data) of a template
engine: R glue::glue()/glue_data() template arg (evaluates R code),
whisker::whisker.render template, brew, knitr/rmarkdown render of
request-supplied text; Python
jinja2.Template()/render_template_string; JS
ejs.render/pug.compile/handlebars.compile; Java Velocity/Freemarker
evaluate; PHP Twig createTemplate. Checked here: python, javascript,
typescript, php, r.

## Reported

```
return render_template_string(request.args["t"])
```

## Not reported

```
return render_template("page.html", name=request.args["t"])
```

## Suppress it

Put `rcanary: ignore RC4250` in a comment on the line, or on the line above.

