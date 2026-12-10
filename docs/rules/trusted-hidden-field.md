# RC7024: External Control of Assumed-Immutable Web Parameter

- **Rule:** `RC7024`
- **Slug:** `trusted-hidden-field`
- **CWE:** CWE-472
- **Severity:** warning
- **Precision:** low
- **Languages:** html, r, python

## What it reports

Assumed-immutable web parameters trusted: template/HTML hidden inputs
(type="hidden", shiny tags$input(type = "hidden"), readonly fields)
named price|amount|total|role|is_admin|user_id|account|discount, whose
name is read on the server (request.form["price"], $_POST['price'],
req.body.price, req$args$price, input$price) and flows to a DB
write/payment/authorisation call without re-derivation from server
state Checked here: html, r, python.

## Reported

```
<form><input type="hidden" name="price" value="19.99"></form>
```

## Not reported

```
<form><input type="hidden" name="item_id" value="42"></form>
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC7024` in a comment on the line, or on the line above.

