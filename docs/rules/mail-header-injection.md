# RC4014: Improper Neutralization of Section Delimiters

- **Rule:** `RC4014`
- **Slug:** `mail-header-injection`
- **CWE:** CWE-145
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, php

## What it reports

Taint: untrusted source (request data input$/req$, commandArgs,
Sys.getenv, readline; Python request.*/sys.argv; JS req.*; Java
getParameter) -> mail/MIME header or section builders without CR/LF
stripping: emayili subject()/to(), blastula compose_email header,
sendmailR sendmail(subject=), Python msg["Subject"]=, PHP mail() 4th
arg, nodemailer headers; or a multipart boundary built from input
Checked here: r, python, php.

## Reported

```
sendmail(from, to, subject = input$subject, msg = body)
```

## Not reported

```
sendmail(from, to, subject = gsub("[\r\n]", "", input$subject), msg = body)
```

## Suppress it

Put `rkanary: ignore RC4014` in a comment on the line, or on the line above.

