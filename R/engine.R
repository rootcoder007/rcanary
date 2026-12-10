# SPDX-License-Identifier: LicenseRef-Proprietary

# The rule runner. Rules live as DCF records under inst/rules; each record
# carries its metadata, its examples and one or more detectors. A detector
# line is `<languages> <kind> <body>`:
#
#   q     a tree-sitter query; the finding is the `@hit` capture (or the
#         first capture). Predicates #match?, #not-match?, #eq?, #not-eq?
#         and #any-of? are evaluated here.
#   re    a PCRE over the file with comments blanked.
#   rc    a PCRE over the file with comments and string contents blanked.
#   raw   a PCRE over the file as written.
#   flow  `SOURCE => SINK || SANITISER`: a value matching SOURCE, or a
#         variable assigned from one, appears on a line that matches SINK
#         and not SANITISER. Line-based and intra-file.
#   path  a PCRE over the relative path of every file in the scan.
#   absent  fires once, on the scan root, when no relative path matches.
#   xfile a named whole-repository check from R/xfile.R.
#
# Any body may end in ` !! REGEX` (fire only if the masked file does not
# match) and ` && REGEX` (fire only if it does). Continuation lines start
# with whitespace. Rules with `Engine: builtin` are implemented in R code
# (taint.R and cpp.R); their `Sink:` field feeds the R taint engine.

rc_lang_table <- function() {
  data.frame(
    key = c(
      "r", "python", "c", "cpp", "javascript", "typescript", "java", "php",
      "go", "bash", "rust", "html", "dockerfile", "yaml", "csharp", "ruby",
      "verilog", "vhdl", "kotlin", "perl", "sql", "xml", "nginx", "apache",
      "ini", "properties", "toml", "json", "systemd", "make", "text",
      "dcf", "swift", "scala", "hcl", "groovy", "lua", "markdown"
    ),
    ts = c(
      "r", "python", "c", "cpp", "javascript", "typescript", "java", "php",
      "go", "bash", "rust", "html", "dockerfile", "yaml", rep(NA, 24)
    ),
    comment = c(
      "hash", "hash", "c", "c", "c", "c", "c", "c",
      "c", "hash", "c", "xml", "hash", "hash", "c", "hash",
      "verilog", "dash", "c", "hash", "sql", "xml", "hash", "hash",
      "ini", "ini", "hash", "none", "hash", "hash", "none",
      "hash", "c", "c", "hash", "c", "dash", "none"
    ),
    stringsAsFactors = FALSE
  )
}

rc_lang_ext <- c(
  r = "r", rmd = "r", qmd = "r", rnw = "r",
  py = "python", pyw = "python", pyi = "python",
  c = "c", cc = "cpp", cpp = "cpp", cxx = "cpp", "c++" = "cpp", h = "cpp",
  hh = "cpp", hpp = "cpp", hxx = "cpp", ipp = "cpp", ino = "cpp",
  js = "javascript", mjs = "javascript", cjs = "javascript",
  jsx = "javascript", ts = "typescript", mts = "typescript",
  cts = "typescript", tsx = "typescript", java = "java", jsp = "java",
  php = "php", phtml = "php", go = "go", sh = "bash", bash = "bash",
  zsh = "bash", ksh = "bash", rs = "rust", html = "html", htm = "html",
  xhtml = "html", vue = "html", ejs = "html", hbs = "html",
  mustache = "html", jinja = "html", jinja2 = "html", j2 = "html",
  erb = "html", dockerfile = "dockerfile", yml = "yaml", yaml = "yaml",
  cs = "csharp", rb = "ruby", rake = "ruby", gemspec = "ruby",
  v = "verilog", sv = "verilog", svh = "verilog", vh = "verilog",
  vhd = "vhdl", vhdl = "vhdl", kt = "kotlin", kts = "kotlin",
  pl = "perl", pm = "perl", sql = "sql", xml = "xml", xsl = "xml",
  xslt = "xml", xsd = "xml", config = "xml", plist = "xml",
  conf = "nginx", htaccess = "apache", ini = "ini", cfg = "ini",
  cnf = "ini", properties = "properties", toml = "toml", json = "json",
  service = "systemd", socket = "systemd", timer = "systemd",
  mk = "make", txt = "text", swift = "swift", scala = "scala",
  tf = "hcl", hcl = "hcl", gradle = "groovy", groovy = "groovy",
  lua = "lua", defs = "ini", md = "markdown", markdown = "markdown",
  rst = "markdown", rgs = "ini", reg = "ini", inf = "ini"
)

# Language of a file from its name; NA when no rule can read it.
rc_lang_of <- function(path) {
  base <- basename(path)
  lower <- tolower(base)
  if (grepl("^(docker|container)file([.-].*)?$", lower)) {
    return("dockerfile")
  }
  if (lower %in% c("description", "namespace")) {
    return("dcf")
  }
  if (lower %in% c("makefile", "gnumakefile", "makevars", "makevars.win")) {
    return("make")
  }
  if (lower %in% c("gemfile", "rakefile")) {
    return("ruby")
  }
  if (lower == ".htaccess" || grepl("^(httpd|apache2?)\\.conf$", lower)) {
    return("apache")
  }
  if (lower %in% c(".npmrc", ".pypirc", ".netrc", ".env") ||
        grepl("^\\.env\\.", lower)) {
    return("ini")
  }
  ext <- tolower(tools::file_ext(base))
  out <- unname(rc_lang_ext[ext])
  if (is.na(out) && !nzchar(ext)) {
    first <- tryCatch(readLines(path, n = 1L, warn = FALSE),
                      error = function(e) character())
    if (length(first) && grepl("^#!.*\\b(ba|z|k|da)?sh\\b", first)) {
      out <- "bash"
    } else if (length(first) && grepl("^#!.*python", first)) {
      out <- "python"
    } else if (length(first) && grepl("^#!.*Rscript", first)) {
      out <- "r"
    }
  }
  out
}

rc_skip_dirs <- paste0(
  "(^|/)(\\.git|\\.hg|\\.svn|\\.Rcheck|renv|packrat|node_modules|revdep|",
  "\\.venv|venv|site-packages|__pycache__|\\.tox|vendor|third_party|",
  "bower_components|\\.next|\\.cache)(/|$)"
)

# Every file a rule can read, with its language. Files over 2 MB are
# generated or data, not code, and are skipped.
rc_discover_all <- function(path, exclude_path = NULL) {
  out <- character()
  for (entry in path) {
    if (dir.exists(entry)) {
      out <- c(out, list.files(entry, recursive = TRUE, full.names = TRUE,
                               all.files = TRUE, no.. = TRUE))
    } else if (file.exists(entry)) {
      out <- c(out, entry)
    }
  }
  out <- unique(normalizePath(out, winslash = "/", mustWork = FALSE))
  out <- out[!grepl(rc_skip_dirs, out)]
  out <- out[!grepl("[.-]min\\.(js|css|mjs)$", out)]
  if (!is.null(exclude_path)) {
    out <- out[!grepl(exclude_path, out)]
  }
  size <- file.size(out)
  out <- out[!is.na(size) & size <= 2e6]
  sort(out)
}

# ---------------------------------------------------------------------------
# Rule files

rc_rule_cache <- new.env(parent = emptyenv())

rc_rule_files <- function() {
  dir <- getOption("rcanary.rules_dir", system.file("rules", package = "rcanary"))
  if (!nzchar(dir)) {
    return(character())
  }
  sort(list.files(dir, pattern = "\\.dcf$", full.names = TRUE))
}

# Continuation lines of a DCF field keep the one-space indent; drop it.
rc_dcf_text <- function(x) {
  if (is.na(x)) {
    return(NA_character_)
  }
  lines <- strsplit(x, "\n", fixed = TRUE)[[1L]]
  if (length(lines) > 1L) {
    lines[-1L] <- sub("^ ", "", lines[-1L])
  }
  paste(lines, collapse = "\n")
}

rc_split_list <- function(x) {
  if (is.na(x) || !nzchar(trimws(x))) {
    return(character())
  }
  out <- trimws(strsplit(x, "[,\n]")[[1L]])
  out[nzchar(out)]
}

rc_split_lines <- function(x) {
  if (is.na(x)) {
    return(character())
  }
  out <- trimws(strsplit(x, "\n", fixed = TRUE)[[1L]])
  out[nzchar(out)]
}

rc_parse_detectors <- function(text, id) {
  if (is.na(text) || !nzchar(trimws(text))) {
    return(list())
  }
  lines <- strsplit(text, "\n", fixed = TRUE)[[1L]]
  groups <- character()
  for (line in lines) {
    if (!nzchar(trimws(line))) {
      next
    }
    if (grepl("^\\s", line) && length(groups)) {
      groups[[length(groups)]] <- paste(groups[[length(groups)]], trimws(line), sep = "\n")
    } else {
      groups <- c(groups, line)
    }
  }
  lapply(groups, function(g) {
    m <- regmatches(g, regexec("^(\\S+)\\s+(\\S+)\\s+(.*)$", g))[[1L]]
    if (length(m) != 4L) {
      stop(sprintf("rule %s: bad detector '%s'", id, g), call. = FALSE)
    }
    body <- sub("\\s+$", "", m[[4L]])
    neg <- req <- NA_character_
    if (grepl(" !! ", body, fixed = TRUE)) {
      parts <- strsplit(body, " !! ", fixed = TRUE)[[1L]]
      body <- parts[[1L]]
      neg <- paste(parts[-1L], collapse = " !! ")
    }
    if (grepl(" && ", body, fixed = TRUE)) {
      parts <- strsplit(body, " && ", fixed = TRUE)[[1L]]
      body <- parts[[1L]]
      req <- paste(parts[-1L], collapse = " && ")
    }
    if (!is.na(neg) && grepl(" && ", neg, fixed = TRUE)) {
      parts <- strsplit(neg, " && ", fixed = TRUE)[[1L]]
      neg <- parts[[1L]]
      req <- paste(parts[-1L], collapse = " && ")
    }
    kind <- m[[3L]]
    if (!kind %in% c("q", "re", "rc", "raw", "flow", "path", "absent", "xfile")) {
      stop(sprintf("rule %s: unknown detector kind '%s'", id, kind), call. = FALSE)
    }
    list(rule = id, langs = strsplit(m[[2L]], ",", fixed = TRUE)[[1L]],
         kind = kind, body = body, neg = neg, req = req)
  })
}

# All rules, read once per session: list(meta = data frame, detectors =
# list, sinks = data frame, sanitizers = data frame, kinds = named chr).
rc_rule_db <- function() {
  if (!is.null(rc_rule_cache$db)) {
    return(rc_rule_cache$db)
  }
  fields <- c("Bad", "Good", "Detect", "Sink")
  recs <- list()
  for (file in rc_rule_files()) {
    # Older R rejects comment lines in DCF; drop them before parsing.
    lines <- readLines(file, warn = FALSE, encoding = "UTF-8")
    con <- textConnection(lines[!startsWith(lines, "#")])
    d <- read.dcf(con, keep.white = fields)
    close(con)
    family <- sub("\\.dcf$", "", basename(file))
    for (i in seq_len(nrow(d))) {
      rec <- as.list(d[i, ])
      rec$Family <- family
      recs[[length(recs) + 1L]] <- rec
    }
  }
  get <- function(rec, f, default = NA_character_) {
    v <- rec[[f]]
    if (is.null(v) || is.na(v)) default else rc_dcf_text(v)
  }
  level_sev <- c(error = 8.0, warning = 5.0, note = 2.0)
  meta <- data.frame(
    id = vapply(recs, get, "", "Id"),
    slug = vapply(recs, get, "", "Slug"),
    title = vapply(recs, get, "", "Title"),
    level = vapply(recs, get, "", "Level"),
    cwe = vapply(recs, function(r) rc_split_list(get(r, "CWE"))[1L], ""),
    severity = vapply(recs, function(r) {
      s <- get(r, "Severity")
      if (is.na(s)) unname(level_sev[get(r, "Level")]) else as.numeric(s)
    }, 0),
    precision = vapply(recs, get, "", "Precision"),
    description = vapply(recs, get, "", "Description"),
    cwes = vapply(recs, function(r) paste(rc_split_list(get(r, "CWE")), collapse = ","), ""),
    languages = vapply(recs, get, "", "Languages"),
    engine = vapply(recs, get, "", "Engine", "detect"),
    profile = vapply(recs, get, "", "Profile", "security"),
    family = vapply(recs, get, "", "Family"),
    stringsAsFactors = FALSE
  )
  if (anyDuplicated(meta$id)) {
    stop("duplicate rule ids: ", toString(meta$id[duplicated(meta$id)]),
         call. = FALSE)
  }
  detectors <- list()
  sinks <- list()
  sanitizers <- list()
  kinds <- character()
  for (k in seq_along(recs)) {
    rec <- recs[[k]]
    id <- meta$id[[k]]
    detectors <- c(detectors, rc_parse_detectors(get(rec, "Detect"), id))
    kind <- get(rec, "Kind")
    if (!is.na(kind)) {
      kinds[[id]] <- kind
    }
    for (s in rc_split_lines(get(rec, "Sink"))) {
      sink_re <- "^(?:([^:]+)::)?([^:]+):([0-9A-Za-z_.,*]+)$"
      m <- regmatches(s, regexec(sink_re, s, perl = TRUE))[[1L]]
      if (length(m) != 4L) {
        stop(sprintf("rule %s: bad sink '%s'", id, s), call. = FALSE)
      }
      sinks[[length(sinks) + 1L]] <- data.frame(
        rule = id, name = m[[3L]], pkg = if (nzchar(m[[2L]])) m[[2L]] else NA_character_,
        args = m[[4L]], stringsAsFactors = FALSE
      )
    }
    for (s in rc_split_list(get(rec, "Sanitizer"))) {
      m <- regmatches(s, regexec("^(?:([^:]+)::)?(.+)$", s, perl = TRUE))[[1L]]
      sanitizers[[length(sanitizers) + 1L]] <- data.frame(
        name = m[[3L]], pkg = if (nzchar(m[[2L]])) m[[2L]] else NA_character_,
        kind = if (is.na(kind)) id else kind, stringsAsFactors = FALSE
      )
    }
  }
  bind <- function(x, empty) if (length(x)) do.call(rbind, x) else empty
  db <- list(
    meta = meta,
    records = recs,
    detectors = detectors,
    sinks = bind(sinks, data.frame(rule = character(), name = character(),
                                   pkg = character(), args = character(),
                                   stringsAsFactors = FALSE)),
    sanitizers = bind(sanitizers, data.frame(name = character(), pkg = character(),
                                             kind = character(),
                                             stringsAsFactors = FALSE)),
    kinds = kinds
  )
  rc_rule_cache$db <- db
  db
}

# ---------------------------------------------------------------------------
# Masking

# Blank byte ranges (0-based start, exclusive end) of a raw vector,
# keeping newlines so every offset and line number survives.
rc_blank <- function(bytes, start, end) {
  len <- pmax(end - start, 0L)
  if (!length(len) || !sum(len)) {
    return(bytes)
  }
  idx <- sequence(len, from = start + 1L)
  idx <- idx[bytes[idx] != as.raw(10L)]
  bytes[idx] <- as.raw(32L)
  bytes
}

rc_lexer_patterns <- list(
  c = c("(?s)/\\*.*?\\*/|//[^\n]*", "\"(?:\\\\.|[^\"\\\\\n])*\"|'(?:\\\\.|[^'\\\\\n])*'"),
  hash = c("(?m)(?<![\\w$\"'])#[^\n]*", "\"(?:\\\\.|[^\"\\\\\n])*\"|'(?:\\\\.|[^'\\\\\n])*'"),
  dash = c("--[^\n]*", "\"(?:[^\"\n])*\""),
  # Verilog: a quote after a width (4'h1) is a base specifier, not a string.
  verilog = c("(?s)/\\*.*?\\*/|//[^\n]*", "\"(?:\\\\.|[^\"\\\\\n])*\""),
  sql = c("(?s)/\\*.*?\\*/|--[^\n]*", "'(?:''|[^'])*'"),
  xml = c("(?s)<!--.*?-->", "\"[^\"]*\""),
  ini = c("(?m)^\\s*[;#!][^\n]*", "\"[^\"\n]*\""),
  none = c("(?!)", "(?!)")
)

# For a language without a grammar: comments and string contents found by
# a lexer pattern. Comments are matched first so a quote inside a comment
# does not open a string.
rc_lexer_mask <- function(text, style) {
  pats <- rc_lexer_patterns[[style]]
  both <- paste0("(", pats[[1L]], ")|(", pats[[2L]], ")")
  hits <- gregexpr(both, text, perl = TRUE, useBytes = TRUE)[[1L]]
  if (hits[[1L]] == -1L) {
    empty <- list(start = integer(), end = integer())
    return(list(comment = empty, string = empty))
  }
  starts <- attr(hits, "capture.start")
  lens <- attr(hits, "capture.length")
  is_comment <- lens[, 1L] > 0L
  start <- as.integer(hits) - 1L
  end <- start + attr(hits, "match.length")
  list(
    comment = list(start = start[is_comment], end = end[is_comment]),
    # keep the quote characters, blank the contents
    string = list(start = start[!is_comment] + 1L, end = end[!is_comment] - 1L)
  )
}

rc_ts_string_types <- paste0(
  "^(string_content|string_fragment|escape_sequence|raw_string_literal|",
  "string_literal|char_literal|character_literal|interpreted_string_literal|",
  "raw_string_content|heredoc_body|encapsed_string|string_value|",
  "template_string|text|attribute_value|quoted_attribute_value|",
  "double_quote_scalar|single_quote_scalar|string)$"
)

# ---------------------------------------------------------------------------
# Running rules over one file

rc_query_cache <- new.env(parent = emptyenv())

rc_query <- function(lang, source) {
  key <- paste(lang, source, sep = "\u0001")
  q <- rc_query_cache[[key]]
  if (is.null(q)) {
    q <- .Call(rc_ts_query_new, lang, source)
    rc_query_cache[[key]] <- q
  }
  q
}

#' Parse source text with a vendored tree-sitter grammar
#'
#' Returns the node table of the syntax tree. It is the structure the query
#' rules match against and is useful when writing a new rule.
#'
#' @param text Source text, one string or a character vector of lines.
#' @param lang A grammar name; \code{rcanary_languages()} lists them.
#' @return A data frame with one row per node, in pre-order: \code{id},
#'   \code{parent}, \code{line}, \code{col}, \code{end_line}, \code{end_col}, \code{start_byte},
#'   \code{end_byte}, \code{named}, \code{type} and \code{field}.
#' @examples
#' nodes <- rcanary_tree("os.system(cmd)", "python")
#' nodes[nodes$named, c("type", "field")]
#' @export
rcanary_tree <- function(text, lang) {
  stopifnot(is.character(text), is.character(lang), length(lang) == 1L)
  text <- enc2utf8(paste(text, collapse = "\n"))
  out <- .Call(rc_ts_run, lang, text, list(), TRUE)
  as.data.frame(out$nodes, stringsAsFactors = FALSE)
}

#' Languages rcanary reads
#'
#' @return A data frame with one row per language: \code{language}, \code{parser}
#'   (\code{"tree-sitter"} when a grammar is vendored, \code{"lexer"} when only the
#'   comment/string lexer and regular-expression rules apply) and
#'   \code{extensions}.
#' @examples
#' rcanary_languages()
#' @export
rcanary_languages <- function() {
  tab <- rc_lang_table()
  ext <- vapply(tab$key, function(k) {
    paste(sort(names(rc_lang_ext)[rc_lang_ext == k]), collapse = " ")
  }, "")
  data.frame(
    language = tab$key,
    parser = ifelse(is.na(tab$ts), "lexer", "tree-sitter"),
    extensions = unname(ext),
    stringsAsFactors = FALSE
  )
}

# Evaluate the predicates of one match. `caps` holds the match's captures.
rc_predicates_ok <- function(preds, caps) {
  if (!length(preds)) {
    return(TRUE)
  }
  ends <- which(preds == ";")
  begin <- 1L
  for (e in ends) {
    step <- preds[seq.int(begin, length.out = e - begin)]
    begin <- e + 1L
    op <- step[[1L]]
    args <- step[-1L]
    val <- function(a) {
      if (startsWith(a, "@")) caps$text[caps$capture == substring(a, 2L)] else a
    }
    first <- val(args[[1L]])
    if (!length(first)) {
      # a quantified capture that matched nothing satisfies no predicate
      if (op %in% c("not-match?", "not-eq?")) next else return(FALSE)
    }
    ok <- switch(op,
      "match?" = all(grepl(args[[2L]], first, perl = TRUE)),
      "not-match?" = !any(grepl(args[[2L]], first, perl = TRUE)),
      "eq?" = all(first == val(args[[2L]])),
      "not-eq?" = !any(first == val(args[[2L]])),
      "any-of?" = all(first %in% args[-1L]),
      "not-any-of?" = !any(first %in% args[-1L]),
      TRUE
    )
    if (!isTRUE(ok)) {
      return(FALSE)
    }
  }
  TRUE
}

rc_line_starts <- function(bytes) {
  c(0L, which(bytes == as.raw(10L)))
}

# 0-based byte offset -> 1-based line and column.
rc_offset_pos <- function(starts, off) {
  line <- findInterval(off, starts)
  list(line = line, col = off - starts[line] + 1L)
}

rc_file_ignores <- function(lines) {
  hit <- grepl("(#|//|/\\*|--|<!--|;)\\s*rcanary:\\s*ignore(?!-file)", lines, perl = TRUE)
  if (!any(hit)) {
    return(rc_no_ignores())
  }
  rules <- lapply(lines[hit], function(text) {
    rest <- sub("^.*?rcanary:\\s*ignore\\b\\s*", "", text)
    ids <- regmatches(rest, gregexpr("RC[0-9]+", rest))[[1L]]
    if (identical(ids, character(0))) character() else ids
  })
  standalone <- vapply(which(hit), function(i) {
    marker <- regexpr("(#|//|/\\*|--|<!--|;)\\s*rcanary:", lines[[i]], perl = TRUE)[[1L]]
    !nzchar(trimws(substr(lines[[i]], 1L, max(marker - 1L, 0L))))
  }, logical(1))
  data.frame(line = which(hit), rules = I(rules), standalone = standalone)
}

# Text of a file as the rules see it: R Markdown, Quarto and Sweave keep
# only their R chunks, at their original line numbers.
rc_file_text <- function(path) {
  lines <- readLines(path, warn = FALSE, encoding = "UTF-8")
  ext <- tolower(tools::file_ext(path))
  if (ext %in% c("rmd", "qmd")) {
    lines <- rc_extract_fenced(lines)
  } else if (ext == "rnw") {
    lines <- rc_extract_sweave(lines)
  }
  lines
}

rc_flow_assign <- paste0(
  "^\\s*(?:(?:export|final|static|const|let|var|val|auto|my|local|",
  "declare|readonly)\\s+)*",
  "(?:[A-Za-z_][\\w.:<>\\[\\],*&?]*\\s+)?[$@]?([A-Za-z_]\\w*)\\s*",
  "(?::=|<<-|<-|\\+=|\\.=|=(?!=|>))\\s*(.*)$"
)

rc_flow_destructure <- "^\\s*(?:const|let|var)\\s*\\{([^}]*)\\}\\s*=\\s*(.*)$"

rc_words_hit <- function(text, words) {
  if (!length(words)) {
    return(FALSE)
  }
  toks <- regmatches(text, gregexpr("[$@]?[A-Za-z_]\\w*", text, perl = TRUE))[[1L]]
  any(sub("^[$@]", "", toks) %in% words)
}

# Line-based intra-file taint: returns matches of the sink pattern on
# lines that carry a source or a variable derived from one.
rc_flow_hits <- function(lines, src, sink, san) {
  tainted <- character()
  for (pass in 1:2) {
    for (line in lines) {
      lhs <- character()
      rhs <- NULL
      m <- regmatches(line, regexec(rc_flow_destructure, line, perl = TRUE))[[1L]]
      if (length(m) == 3L) {
        lhs <- trimws(sub(":.*$", "", strsplit(m[[2L]], ",", fixed = TRUE)[[1L]]))
        rhs <- m[[3L]]
      } else {
        m <- regmatches(line, regexec(rc_flow_assign, line, perl = TRUE))[[1L]]
        if (length(m) == 3L) {
          lhs <- m[[2L]]
          rhs <- m[[3L]]
        }
      }
      if (is.null(rhs)) {
        next
      }
      dirty <- grepl(src, rhs, perl = TRUE) || rc_words_hit(rhs, tainted)
      if (dirty && !is.na(san) && grepl(san, rhs, perl = TRUE)) {
        dirty <- FALSE
      }
      if (dirty) {
        tainted <- union(tainted, lhs)
      }
    }
  }
  out <- list()
  for (i in seq_along(lines)) {
    hit <- regexpr(sink, lines[[i]], perl = TRUE)
    if (hit == -1L) {
      next
    }
    rest <- substring(lines[[i]], hit)
    dirty <- grepl(src, rest, perl = TRUE) || rc_words_hit(rest, tainted)
    if (dirty && !is.na(san) && grepl(san, rest, perl = TRUE)) {
      dirty <- FALSE
    }
    if (dirty) {
      out[[length(out) + 1L]] <- c(i, hit[[1L]])
    }
  }
  out
}

# Run every detector that applies to `lang` over one file.
rc_run_detectors <- function(path, rel, lang, dets, ctx) {
  lines <- rc_file_text(path)
  if (!length(lines)) {
    return(invisible(NULL))
  }
  text <- enc2utf8(paste(lines, collapse = "\n"))
  bytes <- charToRaw(text)
  if (any(bytes == as.raw(0L))) {
    return(invisible(NULL))
  }
  tab <- rc_lang_table()
  ts_lang <- tab$ts[tab$key == lang]
  qdets <- Filter(function(d) d$kind == "q", dets)
  if (!is.na(ts_lang)) {
    queries <- lapply(qdets, function(d) rc_query(ts_lang, d$body))
    bad <- vapply(queries, is.character, logical(1))
    if (any(bad)) {
      stop(sprintf("rule %s: %s", qdets[bad][[1L]]$rule, queries[bad][[1L]]),
           call. = FALSE)
    }
    run <- .Call(rc_ts_run, ts_lang, text, queries, TRUE)
    nodes <- run$nodes
    is_comment <- grepl("comment", nodes$type, fixed = TRUE)
    comments <- list(start = nodes$start_byte[is_comment], end = nodes$end_byte[is_comment])
    is_string <- nodes$named & grepl(rc_ts_string_types, nodes$type) & !is_comment
    strings <- list(start = nodes$start_byte[is_string] + 1L,
                    end = nodes$end_byte[is_string] - 1L)
    captures <- run$captures
  } else {
    style <- tab$comment[tab$key == lang]
    spans <- rc_lexer_mask(text, style)
    comments <- spans$comment
    strings <- spans$string
    captures <- list()
    qdets <- list()
  }
  masked_bytes <- rc_blank(bytes, comments$start, comments$end)
  masked <- rawToChar(masked_bytes)
  code <- NULL
  starts <- rc_line_starts(bytes)
  meta <- list(ignores = rc_file_ignores(lines),
               ignore_file = any(grepl("rcanary:\\s*ignore-file", lines)))
  if (meta$ignore_file) {
    return(invisible(NULL))
  }
  emit <- function(rule, line, col, end_line, end_col) {
    if (rc_is_ignored(meta$ignores, rule, line)) {
      return(invisible(NULL))
    }
    row <- ctx$rules[ctx$rules$id == rule, , drop = FALSE]
    snippet <- if (line <= length(lines)) trimws(lines[[line]]) else ""
    rc_record_finding(ctx, rule, rel, line, col, end_line, end_col,
                      if (nrow(row)) row$title else rule, snippet)
  }
  # File-level conditions read the same view of the file as the detector:
  # the raw text for `raw`, the comment-masked text otherwise.
  gate <- function(d) {
    subject <- if (d$kind == "raw") text else masked
    (is.na(d$neg) || !grepl(d$neg, subject, perl = TRUE)) &&
      (is.na(d$req) || grepl(d$req, subject, perl = TRUE))
  }

  for (k in seq_along(qdets)) {
    d <- qdets[[k]]
    cap <- captures[[k]]
    if (is.null(cap) || !length(cap$match) || !gate(d)) {
      next
    }
    preds <- attr(rc_query(ts_lang, d$body), "predicates")
    cap <- as.data.frame(cap, stringsAsFactors = FALSE)
    for (m in unique(cap$match)) {
      mc <- cap[cap$match == m, , drop = FALSE]
      if (!rc_predicates_ok(preds[[mc$pattern[[1L]]]], mc)) {
        next
      }
      h <- mc[mc$capture == "hit", , drop = FALSE]
      if (!nrow(h)) {
        h <- mc[1L, , drop = FALSE]
      }
      emit(d$rule, h$line[[1L]], h$col[[1L]], h$end_line[[1L]], h$end_col[[1L]])
    }
  }

  for (d in dets) {
    if (!d$kind %in% c("re", "rc", "raw", "flow") || !gate(d)) {
      next
    }
    subject <- switch(d$kind,
      raw = text,
      re = masked,
      {
        if (is.null(code)) {
          code <- rawToChar(rc_blank(masked_bytes, strings$start, strings$end))
        }
        code
      }
    )
    if (d$kind == "flow") {
      parts <- strsplit(d$body, " => ", fixed = TRUE)[[1L]]
      rest <- strsplit(parts[[2L]], " || ", fixed = TRUE)[[1L]]
      hits <- rc_flow_hits(strsplit(masked, "\n", fixed = TRUE)[[1L]],
                           parts[[1L]], rest[[1L]],
                           if (length(rest) > 1L) rest[[2L]] else NA_character_)
      for (h in hits) {
        emit(d$rule, h[[1L]], h[[2L]], h[[1L]], h[[2L]])
      }
      next
    }
    hits <- gregexpr(d$body, subject, perl = TRUE, useBytes = TRUE)[[1L]]
    if (hits[[1L]] == -1L) {
      next
    }
    off <- as.integer(hits) - 1L
    len <- attr(hits, "match.length")
    # a match that begins with blanks (a pattern led by \s*, over masked
    # comments) is placed at its first non-blank byte, the line a person and
    # an ignore comment would point at
    lead <- pmax(regexpr("\\S", regmatches(subject, list(hits))[[1L]],
                         perl = TRUE, useBytes = TRUE) - 1L, 0L)
    off <- off + lead
    len <- len - lead
    a <- rc_offset_pos(starts, off)
    b <- rc_offset_pos(starts, off + pmax(len - 1L, 0L))
    for (j in seq_along(off)) {
      emit(d$rule, a$line[[j]], a$col[[j]], b$line[[j]], b$col[[j]])
    }
  }
  invisible(NULL)
}

# Path rules see every relative path of the scan at once.
rc_run_path_rules <- function(rels, dets, ctx) {
  for (d in dets) {
    if (d$kind == "path") {
      for (rel in grep(d$body, rels, perl = TRUE, value = TRUE)) {
        rc_record_finding(ctx, d$rule, rel, 1L, 1L, 1L, 1L,
                          ctx$rules$title[ctx$rules$id == d$rule], "")
      }
    } else if (d$kind == "absent" && length(rels) &&
                 (is.na(d$req) || any(grepl(d$req, rels, perl = TRUE))) &&
                 !any(grepl(d$body, rels, perl = TRUE))) {
      rc_record_finding(ctx, d$rule, ".", 1L, 1L, 1L, 1L,
                        ctx$rules$title[ctx$rules$id == d$rule], "")
    }
  }
  invisible(NULL)
}

# Entry point from rcanary_scan(): run every detector rule.
rc_run_rules <- function(path, root, exclude_path, ctx, errors, quiet,
                         rules = NULL, quality = FALSE) {
  db <- rc_rule_db()
  dets <- db$detectors
  if (!is.null(rules)) {
    dets <- Filter(function(d) d$rule %in% rules, dets)
  } else if (!quality) {
    # Code-quality rules (Profile: quality) run when asked for by id or
    # with quality = TRUE; they would otherwise report on most code bases.
    off <- db$meta$id[db$meta$profile == "quality"]
    dets <- Filter(function(d) !d$rule %in% off, dets)
  }
  files <- rc_discover_all(path, exclude_path)
  rels <- vapply(files, rc_relative, "", root = root, USE.NAMES = FALSE)
  langs <- vapply(files, rc_lang_of, "", USE.NAMES = FALSE)
  scanned <- character()
  for (i in seq_along(files)) {
    lang <- langs[[i]]
    if (is.na(lang)) {
      next
    }
    mine <- Filter(function(d) {
      any(d$langs %in% c(lang, "*")) && !d$kind %in% c("path", "absent", "xfile")
    }, dets)
    if (!length(mine)) {
      next
    }
    res <- tryCatch(rc_run_detectors(files[[i]], rels[[i]], lang, mine, ctx),
                    error = function(e) e)
    if (inherits(res, "error")) {
      errors[[length(errors) + 1L]] <- data.frame(
        file = rels[[i]], message = conditionMessage(res), stringsAsFactors = FALSE
      )
    } else {
      scanned <- c(scanned, rels[[i]])
    }
  }
  rc_run_path_rules(rels, Filter(function(d) d$kind %in% c("path", "absent"), dets), ctx)
  rc_run_xfile(files, rels, langs, Filter(function(d) d$kind == "xfile", dets), ctx)
  list(errors = errors, files = scanned)
}
