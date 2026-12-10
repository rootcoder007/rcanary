# SPDX-License-Identifier: LicenseRef-Proprietary

#' Scan R code for security and package-hygiene findings
#'
#' Parses every R, R Markdown, Quarto and Sweave file under `path`,
#' propagates taint from untrusted inputs to dangerous sinks, and returns
#' findings ordered by file and line.
#'
#' @param path A file or directory. Directories are searched recursively.
#' @param include Character vector of rule ids to keep. `NULL` keeps all.
#' @param exclude Character vector of rule ids to drop.
#' @param min_level Lowest level to report: `"note"`, `"warning"` or
#'   `"error"`.
#' @param ignore Honour `# rcanary: ignore` comments. Defaults to `TRUE`.
#' @param exclude_path Regular expression of paths to skip.
#' @param quiet Suppress progress messages.
#' @param quality Also run the code-quality rules (\code{profile == "quality"} in
#'   \code{\link{rcanary_rules}}): complexity, style, documentation and design checks
#'   that report on most code bases. Rules named in \code{include} always run.
#' @return A `rcanary_result`: a list with `findings`, `files`, `errors`,
#'   \code{rules} and \code{checklist}. \code{checklist} lists the weaknesses no static
#'   check can decide; they need confirmation by a person and are never
#'   reported as passed. `as.data.frame()` returns the findings.
#' @examples
#' dir <- tempfile()
#' dir.create(dir)
#' writeLines("f <- function(x) system(x)", file.path(dir, "a.R"))
#' result <- rcanary_scan(dir, quiet = TRUE)
#' result$findings$rule
#' @export
rcanary_scan <- function(path = ".", include = NULL, exclude = NULL,
                         min_level = "note", ignore = TRUE,
                         exclude_path = NULL, quiet = TRUE, quality = FALSE) {
  stopifnot(
    is.character(path), length(path) >= 1L, !anyNA(path),
    is.null(include) || is.character(include),
    is.null(exclude) || is.character(exclude),
    is.logical(ignore), length(ignore) == 1L, !is.na(ignore),
    is.null(exclude_path) || (is.character(exclude_path) && length(exclude_path) == 1L),
    is.logical(quiet), length(quiet) == 1L, !is.na(quiet),
    is.logical(quality), length(quality) == 1L, !is.na(quality)
  )
  min_level <- match.arg(min_level, c("note", "warning", "error"))
  level_rank <- c(note = 1L, warning = 2L, error = 3L)

  root <- rc_root(path)
  files <- rc_discover(path, exclude_path)
  c_files <- rc_discover_c(path, exclude_path)
  if (!quiet) {
    message("rcanary: scanning ", length(files) + length(c_files), " file(s)")
  }

  ctx <- rc_new_context()
  ctx$cpp_exports <- rc_cpp_exports(c_files)
  asts <- list()
  errors <- list()

  for (file in files) {
    rel <- rc_relative(file, root)
    parsed <- tryCatch(
      rc_read_ast(file, rel),
      error = function(e) e
    )
    if (inherits(parsed, "error")) {
      errors[[length(errors) + 1L]] <- data.frame(
        file = rel, message = conditionMessage(parsed), stringsAsFactors = FALSE
      )
      next
    }
    if (is.null(parsed)) {
      next
    }
    asts[[rel]] <- parsed
    ctx$meta[[rel]] <- list(
      ignores = if (ignore) rc_parse_ignores(parsed) else rc_no_ignores(),
      ignore_file = if (ignore) rc_ignore_file(parsed) else FALSE,
      package_code = isTRUE(attr(parsed, "package_code"))
    )
  }

  for (ast in asts) {
    rc_index_functions(ast, ctx)
  }
  for (ast in asts) {
    rc_analyse_top(ast, ctx)
  }
  for (name in names(ctx$functions)) {
    for (fn in ctx$functions[[name]]) {
      base <- list()
      for (formal in fn$formals) {
        base[[formal]] <- rc_no_taint()
      }
      rc_analyse_scope(fn$ast, fn$body, base, ctx, 0L)
    }
  }

  c_rels <- character()
  for (file in c_files) {
    rel <- rc_relative(file, root)
    analysed <- tryCatch(
      rc_analyse_c(file, rel, ctx),
      error = function(e) e
    )
    if (inherits(analysed, "error")) {
      errors[[length(errors) + 1L]] <- data.frame(
        file = rel, message = conditionMessage(analysed), stringsAsFactors = FALSE
      )
      next
    }
    c_rels <- c(c_rels, rel)
  }

  ran <- rc_run_rules(path, root, exclude_path, ctx, errors, quiet,
                      rules = include, quality = quality)
  errors <- ran$errors

  findings <- rc_bind_findings(ctx)
  if (!is.null(include)) {
    findings <- findings[findings$rule %in% include, , drop = FALSE]
  }
  if (!is.null(exclude)) {
    findings <- findings[!findings$rule %in% exclude, , drop = FALSE]
  }
  findings <- findings[level_rank[findings$level] >= level_rank[[min_level]], ,
                       drop = FALSE]
  findings <- findings[order(findings$file, findings$line, findings$col,
                             findings$rule), , drop = FALSE]
  rownames(findings) <- NULL

  rules <- ctx$rules[ctx$rules$id %in% unique(findings$rule), , drop = FALSE]
  errors <- if (length(errors)) {
    do.call(rbind, errors)
  } else {
    data.frame(file = character(), message = character(), stringsAsFactors = FALSE)
  }
  structure(
    list(
      findings = findings,
      files = unique(c(names(asts), c_rels, ran$files)),
      errors = errors,
      rules = rules,
      checklist = rc_checklist(),
      version = rc_version()
    ),
    class = "rcanary_result"
  )
}

#' @export
print.rcanary_result <- function(x, ...) {
  n <- nrow(x$findings)
  cat(sprintf(
    "rcanary %s: %d finding%s in %d file%s\n",
    x$version, n, if (n == 1L) "" else "s",
    length(x$files), if (length(x$files) == 1L) "" else "s"
  ))
  if (n) {
    print(x$findings[, c("level", "rule", "file", "line", "message")],
          row.names = FALSE)
  }
  if (nrow(x$errors)) {
    cat(sprintf("%d file(s) could not be parsed\n", nrow(x$errors)))
  }
  if (length(x$checklist) && nrow(x$checklist)) {
    cat(sprintf("%d weakness(es) need confirmation (not checked by code): %s\n",
                nrow(x$checklist), toString(x$checklist$cwe)))
  }
  invisible(x)
}

#' @export
as.data.frame.rcanary_result <- function(x, ...) {
  x$findings
}

rc_new_context <- function() {
  ctx <- new.env(parent = emptyenv())
  ctx$rules <- rcanary_rules()
  ctx$sinks <- rc_sinks()
  # each call is checked against the sinks of its own name only
  ctx$sink_rows <- split(seq_len(nrow(ctx$sinks)), ctx$sinks$name)
  ctx$sources <- rc_sources()
  ctx$sanitizers <- rc_sanitizers()
  ctx$propagators <- rc_propagators()
  ctx$functions <- list()
  ctx$findings <- list()
  ctx$seen <- new.env(parent = emptyenv())
  ctx$memo <- new.env(parent = emptyenv())
  ctx$stack <- character()
  ctx$meta <- list()
  ctx
}

rc_no_ignores <- function() {
  data.frame(line = integer(), rules = I(list()), standalone = logical())
}

rc_meta <- function(ctx, file) {
  meta <- ctx$meta[[file]]
  if (is.null(meta)) {
    list(ignores = rc_no_ignores(), ignore_file = FALSE, package_code = FALSE)
  } else {
    meta
  }
}

rc_package_code <- function(ctx, file) {
  isTRUE(rc_meta(ctx, file)$package_code)
}

# Top-level statements share one environment; each root is analysed in
# source order so a constant defined early reaches a call defined later.
rc_analyse_top <- function(ast, ctx) {
  env <- list()
  for (root in ast$roots) {
    env <- rc_analyse_scope(ast, root, env, ctx, 0L)$out
  }
  invisible(NULL)
}

rc_add_finding <- function(ast, ctx, rule, id, message, source = NA_integer_) {
  meta <- rc_meta(ctx, ast$file)
  line <- rc_line(ast, id)
  if (isTRUE(meta$ignore_file)) {
    return(invisible(NULL))
  }
  if (rc_is_ignored(meta$ignores, rule, line)) {
    return(invisible(NULL))
  }
  key <- paste(ast$file, line, rc_col(ast, id), rule, sep = "|")
  if (exists(key, envir = ctx$seen, inherits = FALSE)) {
    return(invisible(NULL))
  }
  assign(key, TRUE, envir = ctx$seen)

  row <- ctx$rules[ctx$rules$id == rule, , drop = FALSE]
  snippet <- ""
  if (length(ast$lines) >= line && line >= 1L) {
    snippet <- trimws(ast$lines[[line]])
  }
  ctx$findings[[length(ctx$findings) + 1L]] <- list(
    rule = rule,
    level = if (nrow(row)) row$level else "warning",
    file = ast$file,
    line = line,
    col = rc_col(ast, id),
    end_line = rc_end_line(ast, id),
    end_col = rc_end_col(ast, id),
    message = message,
    snippet = snippet,
    fingerprint = rc_hash(paste(rule, snippet, sep = "\u0001")),
    cwe = if (nrow(row)) row$cwe else NA_character_,
    title = if (nrow(row)) row$title else rule,
    source_line = if (is.na(source)) NA_integer_ else rc_line(ast, source)
  )
  invisible(NULL)
}

# Findings that do not come from an R AST (the C/C++ extractor) share the
# same shape and dedupe key.
rc_record_finding <- function(ctx, rule, file, line, col, end_line, end_col,
                              message, snippet) {
  key <- paste(file, line, col, rule, sep = "|")
  if (exists(key, envir = ctx$seen, inherits = FALSE)) {
    return(invisible(NULL))
  }
  assign(key, TRUE, envir = ctx$seen)
  row <- ctx$rules[ctx$rules$id == rule, , drop = FALSE]
  ctx$findings[[length(ctx$findings) + 1L]] <- list(
    rule = rule,
    level = if (nrow(row)) row$level else "warning",
    file = file,
    line = line,
    col = col,
    end_line = end_line,
    end_col = end_col,
    message = message,
    snippet = snippet,
    fingerprint = rc_hash(paste(rule, snippet, sep = "\u0001")),
    cwe = if (nrow(row)) row$cwe else NA_character_,
    title = if (nrow(row)) row$title else rule,
    source_line = NA_integer_
  )
  invisible(NULL)
}

rc_bind_findings <- function(ctx) {
  if (!length(ctx$findings)) {
    return(data.frame(
      rule = character(), level = character(), file = character(),
      line = integer(), col = integer(), end_line = integer(),
      end_col = integer(), message = character(), snippet = character(),
      fingerprint = character(), cwe = character(), title = character(),
      source_line = integer(), stringsAsFactors = FALSE
    ))
  }
  out <- do.call(rbind, lapply(ctx$findings, as.data.frame, stringsAsFactors = FALSE))
  rownames(out) <- NULL
  out
}

# `# rcanary: ignore RC1001,RC1002` clears the rest of its own line when it
# trails code, and the next line when it stands alone.
rc_parse_ignores <- function(ast) {
  empty <- data.frame(line = integer(), rules = I(list()), standalone = logical())
  comments <- ast$comments
  if (!nrow(comments)) {
    return(empty)
  }
  hit <- grepl("#\\s*rcanary:\\s*ignore(?!-file)\\b", comments$text, perl = TRUE)
  comments <- comments[hit, , drop = FALSE]
  if (!nrow(comments)) {
    return(empty)
  }
  rules <- lapply(comments$text, function(text) {
    rest <- sub("^.*?#\\s*rcanary:\\s*ignore\\b\\s*", "", text)
    ids <- regmatches(rest, gregexpr("RC[0-9]+", rest))[[1L]]
    if (identical(ids, character(0))) character() else ids
  })
  standalone <- vapply(seq_len(nrow(comments)), function(i) {
    prefix <- substr(ast$lines[[comments$line[[i]]]], 1, max(comments$col[[i]] - 1L, 0L))
    !nzchar(trimws(prefix))
  }, logical(1))
  data.frame(line = comments$line, rules = I(rules), standalone = standalone)
}

rc_ignore_file <- function(ast) {
  any(grepl("#\\s*rcanary:\\s*ignore-file\\b", ast$comments$text, perl = TRUE))
}

rc_is_ignored <- function(ignores, rule, line) {
  if (!nrow(ignores)) {
    return(FALSE)
  }
  near <- ignores[ignores$line %in% c(line, line - 1L), , drop = FALSE]
  if (!nrow(near)) {
    return(FALSE)
  }
  applies <- (near$standalone & near$line == line - 1L) |
    (!near$standalone & near$line == line)
  near <- near[applies, , drop = FALSE]
  if (!nrow(near)) {
    return(FALSE)
  }
  any(vapply(near$rules, function(ids) {
    !length(ids) || rule %in% ids
  }, logical(1)))
}

# A 31-bit rolling hash over the rule and the line. Stable across
# platforms and changes when the line changes, which is all SARIF needs.
rc_hash <- function(text) {
  bytes <- as.integer(charToRaw(enc2utf8(text)))
  h <- 0
  for (byte in bytes) {
    h <- (h * 131 + byte) %% 2147483647
  }
  sprintf("%08x", as.integer(h))
}

rc_discover <- function(path, exclude_path = NULL) {
  out <- character()
  for (entry in path) {
    if (dir.exists(entry)) {
      found <- list.files(
        entry, recursive = TRUE, full.names = TRUE,
        pattern = "\\.(R|r|Rmd|rmd|qmd|Qmd|Rnw|rnw)$"
      )
      out <- c(out, found)
    } else if (file.exists(entry)) {
      out <- c(out, entry)
    }
  }
  out <- unique(normalizePath(out, winslash = "/", mustWork = FALSE))
  keep <- !grepl(
    "(^|/)(\\.git|\\.Rcheck|renv|packrat|node_modules|revdep|docs|man|build|dist)(/|$)",
    out
  )
  out <- out[keep]
  if (!is.null(exclude_path)) {
    out <- out[!grepl(exclude_path, out)]
  }
  sort(out)
}

rc_root <- function(path) {
  # the deepest folder holding every path given, so each file is reported
  # relative to one place (`scan R tests` gives R/x.R and tests/y.R)
  dirs <- ifelse(dir.exists(path), path, dirname(path))
  dirs <- normalizePath(dirs, winslash = "/", mustWork = FALSE)
  parts <- strsplit(dirs, "/", fixed = TRUE)
  n <- min(lengths(parts))
  same <- vapply(seq_len(n), function(i) {
    length(unique(vapply(parts, `[[`, "", i))) == 1L
  }, logical(1L))
  keep <- if (all(same)) n else which(!same)[[1L]] - 1L
  root <- paste(parts[[1L]][seq_len(keep)], collapse = "/")
  if (nzchar(root)) root else "/"
}

rc_relative <- function(path, root) {
  path <- normalizePath(path, winslash = "/", mustWork = FALSE)
  root <- normalizePath(root, winslash = "/", mustWork = FALSE)
  prefix <- paste0(root, "/")
  hit <- startsWith(path, prefix)
  if (.Platform$OS.type == "windows") {
    hit <- startsWith(tolower(path), tolower(prefix))
  }
  if (hit) substring(path, nchar(prefix) + 1L) else path
}

rc_read_ast <- function(path, rel) {
  lines <- readLines(path, warn = FALSE, encoding = "UTF-8")
  ext <- tolower(tools::file_ext(path))
  if (ext %in% c("rmd", "qmd")) {
    lines <- rc_extract_fenced(lines)
  } else if (ext == "rnw") {
    lines <- rc_extract_sweave(lines)
  }
  ast <- rcanary_parse(paste(lines, collapse = "\n"), file = rel)
  attr(ast, "package_code") <- grepl("(^|/)R/", rel)
  ast
}

# Copy fenced R chunks into their original line positions so every
# finding keeps the line number a reader sees in the document.
rc_extract_fenced <- function(lines) {
  out <- rep("", length(lines))
  starts <- grep("^\\s*```+\\s*\\{[rR]", lines)
  for (start in starts) {
    fence <- regmatches(lines[[start]], regexpr("`+", lines[[start]]))
    rest <- seq.int(start + 1L, length(lines))
    if (!length(rest)) {
      next
    }
    close <- rest[grepl(paste0("^\\s*", fence, "\\s*$"), lines[rest])]
    if (!length(close)) {
      next
    }
    end <- close[[1L]]
    if (end > start + 1L) {
      out[seq.int(start + 1L, end - 1L)] <- lines[seq.int(start + 1L, end - 1L)]
    }
  }
  out
}

rc_extract_sweave <- function(lines) {
  out <- rep("", length(lines))
  starts <- grep("^\\s*<<.*>>=\\s*$", lines)
  for (start in starts) {
    rest <- seq.int(start + 1L, length(lines))
    if (!length(rest)) {
      next
    }
    close <- rest[grepl("^\\s*@\\s*$", lines[rest])]
    if (!length(close)) {
      next
    }
    end <- close[[1L]]
    if (end > start + 1L) {
      out[seq.int(start + 1L, end - 1L)] <- lines[seq.int(start + 1L, end - 1L)]
    }
  }
  out
}

# The package version, read from the installed DESCRIPTION, so the CLI and
# the reports never carry a number typed in by hand.
rc_version <- function() {
  as.character(utils::packageVersion("rcanary"))
}
