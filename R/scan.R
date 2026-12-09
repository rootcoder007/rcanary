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
#' @param ignore Honour `# quarry: ignore` comments. Defaults to `TRUE`.
#' @param exclude_path Regular expression of paths to skip.
#' @param quiet Suppress progress messages.
#' @return A `quarry_result`: a list with `findings`, `files`, `errors` and
#'   `rules`. `as.data.frame()` returns the findings.
#' @examples
#' dir <- tempfile()
#' dir.create(dir)
#' writeLines("f <- function(x) system(x)", file.path(dir, "a.R"))
#' result <- quarry_scan(dir, quiet = TRUE)
#' result$findings$rule
#' @export
quarry_scan <- function(path = ".", include = NULL, exclude = NULL,
                        min_level = "note", ignore = TRUE,
                        exclude_path = NULL, quiet = TRUE) {
  stopifnot(
    is.character(path), length(path) >= 1L, !anyNA(path),
    is.null(include) || is.character(include),
    is.null(exclude) || is.character(exclude),
    is.logical(ignore), length(ignore) == 1L, !is.na(ignore),
    is.null(exclude_path) || (is.character(exclude_path) && length(exclude_path) == 1L),
    is.logical(quiet), length(quiet) == 1L, !is.na(quiet)
  )
  min_level <- match.arg(min_level, c("note", "warning", "error"))
  level_rank <- c(note = 1L, warning = 2L, error = 3L)

  files <- qy_discover(path, exclude_path)
  if (!quiet) {
    message("quarry: scanning ", length(files), " file(s)")
  }

  root <- qy_root(path)
  ctx <- qy_new_context()
  asts <- list()
  errors <- list()

  for (file in files) {
    rel <- qy_relative(file, root)
    parsed <- tryCatch(
      qy_read_ast(file, rel),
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
      ignores = if (ignore) qy_parse_ignores(parsed) else qy_no_ignores(),
      ignore_file = if (ignore) qy_ignore_file(parsed) else FALSE,
      package_code = isTRUE(attr(parsed, "package_code"))
    )
  }

  for (ast in asts) {
    qy_index_functions(ast, ctx)
  }
  for (ast in asts) {
    qy_analyse_top(ast, ctx)
  }
  for (name in names(ctx$functions)) {
    for (fn in ctx$functions[[name]]) {
      base <- list()
      for (formal in fn$formals) {
        base[[formal]] <- qy_no_taint()
      }
      qy_analyse_scope(fn$ast, fn$body, base, ctx, 0L)
    }
  }

  findings <- qy_bind_findings(ctx)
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
      files = names(asts),
      errors = errors,
      rules = rules,
      version = "0.1.0"
    ),
    class = "quarry_result"
  )
}

#' @export
print.quarry_result <- function(x, ...) {
  n <- nrow(x$findings)
  cat(sprintf(
    "quarry %s: %d finding%s in %d file%s\n",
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
  invisible(x)
}

#' @export
as.data.frame.quarry_result <- function(x, ...) {
  x$findings
}

qy_new_context <- function() {
  ctx <- new.env(parent = emptyenv())
  ctx$rules <- quarry_rules()
  ctx$sinks <- qy_sinks()
  ctx$sources <- qy_sources()
  ctx$sanitizers <- qy_sanitizers()
  ctx$propagators <- qy_propagators()
  ctx$functions <- list()
  ctx$findings <- list()
  ctx$seen <- new.env(parent = emptyenv())
  ctx$memo <- new.env(parent = emptyenv())
  ctx$stack <- character()
  ctx$meta <- list()
  ctx
}

qy_no_ignores <- function() {
  data.frame(line = integer(), rules = I(list()), standalone = logical())
}

qy_meta <- function(ctx, file) {
  meta <- ctx$meta[[file]]
  if (is.null(meta)) {
    list(ignores = qy_no_ignores(), ignore_file = FALSE, package_code = FALSE)
  } else {
    meta
  }
}

qy_package_code <- function(ctx, file) {
  isTRUE(qy_meta(ctx, file)$package_code)
}

# Top-level statements share one environment; each root is analysed in
# source order so a constant defined early reaches a call defined later.
qy_analyse_top <- function(ast, ctx) {
  env <- list()
  for (root in ast$roots) {
    env <- qy_analyse_scope(ast, root, env, ctx, 0L)$env
  }
  invisible(NULL)
}

qy_add_finding <- function(ast, ctx, rule, id, message, source = NA_integer_) {
  meta <- qy_meta(ctx, ast$file)
  line <- qy_line(ast, id)
  if (isTRUE(meta$ignore_file)) {
    return(invisible(NULL))
  }
  if (qy_is_ignored(meta$ignores, rule, line)) {
    return(invisible(NULL))
  }
  key <- paste(ast$file, line, qy_col(ast, id), rule, sep = "|")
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
    col = qy_col(ast, id),
    end_line = qy_end_line(ast, id),
    end_col = qy_end_col(ast, id),
    message = message,
    snippet = snippet,
    fingerprint = qy_hash(paste(rule, snippet, sep = "\u0001")),
    cwe = if (nrow(row)) row$cwe else NA_character_,
    title = if (nrow(row)) row$title else rule,
    source_line = if (is.na(source)) NA_integer_ else qy_line(ast, source)
  )
  invisible(NULL)
}

qy_bind_findings <- function(ctx) {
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

# `# quarry: ignore RQ1001,RQ1002` clears the rest of its own line when it
# trails code, and the next line when it stands alone.
qy_parse_ignores <- function(ast) {
  empty <- data.frame(line = integer(), rules = I(list()), standalone = logical())
  comments <- ast$comments
  if (!nrow(comments)) {
    return(empty)
  }
  hit <- grepl("#\\s*quarry:\\s*ignore(?!-file)\\b", comments$text, perl = TRUE)
  comments <- comments[hit, , drop = FALSE]
  if (!nrow(comments)) {
    return(empty)
  }
  rules <- lapply(comments$text, function(text) {
    rest <- sub("^.*?#\\s*quarry:\\s*ignore\\b\\s*", "", text)
    ids <- regmatches(rest, gregexpr("RQ[0-9]+", rest))[[1L]]
    if (identical(ids, character(0))) character() else ids
  })
  standalone <- vapply(seq_len(nrow(comments)), function(i) {
    prefix <- substr(ast$lines[[comments$line[[i]]]], 1, max(comments$col[[i]] - 1L, 0L))
    !nzchar(trimws(prefix))
  }, logical(1))
  data.frame(line = comments$line, rules = I(rules), standalone = standalone)
}

qy_ignore_file <- function(ast) {
  any(grepl("#\\s*quarry:\\s*ignore-file\\b", ast$comments$text, perl = TRUE))
}

qy_is_ignored <- function(ignores, rule, line) {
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
qy_hash <- function(text) {
  bytes <- as.integer(charToRaw(enc2utf8(text)))
  h <- 0
  for (byte in bytes) {
    h <- (h * 131 + byte) %% 2147483647
  }
  sprintf("%08x", as.integer(h))
}

qy_discover <- function(path, exclude_path = NULL) {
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
  out <- unique(normalizePath(out, mustWork = FALSE))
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

qy_root <- function(path) {
  first <- path[[1L]]
  if (dir.exists(first)) {
    normalizePath(first, mustWork = FALSE)
  } else {
    normalizePath(dirname(first), mustWork = FALSE)
  }
}

qy_relative <- function(path, root) {
  path <- normalizePath(path, mustWork = FALSE)
  rel <- sub(paste0("^", qy_escape(root), "/?"), "", path)
  chartr("\\", "/", rel)
}

qy_escape <- function(x) {
  gsub("([][{}()*+?.^$|\\\\])", "\\\\\\1", x)
}

qy_read_ast <- function(path, rel) {
  lines <- readLines(path, warn = FALSE, encoding = "UTF-8")
  ext <- tolower(tools::file_ext(path))
  if (ext %in% c("rmd", "qmd")) {
    lines <- qy_extract_fenced(lines)
  } else if (ext == "rnw") {
    lines <- qy_extract_sweave(lines)
  }
  ast <- quarry_parse(paste(lines, collapse = "\n"), file = rel)
  attr(ast, "package_code") <- grepl("(^|/)R/", rel)
  ast
}

# Copy fenced R chunks into their original line positions so every
# finding keeps the line number a reader sees in the document.
qy_extract_fenced <- function(lines) {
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

qy_extract_sweave <- function(lines) {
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
