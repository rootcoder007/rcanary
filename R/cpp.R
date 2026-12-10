# SPDX-License-Identifier: GPL-3.0-or-later

# C and C++ extractor. It is a lexer, not a compiler: comments and string
# contents are blanked, then call sites are matched and their argument lists
# balanced. That finds the libc and R-API defects that matter in Rcpp code
# without a compiler dependency. Ceiling: no types, no macros, no overload
# resolution; a call through a function pointer is invisible.

rc_c_suffixes <- c("c", "cc", "cpp", "cxx", "h", "hh", "hpp")

rc_c_mask <- function(text) {
  pattern <- paste0(
    "(?s)/\\*.*?\\*/|//[^\n]*|",
    "\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'"
  )
  hits <- gregexpr(pattern, text, perl = TRUE)
  spans <- regmatches(text, hits)[[1L]]
  if (!length(spans) || identical(spans, character(0))) {
    return(text)
  }
  blank <- gsub("[^\n]", " ", spans)
  regmatches(text, hits) <- list(blank)
  text
}

# Blank every match, keeping newlines so offsets still map to lines.
rc_c_blank <- function(text, pattern) {
  hits <- gregexpr(pattern, text, perl = TRUE)
  spans <- regmatches(text, hits)[[1L]]
  if (length(spans)) {
    regmatches(text, hits) <- list(gsub("[^\n]", " ", spans))
  }
  text
}

rc_c_calls <- function(masked) {
  pattern <- "([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*\\("
  hits <- gregexpr(pattern, masked, perl = TRUE)[[1L]]
  if (length(hits) == 1L && hits[[1L]] == -1L) {
    return(data.frame(
      name = character(), start = integer(), open = integer(),
      stringsAsFactors = FALSE
    ))
  }
  matched <- regmatches(masked, gregexpr(pattern, masked, perl = TRUE))[[1L]]
  name <- sub("[[:space:]]*\\($", "", matched)
  data.frame(
    name = name,
    start = as.integer(hits),
    open = as.integer(hits + nchar(matched) - 1L),
    stringsAsFactors = FALSE
  )
}

rc_c_newlines <- function(text) {
  which(strsplit(text, "", fixed = TRUE)[[1L]] == "\n")
}

rc_c_line_col <- function(newlines, offset) {
  line <- findInterval(offset, newlines) + 1L
  start <- if (line == 1L) 1L else newlines[[line - 1L]] + 1L
  c(line = line, col = offset - start + 1L)
}

rc_c_close <- function(masked, open) {
  chars <- strsplit(substr(masked, open, nchar(masked)), "", fixed = TRUE)[[1L]]
  depth <- 0L
  for (i in seq_along(chars)) {
    if (chars[[i]] == "(") {
      depth <- depth + 1L
    } else if (chars[[i]] == ")") {
      depth <- depth - 1L
      if (depth == 0L) {
        return(open + i - 1L)
      }
    }
  }
  NA_integer_
}

# First non-space character of an argument list, in original coordinates.
rc_c_first_arg <- function(original, open, close) {
  if (is.na(close) || close <= open + 1L) {
    return(NA_integer_)
  }
  args <- substr(original, open + 1L, close - 1L)
  hit <- regexpr("[^[:space:]]", args)
  if (hit[[1L]] == -1L) {
    return(NA_integer_)
  }
  open + hit[[1L]]
}

rc_c_rule <- function(name) {
  switch(name,
    gets = "RC3001",
    strcpy = "RC3002", strcat = "RC3002",
    sprintf = "RC3003",
    printf = "RC3004", fprintf = "RC3004", Rprintf = "RC3004",
    REprintf = "RC3004", Rvprintf = "RC3004", vprintf = "RC3004",
    vfprintf = "RC3004", dprintf = "RC3004", syslog = "RC3004",
    snprintf = "RC3004", vsnprintf = "RC3004", Rf_error = "RC3004",
    Rf_warning = "RC3004", error = "RC3004", warning = "RC3004",
    system = "RC3005", popen = "RC3005",
    mktemp = "RC3006", tmpnam = "RC3006",
    NULL
  )
}

rc_c_message <- function(rule, name) {
  switch(rule,
    RC3001 = "gets() has no bound and cannot be used safely",
    RC3002 = sprintf("%s() does not bound the destination", name),
    RC3003 = "sprintf() does not bound the destination",
    RC3004 = sprintf("%s() formats a non-literal string", name),
    RC3005 = sprintf("%s() runs a non-literal command", name),
    RC3006 = sprintf("%s() creates a predictable temporary name", name),
    sprintf("%s() is unsafe", name)
  )
}

# Rules that only fire when the format or command argument is not a string
# literal, and which argument that is for each function.
rc_c_needs_literal <- c("RC3004", "RC3005")
rc_c_format_arg <- c(
  fprintf = 2L, vfprintf = 2L, dprintf = 2L, syslog = 2L,
  snprintf = 3L, vsnprintf = 3L
)

# Start of the n-th top-level argument, in original coordinates.
rc_c_nth_arg <- function(masked, original, open, close, n) {
  if (n == 1L) {
    return(rc_c_first_arg(original, open, close))
  }
  if (is.na(close) || close <= open + 1L) {
    return(NA_integer_)
  }
  chars <- strsplit(substr(masked, open + 1L, close - 1L), "", fixed = TRUE)[[1L]]
  depth <- 0L
  seen <- 1L
  for (i in seq_along(chars)) {
    ch <- chars[[i]]
    if (ch %in% c("(", "[", "{")) {
      depth <- depth + 1L
    } else if (ch %in% c(")", "]", "}")) {
      depth <- depth - 1L
    } else if (ch == "," && depth == 0L) {
      seen <- seen + 1L
      if (seen == n) {
        return(rc_c_first_arg(original, open + i, close))
      }
    }
  }
  NA_integer_
}

rc_parse_c_ignores <- function(lines) {
  empty <- data.frame(line = integer(), rules = I(list()), standalone = logical())
  hit <- grepl("(//|/\\*)\\s*rcanary:\\s*ignore(?!-file)", lines, perl = TRUE)
  if (!any(hit)) {
    return(empty)
  }
  rules <- lapply(lines[hit], function(text) {
    rest <- sub("^.*?rcanary:\\s*ignore\\b\\s*", "", text)
    ids <- regmatches(rest, gregexpr("RC[0-9]+", rest))[[1L]]
    if (identical(ids, character(0))) character() else ids
  })
  standalone <- vapply(which(hit), function(i) {
    marker <- regexpr("(//|/\\*)", lines[[i]])[[1L]]
    prefix <- substr(lines[[i]], 1L, max(marker - 1L, 0L))
    !nzchar(trimws(prefix))
  }, logical(1))
  data.frame(line = which(hit), rules = I(rules), standalone = standalone)
}

rc_c_ignore_file <- function(lines) {
  any(grepl("(//|/\\*)\\s*rcanary:\\s*ignore-file", lines, perl = TRUE))
}

rc_analyse_c <- function(path, rel, ctx) {
  lines <- readLines(path, warn = FALSE, encoding = "UTF-8")
  if (!length(lines)) {
    return(invisible(NULL))
  }
  original <- paste(lines, collapse = "\n")
  masked <- rc_c_mask(original)
  # `#pragma warning(...)` and friends are not calls
  masked <- rc_c_blank(
    masked, "(?m)^[ \t]*#[ \t]*(?:pragma|error|warning|include)[^\n]*"
  )
  calls <- rc_c_calls(masked)
  # a bare error()/warning() is R's only in a file that uses R's headers
  if (!grepl("#\\s*include\\s*[<\"](?:R\\.h|Rinternals\\.h|R_ext/|Rcpp|cpp11|Rdefines)",
             original, perl = TRUE)) {
    calls <- calls[!calls$name %in% c("error", "warning"), , drop = FALSE]
  }
  if (!nrow(calls)) {
    return(invisible(NULL))
  }
  ignores <- rc_parse_c_ignores(lines)
  ignore_file <- rc_c_ignore_file(lines)
  newlines <- rc_c_newlines(original)

  for (i in seq_len(nrow(calls))) {
    call <- calls[i, , drop = FALSE]
    rule <- rc_c_rule(call$name)
    if (is.null(rule)) {
      next
    }
    # a method of some other object, not the libc or R function
    before <- substr(masked, max(call$start - 2L, 1L), call$start - 1L)
    if (grepl("(\\.|->)$", before)) {
      next
    }
    close <- rc_c_close(masked, call$open)
    # a constant string with no conversion writes a known number of bytes
    if (rule == "RC3003") {
      fmt <- rc_c_nth_arg(masked, original, call$open, close, 2L)
      if (!is.na(fmt) && !is.na(close) &&
            grepl("^\"[^\"%]*\"\\s*\\)$", substr(original, fmt, close),
                  perl = TRUE)) {
        next
      }
    }
    if (rule %in% rc_c_needs_literal) {
      pos <- rc_c_format_arg[call$name]
      arg <- rc_c_nth_arg(masked, original, call$open, close,
                          if (is.na(pos)) 1L else pos)
      # A literal, a translated literal (_("..."), N_("...")) or a
      # parameter declaration in a prototype is the safe case.
      head <- if (is.na(arg)) "" else substr(original, arg, arg + 40L)
      forwards <- call$name %in% c("vsnprintf", "vprintf", "vfprintf", "Rvprintf")
      macro <- grepl("^(__VA_ARGS__|[A-Z][A-Z0-9]*_[A-Z0-9_]*)\\s*[,)]", head)
      if (is.na(arg) || forwards || macro ||
            substr(head, 1L, 1L) %in% c("\"", "'") ||
            grepl(paste0("^(N?_|gettext|dgettext)\\s*\\(\\s*\"|",
                         "^(const|char|unsigned|signed|int|void|struct|",
                         "size_t|wchar_t)\\b"), head)) {
        next
      }
    }
    pos <- rc_c_line_col(newlines, call$start)
    if (ignore_file || rc_is_ignored(ignores, rule, pos[["line"]])) {
      next
    }
    end <- rc_c_line_col(newlines, call$start + nchar(call$name) - 1L)
    snippet <- if (pos[["line"]] <= length(lines)) trimws(lines[[pos[["line"]]]]) else ""
    rc_record_finding(
      ctx, rule, rel, pos[["line"]], pos[["col"]],
      end[["line"]], end[["col"]],
      rc_c_message(rule, call$name), snippet
    )
  }
  invisible(NULL)
}

rc_discover_c <- function(path, exclude_path = NULL) {
  out <- character()
  for (entry in path) {
    if (dir.exists(entry)) {
      found <- list.files(
        entry, recursive = TRUE, full.names = TRUE,
        pattern = paste0("\\.(", paste(rc_c_suffixes, collapse = "|"), ")$")
      )
      out <- c(out, found)
    } else if (file.exists(entry) && tolower(tools::file_ext(entry)) %in% rc_c_suffixes) {
      out <- c(out, entry)
    }
  }
  out <- unique(normalizePath(out, winslash = "/", mustWork = FALSE))
  keep <- !grepl(
    "(^|/)(\\.git|\\.Rcheck|renv|packrat|node_modules|revdep|build|dist|docs|man)(/|$)",
    out
  )
  out <- out[keep]
  # In a package, only compiled sources and Rcpp headers are in scope;
  # vendored third-party trees are not the maintainer's code.
  if (length(path) && dir.exists(path[[1L]]) &&
        file.exists(file.path(path[[1L]], "DESCRIPTION"))) {
    out <- out[grepl("(^|/)(src|inst/include)/", out)]
  }
  if (!is.null(exclude_path)) {
    out <- out[!grepl(exclude_path, out)]
  }
  sort(out)
}

# Exported Rcpp functions -------------------------------------------------
#
# For each `// [[Rcpp::export]]` function in a C++ file, the parameters
# that reach a command-execution call in its body. Inside the function a
# value is followed through assignments, declarations, `+=` and `<<` that
# name a tainted variable (flow-insensitive, one function deep). The R side
# (rc_check_dotcall) treats `.Call()` of the function's symbol as a sink at
# those argument positions, so a tainted R value passed through the
# generated wrapper is reported. Ceiling: no calls between C++ functions,
# no aliases through pointers or references taken later.

rc_cpp_cmd <- c("system", "popen", "execl", "execlp", "execle", "execv",
                "execvp", "execvpe")

rc_cpp_exports <- function(files) {
  rows <- list()
  for (f in grep("\\.(cc|cpp|cxx)$", files, ignore.case = TRUE, value = TRUE)) {
    original <- paste(readLines(f, warn = FALSE, encoding = "UTF-8"),
                      collapse = "\n")
    att <- gregexpr("//[[:space:]]*\\[\\[Rcpp::export[^]\n]*\\]\\]", original,
                    perl = TRUE)[[1L]]
    if (att[[1L]] == -1L) {
      next
    }
    masked <- rc_c_mask(original)
    newlines <- rc_c_newlines(original)
    for (k in seq_along(att)) {
      fn <- rc_cpp_function(masked, att[[k]] + attr(att, "match.length")[[k]])
      if (is.null(fn)) {
        next
      }
      calls <- rc_c_calls(fn$body)
      calls <- calls[calls$name %in% rc_cpp_cmd, , drop = FALSE]
      for (i in seq_along(fn$params)) {
        tainted <- rc_cpp_closure(fn$body, fn$params[[i]])
        for (j in seq_len(nrow(calls))) {
          close <- rc_c_close(fn$body, calls$open[[j]])
          argtext <- substr(fn$body, calls$open[[j]] + 1L,
                            if (is.na(close)) nchar(fn$body) else close - 1L)
          if (rc_cpp_mentions(argtext, tainted)) {
            line <- rc_c_line_col(newlines, fn$from + calls$start[[j]] - 1L)
            rows[[length(rows) + 1L]] <- data.frame(
              fn = fn$name, pos = i, sink = calls$name[[j]], file = f,
              line = line[["line"]], stringsAsFactors = FALSE
            )
            break
          }
        }
      }
    }
  }
  if (!length(rows)) {
    return(data.frame(fn = character(), pos = integer(), sink = character(),
                      file = character(), line = integer(),
                      stringsAsFactors = FALSE))
  }
  do.call(rbind, rows)
}

# The function declared after `from`: its name, parameter names and body
# (masked text, with the body's offset).
rc_cpp_function <- function(masked, from) {
  rest <- substr(masked, from, nchar(masked))
  m <- regexpr("([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*\\(", rest, perl = TRUE)
  if (m == -1L) {
    return(NULL)
  }
  name <- sub("[[:space:]]*\\($", "", regmatches(rest, m))
  open <- from - 1L + m + attr(m, "match.length") - 1L
  close <- rc_c_close(masked, open)
  if (is.na(close)) {
    return(NULL)
  }
  brace <- regexpr("{", substr(masked, close, nchar(masked)), fixed = TRUE)
  if (brace == -1L) {
    return(NULL)
  }
  b0 <- close + brace - 1L
  b1 <- rc_c_close_brace(masked, b0)
  if (is.na(b1)) {
    return(NULL)
  }
  list(name = name,
       params = rc_cpp_params(substr(masked, open + 1L, close - 1L)),
       body = substr(masked, b0, b1), from = b0)
}

rc_c_close_brace <- function(masked, open) {
  chars <- strsplit(substr(masked, open, nchar(masked)), "", fixed = TRUE)[[1L]]
  depth <- cumsum((chars == "{") - (chars == "}"))
  end <- which(depth == 0L)[1L]
  if (is.na(end)) NA_integer_ else open + end - 1L
}

# Parameter names of a C++ parameter list, in order; commas inside
# template arguments or defaults do not split.
rc_cpp_params <- function(text) {
  chars <- strsplit(text, "", fixed = TRUE)[[1L]]
  if (!length(chars) || !nzchar(trimws(text)) || trimws(text) == "void") {
    return(character())
  }
  depth <- cumsum(chars %in% c("(", "<", "{", "[") -
                    chars %in% c(")", ">", "}", "]"))
  cut <- which(chars == "," & depth == 0L)
  parts <- substring(text, c(1L, cut + 1L), c(cut - 1L, nchar(text)))
  parts <- sub("=.*$", "", parts)
  m <- regmatches(parts, regexpr("[A-Za-z_][A-Za-z0-9_]*[[:space:]]*$", parts))
  trimws(m)
}

rc_cpp_mentions <- function(text, names) {
  length(names) > 0L &&
    grepl(paste0("\\b(", paste(names, collapse = "|"), ")\\b"), text,
          perl = TRUE)
}

# Every variable of `body` that a value of `param` reaches.
rc_cpp_closure <- function(body, param) {
  stmts <- strsplit(body, "[;{}]")[[1L]]
  tainted <- param
  repeat {
    n <- length(tainted)
    for (s in stmts) {
      lhs <- NULL
      if (grepl("<<", s, fixed = TRUE)) {
        parts <- strsplit(s, "<<", fixed = TRUE)[[1L]]
        rhs <- paste(parts[-1L], collapse = " ")
        lhs <- parts[[1L]]
      } else {
        m <- regexpr("[^=!<>+*/%&|^-]?=[^=]", s, perl = TRUE)
        if (m == -1L) {
          next
        }
        lhs <- substr(s, 1L, m)
        rhs <- substr(s, m + 1L, nchar(s))
      }
      lhs <- sub("[-+*/%&|^]$", "", trimws(lhs))
      var <- regmatches(lhs, regexpr("[A-Za-z_][A-Za-z0-9_]*[[:space:]]*$", lhs))
      if (length(var) && rc_cpp_mentions(rhs, tainted)) {
        tainted <- union(tainted, trimws(var))
      }
    }
    if (length(tainted) == n) {
      return(tainted)
    }
  }
}

# `.Call(sym, ...)` where `sym` is an exported C++ function whose
# parameters reach a command: each such argument is a sink.
rc_check_dotcall <- function(ast, id, args, env, ctx, depth) {
  ex <- ctx$cpp_exports
  if (is.null(ex) || !nrow(ex) || !length(args)) {
    return(invisible(NULL))
  }
  sym <- rc_leaf_text(ast, args[[1L]]$id)
  if (is.na(sym)) {
    return(invisible(NULL))
  }
  hits <- ex[startsWith(sym, "_") & endsWith(sym, paste0("_", ex$fn)), ,
             drop = FALSE]
  kind <- unname(rc_rule_kind()["RC1001"])
  for (i in seq_len(nrow(hits))) {
    p <- hits$pos[[i]] + 1L
    if (p > length(args)) {
      next
    }
    taint <- rc_eval(ast, args[[p]]$id, env, ctx, depth + 1L)
    if (rc_is_tainted(taint, kind)) {
      rc_add_finding(
        ast, ctx, "RC1001", id,
        sprintf("%s reaches %s() in the C++ function %s (%s:%d)",
                rc_rule_label("RC1001"), hits$sink[[i]], hits$fn[[i]],
                basename(hits$file[[i]]), hits$line[[i]]),
        source = if (length(taint$ids)) taint$ids[[1L]] else NA_integer_
      )
    }
  }
  invisible(NULL)
}

# The text of a node that is a single symbol or string, without backticks
# or quotes.
rc_leaf_text <- function(ast, id) {
  repeat {
    kids <- rc_kids(ast, id)
    if (length(kids) != 1L) {
      break
    }
    id <- kids[[1L]]
  }
  if (length(rc_kids(ast, id))) {
    return(NA_character_)
  }
  txt <- rc_txt(ast, id)
  if (is.na(txt)) NA_character_ else gsub("^[`\"']|[`\"']$", "", txt)
}
