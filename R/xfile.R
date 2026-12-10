# SPDX-License-Identifier: LicenseRef-Proprietary

# Whole-repository checks: the detector kind `xfile NAME` runs one of the
# functions below over every scanned file at once. Each returns a data
# frame of findings (file, line). They are deliberately simple: name-based
# graphs and set differences, no type resolution.

rc_x_empty <- function() {
  data.frame(file = character(), line = integer(), stringsAsFactors = FALSE)
}

rc_x_hits <- function(file, line) {
  if (!length(file)) {
    return(rc_x_empty())
  }
  data.frame(file = file, line = as.integer(line), stringsAsFactors = FALSE)
}

# Every match of `pattern` in each file: file, line and the first capture.
rc_x_grep <- function(texts, pattern, which = NULL) {
  out <- list()
  for (rel in names(texts)) {
    if (!is.null(which) && !rel %in% which) {
      next
    }
    lines <- texts[[rel]]
    m <- regmatches(lines, regexec(pattern, lines, perl = TRUE))
    for (i in seq_along(m)) {
      if (length(m[[i]])) {
        caps <- m[[i]][-1L]
        caps <- caps[nzchar(caps)]
        out[[length(out) + 1L]] <- data.frame(
          file = rel, line = i, value = if (length(caps)) caps[[1L]] else m[[i]][[1L]],
          stringsAsFactors = FALSE
        )
      }
    }
  }
  if (length(out)) do.call(rbind, out) else
    data.frame(file = character(), line = integer(), value = character(),
               stringsAsFactors = FALSE)
}

rc_x_docs <- function(rels) {
  docs_re <- paste0(
    "(^|/)(README[^/]*|NEWS[^/]*|[^/]+\\.(md|Rmd|qmd|Rd|rst|txt))$",
    "|(^|/)(man|vignettes|docs)/"
  )
  grep(docs_re, rels, ignore.case = TRUE, value = TRUE)
}

rc_x_code <- function(rels, langs) {
  rels[!is.na(langs) & langs %in% c("r", "python", "c", "cpp", "javascript",
                                    "typescript", "java", "go", "bash", "php",
                                    "ruby", "rust", "csharp")]
}

rc_x_namespace_exports <- function(texts) {
  ns <- names(texts)[basename(names(texts)) == "NAMESPACE"]
  if (!length(ns)) {
    return(rc_x_grep(list(), "x"))
  }
  rc_x_grep(texts[ns], "^\\s*export\\(\\s*([A-Za-z.][\\w.]*)\\s*\\)")
}

# Optional layer map: a file `.rcanary-layers` in the scanned tree with
# lines `name: regex` (matched against relative paths). The layer called
# `data` is the data-access layer. Without the file, directory names are
# used: ui, view(s), controller(s), service(s), db, data, dao, model(s), api.
rc_x_layers <- function(texts) {
  f <- names(texts)[basename(names(texts)) == ".rcanary-layers"]
  if (!length(f)) {
    return(NULL)
  }
  lines <- grep("^\\s*[A-Za-z_]\\w*\\s*:", texts[[f[[1L]]]], value = TRUE)
  stats::setNames(trimws(sub("^[^:]*:", "", lines)), trimws(sub(":.*$", "", lines)))
}

rc_x_layer_of <- function(rels, layers) {
  if (is.null(layers)) {
    top <- sub("/.*$", "", sub("^R/", "", rels))
    known <- c("ui", "view", "views", "controller", "controllers", "service",
               "services", "db", "data", "dao", "model", "models", "api")
    nested <- grepl("/", sub("^R/", "", rels), fixed = TRUE)
    return(ifelse(top %in% known & nested, top, NA_character_))
  }
  vapply(rels, function(r) {
    hit <- names(layers)[vapply(layers, grepl, logical(1), x = r, perl = TRUE)]
    if (length(hit)) hit[[1L]] else NA_character_
  }, "", USE.NAMES = FALSE)
}

rc_xfile_checks <- list(
  "undocumented-env-var" = function(texts, rels, langs) {
    code <- rc_x_code(rels, langs)
    vars <- rc_x_grep(texts, paste0(
      "(?:Sys\\.getenv\\(\\s*[\"']|",
      "os\\.(?:environ\\[\\s*|getenv\\(\\s*|environ\\.get\\(\\s*)[\"']|",
      "\\bgetenv\\(\\s*\"|process\\.env\\.)([A-Z][A-Z0-9_]{2,})"
    ), code)
    standard <- paste0(
      "^(HOME|PATH|USER|TMPDIR|TEMP|TMP|LANG|TZ|CI|NOT_CRAN|R_[A-Z_]+|",
      "GITHUB_[A-Z_]+|SHELL|PWD|LC_[A-Z]+)$"
    )
    vars <- vars[!grepl(standard, vars$value), , drop = FALSE]
    docs <- paste(unlist(texts[rc_x_docs(rels)]), collapse = "\n")
    documented <- vapply(vars$value, grepl, logical(1), x = docs, fixed = TRUE)
    vars <- vars[!documented, , drop = FALSE]
    vars <- vars[!duplicated(vars$value), , drop = FALSE]
    rc_x_hits(vars$file, vars$line)
  },

  "include-cycle" = function(texts, rels, langs) {
    g <- rc_x_graph(texts, rels, langs)
    if (!nrow(g)) {
      return(rc_x_empty())
    }
    adj <- split(g$to, g$from)
    hits <- character()
    for (start in names(adj)) {
      seen <- character()
      stack <- adj[[start]]
      while (length(stack)) {
        node <- stack[[1L]]
        stack <- stack[-1L]
        if (identical(node, start)) {
          hits <- c(hits, start)
          break
        }
        if (node %in% seen) next
        seen <- c(seen, node)
        stack <- c(stack, adj[[node]])
      }
    }
    e <- g[g$from %in% hits & g$to %in% hits, , drop = FALSE]
    e <- e[!duplicated(e$from), , drop = FALSE]
    rc_x_hits(e$from, e$line)
  },

  "layer-depth" = function(texts, rels, langs) {
    g <- rc_x_graph(texts, rels, langs)
    if (!nrow(g)) {
      return(rc_x_empty())
    }
    adj <- split(g$to, g$from)
    memo <- new.env(parent = emptyenv())
    depth <- function(n, path = character()) {
      if (n %in% path) return(0L)
      if (!is.null(memo[[n]])) return(memo[[n]])
      d <- 1L + max(c(0L, vapply(adj[[n]], depth, 0L, path = c(path, n))))
      memo[[n]] <- d
      d
    }
    roots <- names(adj)
    d <- vapply(roots, depth, 0L)
    deep <- roots[d > 8L]
    rc_x_hits(deep, rep(1L, length(deep)))
  },

  "doc-missing-symbol" = function(texts, rels, langs) {
    desc <- names(texts)[basename(names(texts)) == "DESCRIPTION"]
    if (!length(desc)) {
      return(rc_x_empty())
    }
    pkg <- sub("^Package:\\s*", "", grep("^Package:", texts[[desc[[1L]]]], value = TRUE)[1L])
    if (is.na(pkg)) {
      return(rc_x_empty())
    }
    exports <- rc_x_namespace_exports(texts)$value
    defined <- rc_x_grep(texts, "^\\s*`?([A-Za-z.][\\w.]*)`?\\s*(?:<-|=)\\s*function\\b",
                         rels[langs == "r" & !is.na(langs)])$value
    refs <- rc_x_grep(texts, paste0("\\b", gsub(".", "\\.", pkg, fixed = TRUE),
                                    "::([A-Za-z.][\\w.]*)"), rc_x_docs(rels))
    refs <- refs[!refs$value %in% c(exports, defined), , drop = FALSE]
    rc_x_hits(refs$file, refs$line)
  },

  "undocumented-export" = function(texts, rels, langs) {
    exports <- rc_x_namespace_exports(texts)
    rd <- rels[grepl("(^|/)man/[^/]+\\.Rd$", rels)]
    aliases <- rc_x_grep(texts, "\\\\alias\\{([^}]+)\\}", rd)$value
    exports <- exports[!exports$value %in% aliases, , drop = FALSE]
    rc_x_hits(exports$file, exports$line)
  },

  "untested-export" = function(texts, rels, langs) {
    exports <- rc_x_namespace_exports(texts)
    tests <- paste(unlist(texts[grep("(^|/)tests/", rels, value = TRUE)]), collapse = "\n")
    keep <- !vapply(exports$value, grepl, logical(1), x = tests, fixed = TRUE)
    exports <- exports[keep, , drop = FALSE]
    rc_x_hits(exports$file, exports$line)
  },

  "scattered-platform-code" = function(texts, rels, langs) {
    hits <- rc_x_grep(texts, paste0(
      "(\\.Platform\\$OS\\.type|Sys\\.info\\(\\)\\[\\[?[\"']sysname|",
      "#\\s*if(?:def)?\\s+(?:_WIN32|__APPLE__|__linux__)|sys\\.platform|os\\.name\\s*==)"
    ), rc_x_code(rels, langs))
    hits <- hits[!duplicated(hits$file), , drop = FALSE]
    if (nrow(hits) <= 3L) {
      return(rc_x_empty())
    }
    rc_x_hits(hits$file, hits$line)
  },

  "scattered-constants" = function(texts, rels, langs) {
    src <- rels[grepl("\\.(c|cc|cpp|cxx)$", rels)]
    hits <- rc_x_grep(texts, "^\\s*#\\s*define\\s+([A-Z][A-Z0-9_]{2,})\\s+[0-9]", src)
    hits <- hits[!duplicated(hits$file), , drop = FALSE]
    if (nrow(hits) <= 3L) {
      return(rc_x_empty())
    }
    rc_x_hits(hits$file, hits$line)
  },

  "too-many-subclasses" = function(texts, rels, langs) {
    inh <- rc_x_inherit(texts, rels, langs)
    counts <- table(inh$parent)
    wide <- names(counts)[counts > 10L]
    e <- inh[inh$parent %in% wide & !duplicated(inh$parent), , drop = FALSE]
    rc_x_hits(e$file, e$line)
  },

  "deep-inheritance" = function(texts, rels, langs) {
    inh <- rc_x_inherit(texts, rels, langs)
    if (!nrow(inh)) {
      return(rc_x_empty())
    }
    parent <- stats::setNames(inh$parent, inh$child)
    depth <- vapply(inh$child, function(c) {
      d <- 0L
      seen <- character()
      while (!is.na(parent[c]) && !c %in% seen && d < 50L) {
        seen <- c(seen, c)
        c <- parent[[c]]
        d <- d + 1L
      }
      d
    }, 0L)
    e <- inh[depth > 5L, , drop = FALSE]
    rc_x_hits(e$file, e$line)
  },

  "data-access-outside-manager" = function(texts, rels, langs) {
    layers <- rc_x_layers(texts)
    in_data <- if (!is.null(layers) && "data" %in% names(layers)) {
      grepl(layers[["data"]], rels, perl = TRUE)
    } else {
      grepl("(^|/)(db|data|dao|repository|repositories|store|storage|models?)(/|\\.|_)", rels)
    }
    if (!any(in_data)) {
      return(rc_x_empty())
    }
    code <- intersect(rc_x_code(rels, langs), rels[!in_data])
    hits <- rc_x_grep(texts, paste0(
      "\\b(dbConnect|dbGetQuery|dbExecute|dbSendQuery|mongolite::mongo|",
      "sqlite3\\.connect|cursor\\.execute|executeQuery|sqlite3_exec)\\s*\\("
    ), code)
    hits <- hits[!duplicated(hits$file), , drop = FALSE]
    rc_x_hits(hits$file, hits$line)
  },

  "shared-callable-across-layers" = function(texts, rels, langs) {
    rfiles <- rels[langs == "r" & !is.na(langs)]
    layer <- stats::setNames(rc_x_layer_of(rfiles, rc_x_layers(texts)), rfiles)
    defs <- rc_x_grep(texts, "^\\s*([A-Za-z.][\\w.]*)\\s*<-\\s*function\\b", rfiles)
    out <- list()
    for (i in seq_len(nrow(defs))) {
      pat <- paste0("\\b", gsub(".", "\\.", defs$value[[i]], fixed = TRUE), "\\s*\\(")
      callers <- rfiles[vapply(rfiles, function(f) {
        f != defs$file[[i]] && any(grepl(pat, texts[[f]], perl = TRUE))
      }, logical(1))]
      used <- unique(stats::na.omit(layer[callers]))
      if (length(used) >= 2L) {
        out[[length(out) + 1L]] <- defs[i, c("file", "line")]
      }
    }
    if (length(out)) do.call(rbind, out) else rc_x_empty()
  },

  "call-arity" = function(texts, rels, langs) {
    csrc <- rels[langs %in% c("c", "cpp")]
    reg_re <- paste0(
      "\\{\\s*\"(\\w+)\"\\s*,\\s*\\(DL_FUNC\\)\\s*&?\\s*\\w+\\s*,",
      "\\s*(\\d+)\\s*\\}"
    )
    reg <- rc_x_grep(texts, reg_re, csrc)
    nargs <- integer()
    for (f in unique(reg$file)) {
      m <- regmatches(texts[[f]], regexec(reg_re, texts[[f]], perl = TRUE))
      for (x in m) if (length(x) == 3L) nargs[[x[[2L]]]] <- as.integer(x[[3L]])
    }
    if (!length(nargs)) {
      return(rc_x_empty())
    }
    rfiles <- rels[langs == "r" & !is.na(langs)]
    out <- list()
    for (f in rfiles) {
      lines <- texts[[f]]
      for (i in grep("\\.(Call|External)\\s*\\(", lines)) {
        call_re <- "\\.(?:Call|External)\\s*\\(\\s*[\"']?(\\w+)[\"']?\\s*(,[^)]*)?\\)"
        m <- regmatches(lines[[i]], regexec(call_re, lines[[i]], perl = TRUE))[[1L]]
        if (length(m) != 3L) next
        sym <- m[[2L]]
        key <- if (sym %in% names(nargs)) sym else sub("^C_", "", sym)
        if (!key %in% names(nargs)) next
        rest <- substring(m[[3L]], 2L)
        args <- if (nzchar(m[[3L]])) length(strsplit(rest, ",", fixed = TRUE)[[1L]]) else 0L
        if (args != nargs[[key]]) {
          out[[length(out) + 1L]] <- data.frame(file = f, line = i, stringsAsFactors = FALSE)
        }
      }
    }
    if (length(out)) do.call(rbind, out) else rc_x_empty()
  },

  "struts-cross" = function(texts, rels, langs) {
    vx <- rels[grepl("validation[^/]*\\.xml$", rels)]
    sx <- rels[grepl("struts-config[^/]*\\.xml$", rels)]
    forms <- rc_x_grep(texts, "<form\\s+name\\s*=\\s*\"([^\"]+)\"", vx)
    fields <- rc_x_grep(texts, "<field\\s+property\\s*=\\s*\"([^\"]+)\"", vx)
    beans <- rc_x_grep(texts, "<form-bean\\s+name\\s*=\\s*\"([^\"]+)\"", sx)
    actions <- rc_x_grep(texts, "<action\\b[^>]*\\bname\\s*=\\s*\"([^\"]+)\"", sx)
    java <- rels[langs == "java" & !is.na(langs)]
    setters <- rc_x_grep(texts, "public\\s+void\\s+set(\\w+)\\s*\\(", java)
    setters$value <- paste0(tolower(substr(setters$value, 1, 1)), substring(setters$value, 2))
    props <- rc_x_grep(texts, "(?:private|protected|public)\\s+\\w+\\s+(\\w+)\\s*;", java)$value
    out <- list(
      if (length(sx)) forms[!forms$value %in% beans$value, c("file", "line")],
      if (length(vx)) actions[!actions$value %in% forms$value, c("file", "line")],
      if (length(vx)) setters[!setters$value %in% fields$value, c("file", "line")],
      if (length(java)) fields[!fields$value %in% props, c("file", "line")]
    )
    out <- Filter(function(x) !is.null(x) && nrow(x), out)
    if (length(out)) do.call(rbind, out) else rc_x_empty()
  }
)

# Local dependency edges between scanned files: C/C++ #include "x",
# Python imports of sibling modules, JavaScript relative require/import.
rc_x_graph <- function(texts, rels, langs) {
  base <- sub("\\.[^.]+$", "", basename(rels))
  edges <- list()
  pat <- c(
    c = "^\\s*#\\s*include\\s*\"([^\"]+)\"", cpp = "^\\s*#\\s*include\\s*\"([^\"]+)\"",
    python = "^\\s*(?:from\\s+\\.?([A-Za-z_]\\w*)\\s+import|import\\s+([A-Za-z_]\\w*))",
    javascript = "(?:require\\(\\s*|from\\s+)[\"']\\./([\\w./-]+)[\"']",
    typescript = "(?:require\\(\\s*|from\\s+)[\"']\\./([\\w./-]+)[\"']"
  )
  for (i in seq_along(rels)) {
    p <- pat[langs[[i]]]
    if (is.na(p)) next
    hits <- rc_x_grep(texts[rels[[i]]], p)
    for (j in seq_len(nrow(hits))) {
      target <- sub("\\.[^.]+$", "", basename(hits$value[[j]]))
      to <- rels[base == target & rels != rels[[i]]]
      if (length(to)) {
        edges[[length(edges) + 1L]] <- data.frame(from = rels[[i]], to = to[[1L]],
                                                  line = hits$line[[j]],
                                                  stringsAsFactors = FALSE)
      }
    }
  }
  if (length(edges)) do.call(rbind, edges) else
    data.frame(from = character(), to = character(), line = integer(),
               stringsAsFactors = FALSE)
}

rc_x_inherit <- function(texts, rels, langs) {
  pats <- c(
    r = paste0(
      "(?:setClass\\(\\s*[\"'](\\w+)[\"'][^)]*contains\\s*=\\s*[\"'](\\w+)[\"']|",
      "(\\w+)\\s*<-\\s*R6::?R6Class\\([^)]*inherit\\s*=\\s*(\\w+))"
    ),
    java = "class\\s+(\\w+)\\s+extends\\s+(\\w+)",
    cpp = "(?:class|struct)\\s+(\\w+)\\s*:\\s*(?:public|protected|private)?\\s*(\\w+)",
    python = "^\\s*class\\s+(\\w+)\\s*\\(\\s*(\\w+)"
  )
  out <- list()
  for (i in seq_along(rels)) {
    p <- pats[langs[[i]]]
    if (is.na(p)) next
    lines <- texts[[rels[[i]]]]
    m <- regmatches(lines, regexec(p, lines, perl = TRUE))
    for (k in seq_along(m)) {
      caps <- m[[k]][-1L]
      caps <- caps[nzchar(caps)]
      if (length(caps) >= 2L) {
        out[[length(out) + 1L]] <- data.frame(file = rels[[i]], line = k,
                                              child = caps[[1L]], parent = caps[[2L]],
                                              stringsAsFactors = FALSE)
      }
    }
  }
  if (length(out)) do.call(rbind, out) else
    data.frame(file = character(), line = integer(), child = character(),
               parent = character(), stringsAsFactors = FALSE)
}

rc_run_xfile <- function(files, rels, langs, dets, ctx) {
  if (!length(dets) || !length(files)) {
    return(invisible(NULL))
  }
  texts <- list()
  for (i in seq_along(files)) {
    texts[[rels[[i]]]] <- tryCatch(readLines(files[[i]], warn = FALSE, encoding = "UTF-8"),
                                   error = function(e) character())
  }
  for (d in dets) {
    fn <- rc_xfile_checks[[d$body]]
    if (is.null(fn)) {
      stop(sprintf("rule %s: unknown xfile check '%s'", d$rule, d$body), call. = FALSE)
    }
    hits <- fn(texts, rels, langs)
    title <- ctx$rules$title[ctx$rules$id == d$rule]
    for (i in seq_len(nrow(hits))) {
      line <- hits$line[[i]]
      text <- texts[[hits$file[[i]]]]
      snippet <- if (line <= length(text)) trimws(text[[line]]) else ""
      rc_record_finding(ctx, d$rule, hits$file[[i]], line, 1L, line, 1L, title, snippet)
    }
  }
  invisible(NULL)
}

rc_xfile_checks[["generated-runtime"]] <- function(texts, rels, langs) {
  desc <- names(texts)[basename(names(texts)) == "DESCRIPTION"]
  decl <- if (length(desc)) paste(texts[[desc[[1L]]]], collapse = "\n") else ""
  gen <- list(
    c(file = "RcppExports\\.(cpp|R)$", runtime = "\\bRcpp\\b"),
    c(file = "cpp11\\.cpp$", runtime = "\\bcpp11\\b")
  )
  out <- list()
  for (g in gen) {
    hit <- rels[grepl(g[["file"]], rels)]
    field_re <- paste0("(LinkingTo|Imports|Depends):[^\n]*(\n\\s[^\n]*)*", g[["runtime"]])
    if (length(hit) && !grepl(field_re, decl, perl = TRUE)) {
      out[[length(out) + 1L]] <- data.frame(file = hit[[1L]], line = 1L,
                                            stringsAsFactors = FALSE)
    }
  }
  if (length(out)) do.call(rbind, out) else rc_x_empty()
}
