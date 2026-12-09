# SPDX-License-Identifier: LicenseRef-Proprietary

# Taint is a set of source node ids plus the kinds a sanitizer has
# already cleared. `cleared` survives a union only when every tainted
# input cleared that kind, which is what keeps
# system(paste(x, shQuote(y))) a finding while system(shQuote(x)) is not.
qy_taint <- function(ids = integer(), cleared = character()) {
  list(ids = sort(unique(as.integer(ids))), cleared = sort(unique(cleared)))
}

qy_no_taint <- function() {
  list(ids = integer(), cleared = character())
}

qy_taint_union <- function(a, b) {
  if (!length(a$ids)) {
    return(b)
  }
  if (!length(b$ids)) {
    return(a)
  }
  list(ids = sort(unique(c(a$ids, b$ids))), cleared = intersect(a$cleared, b$cleared))
}

qy_taint_union_all <- function(parts) {
  out <- qy_no_taint()
  for (part in parts) {
    out <- qy_taint_union(out, part)
  }
  out
}

qy_taint_clear <- function(t, kind) {
  if (!length(t$ids)) {
    return(t)
  }
  t$cleared <- sort(unique(c(t$cleared, kind)))
  t
}

qy_is_tainted <- function(t, kind = NULL) {
  if (!length(t$ids)) {
    return(FALSE)
  }
  is.null(kind) || !(kind %in% t$cleared)
}

# One assignment, in source order.
qy_assign_info <- function(ast, id) {
  kids <- qy_kids(ast, id)
  if (!length(kids)) {
    return(NULL)
  }
  toks <- qy_tok(ast, kids)
  ops <- which(toks %in% c("LEFT_ASSIGN", "EQ_ASSIGN", "RIGHT_ASSIGN"))
  if (!length(ops)) {
    return(NULL)
  }
  op <- ops[[1L]]
  if (identical(toks[[op]], "RIGHT_ASSIGN")) {
    value <- kids[[op - 1L]]
    target <- if (op < length(kids)) kids[[op + 1L]] else NULL
  } else {
    target <- if (op > 1L) kids[[op - 1L]] else NULL
    value <- if (op < length(kids)) kids[[op + 1L]] else NULL
  }
  if (is.null(target) || is.null(value)) {
    return(NULL)
  }
  list(
    var = qy_target(ast, target),
    value = value,
    op = qy_txt(ast, kids[[op]])
  )
}

# Calls that bind by name: assign("x", value).
qy_assign_call <- function(ast, id, info) {
  if (is.null(info) || !identical(info$name, "assign")) {
    return(NULL)
  }
  args <- qy_args(ast, id)
  if (length(args) < 2L) {
    return(NULL)
  }
  var <- qy_string(ast, args[[1L]]$id)
  if (is.na(var)) {
    return(NULL)
  }
  list(var = var, value = args[[2L]]$id, op = "assign")
}

# Loop variables are reassigned by the loop, so they carry the sequence's taint.
qy_loop_info <- function(ast, id) {
  kids <- qy_kids(ast, id)
  toks <- qy_tok(ast, kids)
  if (!"FOR" %in% toks) {
    return(NULL)
  }
  sym <- kids[toks == "SYMBOL"]
  if (!length(sym)) {
    return(NULL)
  }
  exprs <- kids[toks == "expr"]
  list(var = qy_txt(ast, sym[[1L]]), value = exprs[[1L]])
}

qy_fn_info <- function(ast, id, name) {
  kids <- qy_kids(ast, id)
  toks <- qy_tok(ast, kids)
  idx <- which(toks == "SYMBOL_FORMALS")
  formals <- qy_txt(ast, kids[idx])
  defaults <- vector("list", length(idx))
  names(defaults) <- formals
  for (j in seq_along(idx)) {
    k <- idx[[j]]
    if (k + 2L <= length(kids) && identical(qy_tok(ast, kids[[k + 1L]]), "EQ_FORMALS")) {
      defaults[[j]] <- kids[[k + 2L]]
    }
  }
  list(
    key = paste(ast$file, id, sep = "#"),
    name = name,
    id = id,
    ast = ast,
    file = ast$file,
    formals = formals,
    defaults = defaults,
    body = kids[[length(kids)]]
  )
}

# Walk the tree. When `functions` is FALSE the walker does not descend
# into function bodies, which is how one scope stays one scope.
qy_walk <- function(ast, id, fn, functions = FALSE) {
  fn(ast, id)
  if (!functions && qy_is_function(ast, id)) {
    return(invisible(NULL))
  }
  for (kid in qy_kids(ast, id)) {
    qy_walk(ast, kid, fn, functions = functions)
  }
  invisible(NULL)
}

qy_collect_defs <- function(ast, scope) {
  out <- list()
  stack <- scope
  while (length(stack)) {
    id <- stack[[1L]]
    stack <- stack[-1L]
    if (qy_is_function(ast, id)) {
      next
    }
    def <- qy_assign_info(ast, id)
    if (!is.null(def) && !is.na(def$var) && nzchar(def$var)) {
      out[[length(out) + 1L]] <- def
    } else {
      info <- if (qy_is_call(ast, id)) qy_callee(ast, id) else NULL
      def <- qy_assign_call(ast, id, info)
      if (!is.null(def)) {
        out[[length(out) + 1L]] <- def
      } else {
        loop <- qy_loop_info(ast, id)
        if (!is.null(loop)) {
          out[[length(out) + 1L]] <- list(var = loop$var, value = loop$value,
                                          op = "for")
        }
      }
    }
    stack <- c(qy_kids(ast, id), stack)
  }
  out
}

# Index every named function definition, including nested helpers.
qy_index_functions <- function(ast, ctx) {
  for (root in ast$roots) {
    qy_walk(ast, root, function(ast, id) {
      def <- qy_assign_info(ast, id)
      if (is.null(def) || is.na(def$var)) {
        return(invisible(NULL))
      }
      value <- def$value
      while (identical(qy_tok(ast, value), "expr") && length(qy_kids(ast, value)) == 1L) {
        value <- qy_kids(ast, value)[[1L]]
      }
      if (qy_is_function(ast, value)) {
        entry <- qy_fn_info(ast, value, def$var)
        ctx$functions[[def$var]] <- c(ctx$functions[[def$var]], list(entry))
      }
      invisible(NULL)
    }, functions = TRUE)
  }
  invisible(NULL)
}

qy_find_function <- function(ctx, name, ast) {
  candidates <- ctx$functions[[name]]
  if (!length(candidates)) {
    return(NULL)
  }
  same <- vapply(candidates, function(fn) identical(fn$file, ast$file), logical(1))
  if (any(same)) {
    candidates[[which(same)[[1L]]]]
  } else {
    candidates[[1L]]
  }
}

# Evaluate the taint of an expression under `env`.
qy_eval <- function(ast, id, env, ctx, depth = 0L) {
  if (is.null(id) || depth > 10L) {
    return(qy_no_taint())
  }
  tok <- qy_tok(ast, id)
  if (tok %in% c("STR_CONST", "NUM_CONST", "NULL_CONST", "TRUE_CONST", "FALSE_CONST")) {
    return(qy_no_taint())
  }
  if (identical(tok, "SYMBOL")) {
    value <- env[[qy_txt(ast, id)]]
    return(if (is.null(value)) qy_no_taint() else value)
  }
  if (!identical(tok, "expr")) {
    return(qy_no_taint())
  }
  if (qy_is_function(ast, id)) {
    return(qy_no_taint())
  }
  kids <- qy_kids(ast, id)
  toks <- qy_tok(ast, kids)

  if (qy_is_call(ast, id)) {
    return(qy_eval_call(ast, id, env, ctx, depth))
  }

  if ("'$'" %in% toks || "LBB" %in% toks || "'@'" %in% toks) {
    return(qy_eval_access(ast, id, env, ctx, depth))
  }

  if ("IF" %in% toks) {
    rp <- which(toks == "')'")
    branches <- if (length(rp)) kids[seq.int(rp[[length(rp)]] + 1L, length(kids))] else integer()
    branches <- branches[qy_tok(ast, branches) == "expr"]
    return(qy_taint_union_all(lapply(
      branches, function(x) qy_eval(ast, x, env, ctx, depth + 1L)
    )))
  }

  if (any(toks %in% c("FOR", "WHILE", "REPEAT"))) {
    exprs <- kids[toks == "expr"]
    return(if (length(exprs)) {
      qy_eval(ast, exprs[[length(exprs)]], env, ctx, depth + 1L)
    } else {
      qy_no_taint()
    })
  }

  if ("'{'" %in% toks) {
    exprs <- kids[toks == "expr"]
    return(if (length(exprs)) {
      qy_eval(ast, exprs[[length(exprs)]], env, ctx, depth + 1L)
    } else {
      qy_no_taint()
    })
  }

  def <- qy_assign_info(ast, id)
  if (!is.null(def)) {
    return(qy_eval(ast, def$value, env, ctx, depth + 1L))
  }

  if (length(kids) == 1L) {
    return(qy_eval(ast, kids[[1L]], env, ctx, depth + 1L))
  }
  exprs <- kids[toks == "expr"]
  if (length(exprs) == 1L) {
    return(qy_eval(ast, exprs[[1L]], env, ctx, depth + 1L))
  }
  qy_taint_union_all(lapply(
    exprs, function(x) qy_eval(ast, x, env, ctx, depth + 1L)
  ))
}

# x$y, x[[i]] and x@y. A field on a request object is a source.
qy_eval_access <- function(ast, id, env, ctx, depth) {
  kids <- qy_kids(ast, id)
  toks <- qy_tok(ast, kids)
  exprs <- kids[toks == "expr"]
  if (!length(exprs)) {
    return(qy_no_taint())
  }
  receiver <- exprs[[1L]]
  root <- qy_target(ast, receiver)
  if (!is.na(root) && root %in% qy_request_objects) {
    return(qy_taint(ids = id))
  }
  out <- qy_eval(ast, receiver, env, ctx, depth + 1L)
  for (index in exprs[-1L]) {
    out <- qy_taint_union(out, qy_eval(ast, index, env, ctx, depth + 1L))
  }
  out
}

qy_eval_call <- function(ast, id, env, ctx, depth) {
  info <- qy_callee(ast, id)
  args <- qy_args(ast, id)
  eval_args <- function() {
    qy_taint_union_all(lapply(
      args, function(arg) qy_eval(ast, arg$id, env, ctx, depth + 1L)
    ))
  }
  if (is.null(info)) {
    return(eval_args())
  }

  source_row <- qy_find_source(ctx, info)
  if (!is.null(source_row)) {
    if (identical(source_row$only, "stdin")) {
      con <- qy_arg(args, 1L)
      literal <- qy_string(ast, con)
      if (!is.null(con) && !is.na(literal) && !identical(literal, "stdin")) {
        source_row <- NULL
      }
    }
    if (!is.null(source_row)) {
      return(qy_taint(ids = id))
    }
  }

  sanitizer <- qy_find_sanitizer(ctx, info)
  if (!is.null(sanitizer)) {
    out <- eval_args()
    kinds <- if (identical(sanitizer$kind, "all")) {
      c("command", "eval", "sql", "path", "deser")
    } else {
      sanitizer$kind
    }
    for (kind in kinds) {
      out <- qy_taint_clear(out, kind)
    }
    return(out)
  }

  if (info$name %in% ctx$propagators) {
    return(eval_args())
  }

  fn <- if (isTRUE(info$method)) NULL else qy_find_function(ctx, info$name, ast)
  if (!is.null(fn)) {
    return(qy_call_function(ast, fn, args, env, ctx, depth))
  }

  qy_no_taint()
}

qy_find_source <- function(ctx, info) {
  if (isTRUE(info$method)) {
    return(NULL)
  }
  for (i in seq_len(nrow(ctx$sources))) {
    row <- ctx$sources[i, , drop = FALSE]
    if (qy_matches(info$name, info$pkg, row$name, row$pkg)) {
      return(list(only = row$only))
    }
  }
  NULL
}

qy_find_sanitizer <- function(ctx, info) {
  if (isTRUE(info$method)) {
    return(NULL)
  }
  for (i in seq_len(nrow(ctx$sanitizers))) {
    row <- ctx$sanitizers[i, , drop = FALSE]
    if (qy_matches(info$name, info$pkg, row$name, row$pkg)) {
      return(list(kind = row$kind))
    }
  }
  NULL
}

# Bind arguments to formals, analyse the callee with them, and return the
# taint of its last expression.
qy_call_function <- function(ast, fn, args, env, ctx, depth) {
  if (depth > 10L || fn$key %in% ctx$stack) {
    return(qy_no_taint())
  }
  bound <- list()
  used <- logical(length(args))
  for (j in seq_along(fn$formals)) {
    formal <- fn$formals[[j]]
    hit <- NA_integer_
    for (i in seq_along(args)) {
      if (!used[[i]] && identical(args[[i]]$name, formal)) {
        hit <- i
        break
      }
    }
    if (is.na(hit)) {
      for (i in seq_along(args)) {
        if (!used[[i]] && !nzchar(args[[i]]$name)) {
          hit <- i
          break
        }
      }
    }
    if (!is.na(hit)) {
      used[[hit]] <- TRUE
      bound[[formal]] <- qy_eval(ast, args[[hit]]$id, env, ctx, depth + 1L)
    } else if (!is.null(fn$defaults[[formal]])) {
      bound[[formal]] <- qy_eval(ast, fn$defaults[[formal]], env, ctx, depth + 1L)
    } else {
      bound[[formal]] <- qy_no_taint()
    }
  }

  signature <- paste(
    fn$key,
    paste(vapply(names(bound), function(n) {
      paste0(n, "=", paste(bound[[n]]$ids, collapse = "."), "/",
             paste(bound[[n]]$cleared, collapse = "."))
    }, character(1)), collapse = ";"),
    sep = "|"
  )
  if (exists(signature, envir = ctx$memo, inherits = FALSE)) {
    return(get(signature, envir = ctx$memo))
  }

  base <- env
  for (name in names(bound)) {
    base[[name]] <- qy_taint_union(if (is.null(base[[name]])) qy_no_taint() else base[[name]],
                                   bound[[name]])
  }
  ctx$stack <- c(ctx$stack, fn$key)
  result <- qy_analyse_scope(fn$ast, fn$body, base, ctx, depth + 1L)
  ctx$stack <- setdiff(ctx$stack, fn$key)
  assign(signature, result$ret, envir = ctx$memo)
  result$ret
}

# Flow-insensitive fixpoint over one scope, then a sink walk with the
# resulting environment.
qy_analyse_scope <- function(ast, body, base, ctx, depth) {
  env <- base
  defs <- qy_collect_defs(ast, body)
  if (length(defs)) {
    for (pass in seq_len(8L)) {
      changed <- FALSE
      for (def in defs) {
        value <- qy_eval(ast, def$value, env, ctx, depth + 1L)
        if (!length(value$ids)) {
          next
        }
        old <- env[[def$var]]
        new <- if (is.null(old)) value else qy_taint_union(old, value)
        if (is.null(old) || !identical(old, new)) {
          env[[def$var]] <- new
          changed <- TRUE
        }
      }
      if (!changed) {
        break
      }
    }
  }
  qy_walk(ast, body, function(ast, id) qy_check_node(ast, id, env, ctx, depth),
          functions = FALSE)
  list(env = env, ret = qy_eval(ast, body, env, ctx, depth))
}

# Sinks, package hygiene and secret literals are all per-node checks.
qy_check_node <- function(ast, id, env, ctx, depth) {
  if (!identical(qy_tok(ast, id), "expr")) {
    return(invisible(NULL))
  }
  qy_check_assignment(ast, id, ctx)
  if (!qy_is_call(ast, id)) {
    return(invisible(NULL))
  }
  info <- qy_callee(ast, id)
  if (is.null(info)) {
    return(invisible(NULL))
  }
  args <- qy_args(ast, id)

  qy_check_hygiene(ast, id, info, ctx)
  qy_check_secret_call(ast, id, info, args, ctx)
  qy_check_weak_hash(ast, id, info, args, ctx)

  for (i in seq_len(nrow(ctx$sinks))) {
    sink <- ctx$sinks[i, , drop = FALSE]
    if (!qy_matches(info$name, info$pkg, sink$name, sink$pkg)) {
      next
    }
    kind <- unname(qy_rule_kind()[sink$rule])
    positions <- as.integer(strsplit(sink$args, ",", fixed = TRUE)[[1L]])
    hit <- NULL
    for (pos in positions) {
      arg <- qy_arg(args, pos)
      if (is.null(arg)) {
        next
      }
      taint <- qy_eval(ast, arg, env, ctx, depth + 1L)
      if (qy_is_tainted(taint, kind)) {
        hit <- list(taint = taint, arg = arg)
        break
      }
    }
    if (identical(sink$rule, "RQ1002") && is.null(hit)) {
      for (arg in args) {
        inner <- qy_callee(ast, arg$id)
        if (!is.null(inner) && identical(inner$name, "parse")) {
          hit <- list(taint = qy_taint(ids = arg$id), arg = arg)
          break
        }
      }
    }
    if (!is.null(hit)) {
      qy_add_finding(
        ast, ctx, sink$rule, id,
        sprintf("%s reaches %s()", qy_rule_label(sink$rule), sink$name),
        source = if (length(hit$taint$ids)) hit$taint$ids[[1L]] else NA_integer_
      )
    }
  }
  invisible(NULL)
}

qy_rule_label <- function(rule) {
  switch(rule,
    RQ1001 = "Untrusted input",
    RQ1002 = "Untrusted input",
    RQ1003 = "Untrusted input",
    RQ1004 = "Untrusted path",
    RQ1005 = "Untrusted serialized data",
    rule
  )
}

qy_check_hygiene <- function(ast, id, info, ctx) {
  if (!qy_package_code(ctx, ast$file) || isTRUE(info$method)) {
    return(invisible(NULL))
  }
  rule <- NULL
  if (qy_matches(info$name, info$pkg, "setwd", "base")) {
    rule <- "RQ2001"
  } else if (qy_matches(info$name, info$pkg, "library", "base") ||
               qy_matches(info$name, info$pkg, "require", "base")) {
    rule <- "RQ2002"
  } else if (qy_matches(info$name, info$pkg, "attach", "base")) {
    rule <- "RQ2003"
  }
  if (!is.null(rule)) {
    qy_add_finding(ast, ctx, rule, id, sprintf("%s() in package code", info$name))
  }
  invisible(NULL)
}

qy_check_weak_hash <- function(ast, id, info, args, ctx) {
  if (isTRUE(info$method)) {
    return(invisible(NULL))
  }
  weak <- c("md5", "sha1", "crc32")
  hit <- qy_matches(info$name, info$pkg, "md5sum", "tools") ||
    qy_matches(info$name, info$pkg, "md5", "openssl") ||
    qy_matches(info$name, info$pkg, "sha1", "openssl")
  if (!hit && qy_matches(info$name, info$pkg, "digest", NA)) {
    algo <- tolower(qy_string(ast, qy_arg(args, 2L, "algo")))
    hit <- !is.na(algo) && algo %in% weak
  }
  if (hit) {
    qy_add_finding(ast, ctx, "RQ1007", id,
                   sprintf("%s() uses a broken hash algorithm", info$name))
  }
  invisible(NULL)
}

qy_check_secret_call <- function(ast, id, info, args, ctx) {
  if (!identical(info$name, "Sys.setenv") || isTRUE(info$method)) {
    return(invisible(NULL))
  }
  for (arg in args) {
    if (!nzchar(arg$name) || !qy_secret_name(arg$name)) {
      next
    }
    value <- qy_string(ast, arg$id)
    if (!is.na(value) && qy_secret_value(value)) {
      qy_add_finding(ast, ctx, "RQ1006", id,
                     sprintf("Credential literal assigned to %s", arg$name))
    }
  }
  invisible(NULL)
}

qy_secret_name <- function(name) {
  grepl("(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|auth)",
        name, ignore.case = TRUE)
}

qy_secret_value <- function(value) {
  pattern <- "^(x+|<.*>|\\$\\{.*\\}|change|replace|example|dummy|test|your|placeholder)"
  nchar(value) >= 8L && !grepl(pattern, value, ignore.case = TRUE)
}

# Secret literals assigned outside Sys.setenv(), and <<- hygiene.
qy_check_assignment <- function(ast, id, ctx) {
  def <- qy_assign_info(ast, id)
  if (is.null(def) || is.na(def$var)) {
    return(invisible(NULL))
  }
  if (identical(def$op, "<<-") && qy_package_code(ctx, ast$file)) {
    qy_add_finding(ast, ctx, "RQ2004", id,
                   sprintf("<<- assigns %s in an enclosing environment", def$var))
  }
  if (!qy_secret_name(def$var)) {
    return(invisible(NULL))
  }
  value <- qy_string(ast, def$value)
  if (!is.na(value) && qy_secret_value(value)) {
    qy_add_finding(ast, ctx, "RQ1006", id,
                   sprintf("Credential literal assigned to %s", def$var))
  }
  invisible(NULL)
}
