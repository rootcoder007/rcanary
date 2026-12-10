# SPDX-License-Identifier: LicenseRef-Proprietary

# Taint is a set of source node ids plus the kinds a sanitizer has
# already cleared. `cleared` survives a union only when every tainted
# input cleared that kind, which is what keeps
# system(paste(x, shQuote(y))) a finding while system(shQuote(x)) is not.
rc_taint <- function(ids = integer(), cleared = character()) {
  list(ids = sort(unique(as.integer(ids))), cleared = sort(unique(cleared)))
}

rc_no_taint <- function() {
  list(ids = integer(), cleared = character())
}

rc_taint_union <- function(a, b) {
  if (!length(a$ids)) {
    return(b)
  }
  if (!length(b$ids)) {
    return(a)
  }
  list(ids = sort(unique(c(a$ids, b$ids))), cleared = intersect(a$cleared, b$cleared))
}

rc_taint_union_all <- function(parts) {
  out <- rc_no_taint()
  for (part in parts) {
    out <- rc_taint_union(out, part)
  }
  out
}

rc_taint_clear <- function(t, kind) {
  if (!length(t$ids)) {
    return(t)
  }
  t$cleared <- sort(unique(c(t$cleared, kind)))
  t
}

rc_is_tainted <- function(t, kind = NULL) {
  if (!length(t$ids)) {
    return(FALSE)
  }
  is.null(kind) || !(kind %in% t$cleared || "*" %in% t$cleared)
}

# One assignment, in source order.
rc_assign_info <- function(ast, id) {
  kids <- rc_kids(ast, id)
  if (!length(kids)) {
    return(NULL)
  }
  toks <- rc_tok(ast, kids)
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
    var = rc_target(ast, target),
    value = value,
    op = rc_txt(ast, kids[[op]])
  )
}

# Calls that bind by name: assign("x", value).
rc_assign_call <- function(ast, id, info) {
  if (is.null(info) || !identical(info$name, "assign")) {
    return(NULL)
  }
  args <- rc_args(ast, id)
  if (length(args) < 2L) {
    return(NULL)
  }
  var <- rc_string(ast, args[[1L]]$id)
  if (is.na(var)) {
    return(NULL)
  }
  list(var = var, value = args[[2L]]$id, op = "assign")
}

# Loop variables are reassigned by the loop, so they carry the sequence's taint.
rc_loop_info <- function(ast, id) {
  kids <- rc_kids(ast, id)
  toks <- rc_tok(ast, kids)
  if (!"FOR" %in% toks) {
    return(NULL)
  }
  cond <- kids[toks == "forcond"]
  if (!length(cond)) {
    return(NULL)
  }
  inner <- rc_kids(ast, cond[[1L]])
  sym <- inner[rc_tok(ast, inner) == "SYMBOL"]
  exprs <- inner[rc_tok(ast, inner) == "expr"]
  if (!length(sym) || !length(exprs)) {
    return(NULL)
  }
  list(var = rc_txt(ast, sym[[1L]]), value = exprs[[1L]])
}

rc_fn_info <- function(ast, id, name) {
  kids <- rc_kids(ast, id)
  toks <- rc_tok(ast, kids)
  idx <- which(toks == "SYMBOL_FORMALS")
  formals <- rc_txt(ast, kids[idx])
  defaults <- vector("list", length(idx))
  names(defaults) <- formals
  for (j in seq_along(idx)) {
    k <- idx[[j]]
    if (k + 2L <= length(kids) && identical(rc_tok(ast, kids[[k + 1L]]), "EQ_FORMALS")) {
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
rc_walk <- function(ast, id, fn, functions = FALSE) {
  fn(ast, id)
  if (!functions && rc_is_function(ast, id)) {
    return(invisible(NULL))
  }
  for (kid in rc_kids(ast, id)) {
    rc_walk(ast, kid, fn, functions = functions)
  }
  invisible(NULL)
}

rc_collect_defs <- function(ast, scope) {
  out <- list()
  stack <- scope
  while (length(stack)) {
    id <- stack[[1L]]
    stack <- stack[-1L]
    if (rc_is_function(ast, id)) {
      next
    }
    def <- rc_assign_info(ast, id)
    if (!is.null(def) && !is.na(def$var) && nzchar(def$var)) {
      out[[length(out) + 1L]] <- def
    } else {
      info <- if (rc_is_call(ast, id)) rc_callee(ast, id) else NULL
      def <- rc_assign_call(ast, id, info)
      if (!is.null(def)) {
        out[[length(out) + 1L]] <- def
      } else {
        loop <- rc_loop_info(ast, id)
        if (!is.null(loop)) {
          out[[length(out) + 1L]] <- list(var = loop$var, value = loop$value,
                                          op = "for")
        }
      }
    }
    stack <- c(rc_kids(ast, id), stack)
  }
  out
}

# Index every named function definition, including nested helpers.
rc_index_functions <- function(ast, ctx) {
  for (root in ast$roots) {
    rc_walk(ast, root, function(ast, id) {
      def <- rc_assign_info(ast, id)
      if (is.null(def) || is.na(def$var)) {
        return(invisible(NULL))
      }
      value <- def$value
      while (identical(rc_tok(ast, value), "expr") && length(rc_kids(ast, value)) == 1L) {
        value <- rc_kids(ast, value)[[1L]]
      }
      if (rc_is_function(ast, value)) {
        entry <- rc_fn_info(ast, value, def$var)
        ctx$functions[[def$var]] <- c(ctx$functions[[def$var]], list(entry))
      }
      invisible(NULL)
    }, functions = TRUE)
  }
  invisible(NULL)
}

rc_find_function <- function(ctx, name, ast) {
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
rc_eval <- function(ast, id, env, ctx, depth = 0L) {
  if (is.null(id) || depth > 10L) {
    return(rc_no_taint())
  }
  tok <- rc_tok(ast, id)
  if (tok %in% c("STR_CONST", "NUM_CONST", "NULL_CONST", "TRUE_CONST", "FALSE_CONST")) {
    return(rc_no_taint())
  }
  if (identical(tok, "SYMBOL")) {
    value <- env[[rc_txt(ast, id)]]
    return(if (is.null(value)) rc_no_taint() else value)
  }
  if (!identical(tok, "expr")) {
    return(rc_no_taint())
  }
  if (rc_is_function(ast, id)) {
    return(rc_no_taint())
  }
  kids <- rc_kids(ast, id)
  toks <- rc_tok(ast, kids)

  if (rc_is_call(ast, id)) {
    return(rc_eval_call(ast, id, env, ctx, depth))
  }

  if ("'$'" %in% toks || "LBB" %in% toks || "'@'" %in% toks) {
    return(rc_eval_access(ast, id, env, ctx, depth))
  }

  if ("IF" %in% toks) {
    rp <- which(toks == "')'")
    branches <- if (length(rp)) kids[seq.int(rp[[length(rp)]] + 1L, length(kids))] else integer()
    branches <- branches[rc_tok(ast, branches) == "expr"]
    return(rc_taint_union_all(lapply(
      branches, function(x) rc_eval(ast, x, env, ctx, depth + 1L)
    )))
  }

  if (any(toks %in% c("FOR", "WHILE", "REPEAT"))) {
    exprs <- kids[toks == "expr"]
    return(if (length(exprs)) {
      rc_eval(ast, exprs[[length(exprs)]], env, ctx, depth + 1L)
    } else {
      rc_no_taint()
    })
  }

  if ("'{'" %in% toks) {
    exprs <- kids[toks == "expr"]
    return(if (length(exprs)) {
      rc_eval(ast, exprs[[length(exprs)]], env, ctx, depth + 1L)
    } else {
      rc_no_taint()
    })
  }

  def <- rc_assign_info(ast, id)
  if (!is.null(def)) {
    return(rc_eval(ast, def$value, env, ctx, depth + 1L))
  }

  if (length(kids) == 1L) {
    return(rc_eval(ast, kids[[1L]], env, ctx, depth + 1L))
  }
  exprs <- kids[toks == "expr"]
  if (length(exprs) == 1L) {
    return(rc_eval(ast, exprs[[1L]], env, ctx, depth + 1L))
  }
  rc_taint_union_all(lapply(
    exprs, function(x) rc_eval(ast, x, env, ctx, depth + 1L)
  ))
}

# x$y, x[[i]] and x@y. A field on a request object is a source.
rc_eval_access <- function(ast, id, env, ctx, depth) {
  kids <- rc_kids(ast, id)
  toks <- rc_tok(ast, kids)
  exprs <- kids[toks == "expr"]
  if (!length(exprs)) {
    return(rc_no_taint())
  }
  receiver <- exprs[[1L]]
  root <- rc_target(ast, receiver)
  if (!is.na(root) && root %in% rc_request_objects) {
    return(rc_taint(ids = id))
  }
  out <- rc_eval(ast, receiver, env, ctx, depth + 1L)
  for (index in exprs[-1L]) {
    out <- rc_taint_union(out, rc_eval(ast, index, env, ctx, depth + 1L))
  }
  out
}

rc_eval_call <- function(ast, id, env, ctx, depth) {
  info <- rc_callee(ast, id)
  args <- rc_args(ast, id)
  eval_args <- function() {
    rc_taint_union_all(lapply(
      args, function(arg) rc_eval(ast, arg$id, env, ctx, depth + 1L)
    ))
  }
  if (is.null(info)) {
    return(eval_args())
  }

  source_row <- rc_find_source(ctx, info)
  if (!is.null(source_row)) {
    if (identical(source_row$only, "stdin")) {
      con <- rc_arg(args, 1L)
      literal <- rc_string(ast, con)
      if (!is.null(con) && !is.na(literal) && !identical(literal, "stdin")) {
        source_row <- NULL
      }
    }
    if (!is.null(source_row)) {
      return(rc_taint(ids = id))
    }
  }

  sanitizer <- rc_find_sanitizer(ctx, info)
  if (!is.null(sanitizer)) {
    out <- eval_args()
    kinds <- if (identical(sanitizer$kind, "all")) {
      c("command", "eval", "sql", "path", "deser", "*")
    } else {
      sanitizer$kind
    }
    for (kind in kinds) {
      out <- rc_taint_clear(out, kind)
    }
    return(out)
  }

  # Numeric coercion keeps the value's provenance (a tainted count is still
  # a tainted count) but no string payload survives it.
  if (info$name %in% c("as.integer", "as.numeric", "as.double")) {
    out <- eval_args()
    for (kind in c("command", "eval", "sql", "path", "deser", "html", "url", "regex")) {
      out <- rc_taint_clear(out, kind)
    }
    return(out)
  }

  if (info$name %in% ctx$propagators) {
    return(eval_args())
  }

  fn <- if (isTRUE(info$method)) NULL else rc_find_function(ctx, info$name, ast)
  if (!is.null(fn)) {
    return(rc_call_function(ast, fn, args, env, ctx, depth))
  }

  rc_no_taint()
}

rc_find_source <- function(ctx, info) {
  if (isTRUE(info$method)) {
    return(NULL)
  }
  for (i in seq_len(nrow(ctx$sources))) {
    row <- ctx$sources[i, , drop = FALSE]
    if (rc_matches(info$name, info$pkg, row$name, row$pkg)) {
      return(list(only = row$only))
    }
  }
  NULL
}

rc_find_sanitizer <- function(ctx, info) {
  if (isTRUE(info$method)) {
    return(NULL)
  }
  for (i in seq_len(nrow(ctx$sanitizers))) {
    row <- ctx$sanitizers[i, , drop = FALSE]
    if (rc_matches(info$name, info$pkg, row$name, row$pkg)) {
      return(list(kind = row$kind))
    }
  }
  NULL
}

# Bind arguments to formals, analyse the callee with them, and return the
# taint of its last expression.
rc_call_function <- function(ast, fn, args, env, ctx, depth) {
  if (depth > 10L || fn$key %in% ctx$stack) {
    return(rc_no_taint())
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
      bound[[formal]] <- rc_eval(ast, args[[hit]]$id, env, ctx, depth + 1L)
    } else if (!is.null(fn$defaults[[formal]])) {
      bound[[formal]] <- rc_eval(ast, fn$defaults[[formal]], env, ctx, depth + 1L)
    } else {
      bound[[formal]] <- rc_no_taint()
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
    base[[name]] <- rc_taint_union(if (is.null(base[[name]])) rc_no_taint() else base[[name]],
                                   bound[[name]])
  }
  ctx$stack <- c(ctx$stack, fn$key)
  result <- rc_analyse_scope(fn$ast, fn$body, base, ctx, depth + 1L)
  ctx$stack <- setdiff(ctx$stack, fn$key)
  assign(signature, result$ret, envir = ctx$memo)
  result$ret
}

# Two passes over one scope. The first ignores order and is cheap; only when
# it finds something tainted does the second follow the control-flow graph,
# so that each sink is judged by what can reach it.
rc_analyse_scope <- function(ast, body, base, ctx, depth) {
  env <- base
  defs <- rc_collect_defs(ast, body)
  if (length(defs)) {
    for (pass in seq_len(8L)) {
      changed <- FALSE
      for (def in defs) {
        value <- rc_eval(ast, def$value, env, ctx, depth + 1L)
        if (!length(value$ids)) {
          next
        }
        old <- env[[def$var]]
        new <- if (is.null(old)) value else rc_taint_union(old, value)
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
  tainted <- any(vapply(env, function(t) length(t$ids) > 0L, logical(1L)))
  flow <- if (tainted) rc_flow(ast, body, base, ctx, depth) else NULL
  rc_walk(ast, body, function(ast, id) {
    rc_check_node(ast, id, rc_flow_at(ast, flow, id, env), ctx, depth)
  }, functions = FALSE)
  out <- if (is.null(flow)) env else flow$exit
  list(env = env, out = out, ret = rc_eval(ast, body, out, ctx, depth))
}

# A name tainted on any incoming path is tainted.
rc_env_join <- function(envs) {
  out <- list()
  for (env in envs) {
    for (name in names(env)) {
      out[[name]] <- if (is.null(out[[name]])) {
        env[[name]]
      } else {
        rc_taint_union(out[[name]], env[[name]])
      }
    }
  }
  out
}

rc_env_add <- function(ast, env, def, ctx, depth) {
  value <- rc_eval(ast, def$value, env, ctx, depth + 1L)
  if (length(value$ids)) {
    old <- env[[def$var]]
    env[[def$var]] <- if (is.null(old)) value else rc_taint_union(old, value)
  }
  env
}

# TRUE for `x <- v`, which replaces x; FALSE for `x[i] <- v`,
# `names(x) <- v` and `x <<- v`, which only add to it.
rc_replaces <- function(ast, id, def) {
  if (identical(def$op, "<<-") || identical(def$op, "->>")) {
    return(FALSE)
  }
  kids <- rc_kids(ast, id)
  op <- which(rc_tok(ast, kids) %in% c("LEFT_ASSIGN", "EQ_ASSIGN", "RIGHT_ASSIGN"))[[1L]]
  right <- identical(rc_tok(ast, kids[[op]]), "RIGHT_ASSIGN")
  target <- kids[[if (right) op + 1L else op - 1L]]
  inner <- rc_kids(ast, target)
  identical(rc_tok(ast, target), "SYMBOL") ||
    (length(inner) == 1L && rc_tok(ast, inner) %in% c("SYMBOL", "STR_CONST"))
}

# The environment a statement sees, and the one it leaves behind.
rc_flow_step <- function(ast, node, env, ctx, depth) {
  kids <- rc_kids(ast, node)
  toks <- rc_tok(ast, kids)
  if ("REPEAT" %in% toks) {
    return(list(seen = env, out = env))
  }
  root <- rc_node_exprs(ast, node)
  loop <- rc_loop_info(ast, node)
  if (!is.null(loop)) {
    env <- rc_env_add(ast, env, loop, ctx, depth)
  }
  own <- if (root == node) rc_assign_info(ast, node) else NULL
  if (!is.null(own) && is.na(own$var)) {
    own <- NULL
  }
  defs <- rc_collect_defs(ast, root)
  # assignments buried in the statement (a block passed to a call) may or
  # may not run, so they only ever add taint
  if (!is.null(own)) {
    defs <- defs[-1L]
  }
  for (def in defs) {
    env <- rc_env_add(ast, env, def, ctx, depth)
  }
  out <- env
  if (!is.null(own)) {
    if (rc_replaces(ast, node, own)) {
      out[[own$var]] <- rc_eval(ast, own$value, env, ctx, depth + 1L)
    } else {
      out <- rc_env_add(ast, env, own, ctx, depth)
    }
  }
  list(seen = env, out = out)
}

# Forward dataflow to a fixpoint over the scope's control-flow graph.
rc_flow <- function(ast, body, base, ctx, depth) {
  cfg <- rc_cfg(ast, body)
  preds <- split(cfg$edges$from, cfg$edges$to)
  after <- new.env(parent = emptyenv())
  seen <- new.env(parent = emptyenv())
  assign(as.character(rc_entry_node), base, envir = after)
  join <- function(key) {
    from <- as.character(preds[[key]])
    rc_env_join(mget(from, envir = after, ifnotfound = list(list())))
  }
  for (pass in seq_len(8L)) {
    changed <- FALSE
    for (node in cfg$nodes) {
      key <- as.character(node)
      step <- rc_flow_step(ast, node, join(key), ctx, depth)
      if (!identical(step$out, after[[key]])) {
        assign(key, step$out, envir = after)
        changed <- TRUE
      }
      assign(key, step$seen, envir = seen)
    }
    if (!changed) {
      break
    }
  }
  list(seen = seen, exit = join(as.character(rc_exit_node)))
}

# The environment of the nearest enclosing statement; `loose` for anything
# the graph does not cover.
rc_flow_at <- function(ast, flow, id, loose) {
  if (is.null(flow)) {
    return(loose)
  }
  while (length(id) == 1L && !is.na(id) && id != 0L) {
    hit <- flow$seen[[as.character(id)]]
    if (!is.null(hit)) {
      return(hit)
    }
    id <- rc_parent(ast, id)
  }
  loose
}

# Sinks, package hygiene and secret literals are all per-node checks.
rc_check_node <- function(ast, id, env, ctx, depth) {
  if (!identical(rc_tok(ast, id), "expr")) {
    return(invisible(NULL))
  }
  rc_check_assignment(ast, id, ctx)
  if (!rc_is_call(ast, id)) {
    return(invisible(NULL))
  }
  info <- rc_callee(ast, id)
  if (is.null(info)) {
    return(invisible(NULL))
  }
  args <- rc_args(ast, id)

  rc_check_hygiene(ast, id, info, ctx)
  rc_check_secret_call(ast, id, info, args, ctx)
  rc_check_weak_hash(ast, id, info, args, ctx)
  rc_check_patterns(ast, id, info, args, ctx)
  if (identical(info$name, ".Call")) {
    rc_check_dotcall(ast, id, args, env, ctx, depth)
  }

  # rc_matches() wants the names equal, so only the sinks of this call's
  # name can match (a context built without the index tries them all)
  rows <- if (is.null(ctx$sink_rows)) {
    seq_len(nrow(ctx$sinks))
  } else if (is.character(info$name) && length(info$name) == 1L && !is.na(info$name)) {
    ctx$sink_rows[[info$name]]
  }
  for (i in rows) {
    sink <- ctx$sinks[i, , drop = FALSE]
    if (!rc_matches(info$name, info$pkg, sink$name, sink$pkg)) {
      next
    }
    kind <- unname(rc_rule_kind()[sink$rule])
    # Sink arguments: positions, argument names, or `*` for every argument.
    want <- strsplit(sink$args, ",", fixed = TRUE)[[1L]]
    targets <- list()
    for (w in want) {
      if (identical(w, "*")) {
        targets <- c(targets, lapply(args, function(a) a$id))
      } else if (grepl("^[0-9]+$", w)) {
        targets <- c(targets, list(rc_arg(args, as.integer(w))))
      } else {
        targets <- c(targets, list(rc_arg(args, name = w)))
      }
    }
    hit <- NULL
    for (arg in targets) {
      if (is.null(arg)) {
        next
      }
      taint <- rc_eval(ast, arg, env, ctx, depth + 1L)
      if (rc_is_tainted(taint, kind)) {
        hit <- list(taint = taint, arg = arg)
        break
      }
    }
    if (identical(sink$rule, "RC1012") && is.null(hit)) {
      arg <- rc_arg(args, 2L, "tmpdir")
      dir <- rc_string(ast, arg)
      if (!is.na(dir) && dir %in% c("/tmp", "/var/tmp", "/dev/shm")) {
        hit <- list(taint = rc_taint(ids = id), arg = arg)
      }
    }
    if (identical(sink$rule, "RC1002") && is.null(hit)) {
      for (arg in args) {
        inner <- rc_callee(ast, arg$id)
        if (!is.null(inner) && identical(inner$name, "parse")) {
          hit <- list(taint = rc_taint(ids = arg$id), arg = arg)
          break
        }
      }
    }
    if (!is.null(hit)) {
      rc_add_finding(
        ast, ctx, sink$rule, id,
        sprintf("%s reaches %s()", rc_rule_label(sink$rule), sink$name),
        source = if (length(hit$taint$ids)) hit$taint$ids[[1L]] else NA_integer_
      )
    }
  }
  invisible(NULL)
}

rc_rule_label <- function(rule) {
  switch(rule,
    RC1001 = "Untrusted input",
    RC1002 = "Untrusted input",
    RC1003 = "Untrusted input",
    RC1004 = "Untrusted path",
    RC1005 = "Untrusted serialized data",
    rule
  )
}

rc_literal <- function(ast, id) {
  if (is.null(id)) {
    return(NA_character_)
  }
  tok <- rc_tok(ast, id)
  if (tok %in% c("NUM_CONST", "STR_CONST", "TRUE_CONST", "FALSE_CONST",
                 "NULL_CONST")) {
    return(rc_txt(ast, id))
  }
  kids <- rc_kids(ast, id)
  if (length(kids) == 1L) {
    return(rc_literal(ast, kids[[1L]]))
  }
  NA_character_
}

# Direct checks that do not need taint: a disabled TLS check, a world-writable
# mode, a predictable RNG for a secret, and a shared temporary directory.
rc_check_patterns <- function(ast, id, info, args, ctx) {
  if (isTRUE(info$method)) {
    return(invisible(NULL))
  }
  if (rc_matches(info$name, info$pkg, "config", "httr") ||
        rc_matches(info$name, info$pkg, "curl_fetch_memory", "curl") ||
        rc_matches(info$name, info$pkg, "curl", "curl")) {
    for (flag in c("ssl_verifypeer", "ssl_verifyhost")) {
      value <- rc_literal(ast, rc_arg(args, name = flag))
      if (!is.na(value) && toupper(value) %in% c("0", "FALSE", "F")) {
        rc_add_finding(ast, ctx, "RC1010", id,
                       sprintf("%s = %s disables certificate validation", flag, value))
        break
      }
    }
  }
  if (rc_matches(info$name, info$pkg, "Sys.chmod", "base")) {
    mode <- rc_literal(ast, rc_arg(args, 2L, "mode"))
    if (!is.na(mode) && gsub("\"|'", "", mode) %in% c("0777", "777")) {
      rc_add_finding(ast, ctx, "RC1013", id,
                     "Sys.chmod() makes the file world-writable")
    }
  }
  invisible(NULL)
}

rc_check_hygiene <- function(ast, id, info, ctx) {
  if (!rc_package_code(ctx, ast$file) || isTRUE(info$method)) {
    return(invisible(NULL))
  }
  rule <- NULL
  if (rc_matches(info$name, info$pkg, "setwd", "base")) {
    rule <- "RC2001"
  } else if (rc_matches(info$name, info$pkg, "library", "base") ||
               rc_matches(info$name, info$pkg, "require", "base")) {
    rule <- "RC2002"
  } else if (rc_matches(info$name, info$pkg, "attach", "base")) {
    rule <- "RC2003"
  }
  if (!is.null(rule)) {
    rc_add_finding(ast, ctx, rule, id, sprintf("%s() in package code", info$name))
  }
  invisible(NULL)
}

rc_check_weak_hash <- function(ast, id, info, args, ctx) {
  if (isTRUE(info$method)) {
    return(invisible(NULL))
  }
  weak <- c("md5", "sha1", "crc32")
  hit <- rc_matches(info$name, info$pkg, "md5sum", "tools") ||
    rc_matches(info$name, info$pkg, "md5", "openssl") ||
    rc_matches(info$name, info$pkg, "sha1", "openssl")
  if (!hit && rc_matches(info$name, info$pkg, "digest", NA)) {
    algo <- tolower(rc_string(ast, rc_arg(args, 2L, "algo")))
    hit <- !is.na(algo) && algo %in% weak
  }
  if (hit) {
    rc_add_finding(ast, ctx, "RC1007", id,
                   sprintf("%s() uses a broken hash algorithm", info$name))
  }
  invisible(NULL)
}

rc_check_secret_call <- function(ast, id, info, args, ctx) {
  if (!identical(info$name, "Sys.setenv") || isTRUE(info$method)) {
    return(invisible(NULL))
  }
  for (arg in args) {
    if (!nzchar(arg$name) || !rc_secret_name(arg$name)) {
      next
    }
    value <- rc_string(ast, arg$id)
    if (!is.na(value) && rc_secret_value(value)) {
      rc_add_finding(ast, ctx, "RC1006", id,
                     sprintf("Credential literal assigned to %s", arg$name))
    }
  }
  invisible(NULL)
}

rc_secret_name <- function(name) {
  grepl("(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|auth)",
        name, ignore.case = TRUE)
}

rc_secret_value <- function(value) {
  pattern <- "^(x+|<.*>|\\$\\{.*\\}|change|replace|example|dummy|test|your|placeholder)"
  nchar(value) >= 8L && !grepl(pattern, value, ignore.case = TRUE)
}

# Secret literals assigned outside Sys.setenv(), and <<- hygiene.
rc_check_assignment <- function(ast, id, ctx) {
  def <- rc_assign_info(ast, id)
  if (is.null(def) || is.na(def$var)) {
    return(invisible(NULL))
  }
  if (identical(def$op, "<<-") && rc_package_code(ctx, ast$file)) {
    rc_add_finding(ast, ctx, "RC2004", id,
                   sprintf("<<- assigns %s in an enclosing environment", def$var))
  }
  if (!rc_secret_name(def$var)) {
    return(invisible(NULL))
  }
  if (rc_is_call(ast, def$value)) {
    info <- rc_callee(ast, def$value)
    if (!is.null(info) && info$name %in% c("sample", "runif", "rnorm")) {
      rc_add_finding(ast, ctx, "RC1011", id,
                     sprintf("%s() builds a secret in %s", info$name, def$var))
      return(invisible(NULL))
    }
  }
  value <- rc_string(ast, def$value)
  if (!is.na(value) && rc_secret_value(value)) {
    rc_add_finding(ast, ctx, "RC1006", id,
                   sprintf("Credential literal assigned to %s", def$var))
  }
  invisible(NULL)
}
