"""Bounded static evidence for positive CLI flags, credentials and local restrictions in npm bins."""

import ast
import bisect
import posixpath
import re
from collections import Counter, deque
from dataclasses import dataclass
from itertools import islice, pairwise
from pathlib import PurePosixPath

from .cli_options import (
    declared_options,
    env_switch,
    option_notes,
    positional_defaults,
    yargs_tables,
)
from .js_analysis import _lex, _literal, _parts

ID = r"[A-Za-z_$][A-Za-z0-9_$]*"
FLAG = r"--[a-zA-Z][a-zA-Z0-9-]{0,63}"
_MAX_MODULE_BYTES = 4 << 20
_MAX_TOTAL_BYTES = 8 << 20
_MAX_MODULES = 64
_MAX_TOKENS = 1_500_000
_COMMON_ENV_VARS = frozenset(
    {
        "NODE_ENV",
        "NODE_OPTIONS",
        "PATH",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "XDG_CONFIG_HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "PWD",
        "TERM",
        "LANG",
        "LC_ALL",
        "TZ",
        "CI",
        "NO_COLOR",
        "FORCE_COLOR",
        "DEBUG",
    }
)


def _dedup_ev(evidence):
    unique = []
    seen = set()
    for loc in evidence:
        key = (loc["member"], loc["line"], loc["column"])
        if key not in seen:
            seen.add(key)
            unique.append(loc)
    return unique


def _camel_case(flag: str) -> str:
    return re.sub(r"-([a-zA-Z])", lambda m: m[1].upper(), flag.lstrip("-"))


class Module:
    """Token-normalized syntax with bounded string literals and original line/column numbers."""

    def __init__(self, path, data):
        tokens, self.pairs = _lex(data.tobytes().decode(), max_tokens=_MAX_TOKENS)
        self.path = str(path)
        self.tokens = tokens
        words, self.offsets, self.lines, self.columns = [], [], [], []
        pos = 0
        for token in tokens:
            value = token.text
            if value.startswith(("'", '"', "`", "/")) and len(value) > 1:
                literal = _literal(token)
                value = (
                    '"' + literal + '"'
                    if literal
                    and re.fullmatch(
                        r"[\w./@:-]{1,160}|--[a-zA-Z][a-zA-Z0-9-]{0,63} <[\w|-]{1,64}>",
                        literal,
                    )
                    else '"#"'
                )
            self.offsets.append(pos)
            self.lines.append(token.line)
            self.columns.append(token.column)
            words.append(value)
            pos += len(value) + 1
        self.code = " ".join(words)

    def evidence(self, match):
        if isinstance(match, int):
            index = max(0, min(match, len(self.lines) - 1))
        else:
            index = bisect.bisect_right(self.offsets, match.start()) - 1
        return {
            "member": self.path,
            "line": self.lines[index],
            "column": self.columns[index],
            "layer": "static",
        }

    def block(self, pattern):
        """Accept only a matched brace-delimited body, preserving original offsets."""
        match = re.search(pattern, self.code)
        if not match:
            return None
        opening = bisect.bisect_left(self.offsets, match.end() - 1)
        closing = self.pairs.get(opening)
        if closing is not None:
            return match, match.end(), self.offsets[closing]
        return None

    def relative_imports(self):
        """Return bounded relative ESM/CJS specifiers referenced by this module."""
        tokens = self.tokens
        specs = []
        seen = set()
        n = len(tokens)
        for i, tok in enumerate(tokens):
            spec = None
            if tok.text in {"from", "import"} and i + 1 < n:
                lit = _literal(tokens[i + 1])
                if lit and lit.startswith(("./", "../")):
                    spec = lit
            elif (
                tok.text in {"import", "require"}
                and i + 3 < n
                and tokens[i + 1].text == "("
                and tokens[i + 3].text == ")"
            ):
                lit = _literal(tokens[i + 2])
                if lit and lit.startswith(("./", "../")):
                    spec = lit
            if spec and spec not in seen:
                seen.add(spec)
                specs.append(spec)
                if len(specs) >= 64:
                    break
        return specs


def _is_reject_stmt(tokens, pairs, idx, limit):
    """Return (True, reject_token_idx) for an unconditional exit/throw statement or block."""
    if idx >= limit:
        return False, None
    if tokens[idx].text == "{":
        close = pairs.get(idx)
        if close is None:
            return False, None
        limit = min(limit, close)
        idx += 1
    for _ in range(16):
        # Skip flat logging/usage calls such as `console.error(...)` or `log(...)`
        if (
            idx + 2 < limit
            and re.fullmatch(ID, tokens[idx].text)
            and not (
                idx + 3 < limit
                and tokens[idx].text == "process"
                and tokens[idx + 1].text == "."
                and tokens[idx + 2].text == "exit"
            )
            and tokens[idx].text not in {"if", "for", "while", "switch", "try", "throw", "return"}
        ):
            scan = idx
            while scan + 1 < limit and tokens[scan + 1].text == "." and re.fullmatch(ID, tokens[scan + 2].text if scan + 2 < limit else ""):
                scan += 2
            if scan + 1 < limit and tokens[scan + 1].text == "(":
                close = pairs.get(scan + 1)
                if close is None:
                    return False, None
                idx = close + 1
                if idx < limit and tokens[idx].text in {";", ","}:
                    idx += 1
                continue
        break
    if idx < limit and tokens[idx].text == "return":
        idx += 1
    if (
        idx + 5 < limit
        and tokens[idx].text == "process"
        and tokens[idx + 1].text == "."
        and tokens[idx + 2].text == "exit"
        and tokens[idx + 3].text == "("
        and re.fullmatch(r"[1-9][0-9]?", tokens[idx + 4].text)
        and tokens[idx + 5].text == ")"
    ):
        return True, idx
    if (
        idx + 3 < limit
        and tokens[idx].text == "throw"
        and tokens[idx + 1].text == "new"
        and re.fullmatch(r"(?:[A-Z][A-Za-z0-9]*)?Error", tokens[idx + 2].text)
        and tokens[idx + 3].text == "("
    ):
        return True, idx
    return False, None


def _statement_end(tokens, pairs, start, limit):
    i = start
    while i < limit:
        if tokens[i].text in {";", "}"}:
            return i
        i = pairs.get(i, i) + 1
    return limit


def _iter_if_statements(tokens, pairs):
    """Yield (if_idx, cond_open, cond_close, body_start, body_end)."""
    n = len(tokens)
    for i in range(n - 3):
        if tokens[i].text != "if" or tokens[i + 1].text != "(":
            continue
        cond_close = pairs.get(i + 1)
        if cond_close is None or cond_close + 1 >= n:
            continue
        body_start = cond_close + 1
        if tokens[body_start].text == "{":
            body_end = pairs.get(body_start)
            if body_end is None:
                continue
            yield i, i + 1, cond_close, body_start, body_end + 1
        else:
            body_end = _statement_end(tokens, pairs, body_start, min(n, body_start + 64))
            yield i, i + 1, cond_close, body_start, body_end


def _split_top_or(tokens, pairs, start, end):
    """Split token range [start, end) on top-level `||`."""
    parts = []
    cur = start
    i = start
    while i < end:
        if (
            i + 1 < end
            and tokens[i].text == "|"
            and tokens[i + 1].text == "|"
        ):
            parts.append((cur, i))
            i += 2
            cur = i
            continue
        i = pairs.get(i, i) + 1
    parts.append((cur, end))
    return parts


def _direct(module):
    # Keep the flag and enforcement in one binding scope. Only a simple top-level
    # immutable argv binding and an immediately adjacent guard qualify.
    pattern = (
        rf'const (?P<var>{ID}) = process \. argv \. includes \( "(?P<flag>{FLAG})" \) ; '
        rf'if \( (?P<neg>! )?(?P=var) \) (?:\{{ )?'
        rf'(?P<effect>throw new Error \(|(?:{ID} \. )+(?:registerTool|tool) \( "(?P<tool>[\w.-]+)")'
    )
    for m in re.finditer(pattern, module.code):
        if module.code.count("{", 0, m.start()) != module.code.count("}", 0, m.start()):
            continue
        flag = m["flag"]
        if m["tool"]:
            mode = "Set" if m["neg"] else "Omit"
            condition = f"{mode} {flag} to skip the guarded registration of {m['tool']}; verify the deployed inventory."
        elif m["neg"]:
            condition = f"Supply {flag} to pass the explicit startup argument check."
        else:
            condition = f"Omit {flag} to avoid the explicit startup rejection."
        guard = re.compile(r"if \(").search(module.code, m.start(), m.end())
        yield condition, [module.evidence(m), module.evidence(guard)]


def _relative(module, relative, read):
    base = posixpath.dirname(module.path)
    joined = posixpath.normpath(posixpath.join(base, relative))
    in_package = module.path.startswith("package/")
    for suffix in ("", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", "/index.js", "/index.mjs", "/index.cjs"):
        candidate = PurePosixPath(joined + suffix)
        if in_package and not candidate.is_relative_to("package"):
            continue
        if not in_package and (candidate.is_absolute() or ".." in candidate.parts):
            continue
        loaded = read(candidate)
        if loaded is not None:
            return loaded
    return None


def _directory_filter(module, name, read):
    """Resolve the helper and inspect selection and containment in its return path."""
    binding = re.search(
        rf'import \{{ [^{{}};]*?(?<![\w$]){re.escape(name)}(?![\w$])[^{{}};]*? \}} from "(\.[./\w-]+)"',
        module.code,
    )
    if not binding:
        return
    helper = _relative(module, binding[1], read)
    body = helper and helper.block(rf"export function {re.escape(name)} \( ({ID}) , ({ID}) \) \{{")
    if not body:
        return
    head, begin, end = body
    collection, allowed = map(re.escape, head.groups())
    selection = re.compile(
        rf"for \( const ({ID}) of {collection} \) \{{ const ({ID}) = ({ID}) \( \1 , {allowed} \)"
    ).search(helper.code, begin, end)
    if not selection:
        return
    root, inside, predicate = map(re.escape, selection.groups())
    retain = re.compile(rf"if \( {inside} \) ({ID}) \. add \( {root} \)").search(
        helper.code, selection.end(), end
    )
    if not retain or not re.compile(
        rf"return \{{ {ID} : \[ \.\.\. {re.escape(retain[1])} \]"
    ).search(helper.code, retain.end(), end):
        return
    pred_import = re.search(rf'import \{{ {predicate} \}} from "(\.[./\w-]+)"', helper.code)
    impl = pred_import and _relative(helper, pred_import[1], read)
    bounds = impl and impl.block(rf"export function {predicate} \( {ID} , {ID} \) \{{")
    if not bounds:
        return
    check = re.compile(
        rf"const ({ID}) = ({ID}) \. endsWith \( path \. sep \) \? \2 : \2 \+ path \. sep ; return {ID} \. startsWith \( \1 \)"
    ).search(impl.code, bounds[1], bounds[2])
    if check:
        return [
            module.evidence(binding),
            helper.evidence(selection),
            helper.evidence(retain),
            impl.evidence(check),
        ]


def _commander(module):
    """A required option with no default, on the same imported parser that parses argv."""
    pattern = (
        rf'import \{{ Command(?: as ({ID}))? \}} from "commander" ; '
        rf"const ({ID}) = new ({ID}) \( \) ; "
    )
    for binding in re.finditer(pattern, module.code):
        constructor, cli, used = binding.groups()
        if used != (constructor or "Command"):
            continue
        # Direct statements only. Stop at helpers, reassignment or other control flow.
        cursor = binding.end()
        options = []
        receiver = re.escape(cli)
        option = re.compile(
            rf'{receiver} \. requiredOption \( "({FLAG}) <[\w-]+>"(?: , "[^"]*")? \) ; '
        )
        while len(options) < 32 and (record := option.match(module.code, cursor)):
            options.append(record)
            cursor = record.end()
        parse = re.compile(rf"{receiver} \. parse(?:Async)? \( (?:process \. argv )?\)").match(
            module.code, cursor
        )
        if options and parse:
            for record in options:
                yield (
                    f"Provide a value for {record[1]} when starting this CLI.",
                    [module.evidence(binding), module.evidence(record), module.evidence(parse)],
                )


# The exit must be an unconditional statement of the guarded branch.
_REJECT = (
    r"(?:\{ )?(?:console \. error \( \"[^\"]*\" \) ; )?"
    r"(?:throw new Error \(|process \. exit \( [1-9] \))"
)


def _commander_chains(module):
    """Yield (parser_var, opts_var, opts_match, flags_dict) for Commander .parse(process.argv) chains."""
    code = module.code
    for binding in re.finditer(rf"const ({ID}) = ({ID}) \. opts \( \) ;", code):
        options_var, parser_var = binding.groups()
        chain = re.search(rf"const {re.escape(parser_var)} = new Command \( \) ", code[: binding.start()])
        if not chain:
            continue
        cursor = chain.end()
        flags = {}
        method = None
        arguments = ""
        while (method := re.compile(r"\. (" + ID + r") \(").match(code, cursor)):
            opening = bisect.bisect_left(module.offsets, method.end() - 1)
            closing = module.pairs.get(opening)
            if closing is None:
                break
            arguments = code[method.end() : module.offsets[closing]].strip()
            opt = re.match(rf'"({FLAG})(?: <[\w|-]+>)?"', arguments)
            if method[1] == "option" and opt:
                field = _camel_case(opt[1])
                flags[field] = (opt[1], method)
            if method[1] == "parse" and arguments == "process . argv":
                break
            cursor = module.offsets[closing] + 2
        if method and method[1] == "parse" and arguments == "process . argv" and flags:
            yield parser_var, options_var, binding, flags


def _enum_checks(module):
    code = module.code
    values = r'"[a-zA-Z0-9_-]{1,48}"'
    allowlist = rf"const ({ID}) = \[ ({values}(?: , {values}){{1,31}}) \] ;"
    chains = list(_commander_chains(module))
    for declared in islice(re.finditer(allowlist, code), 32):
        name = re.escape(declared[1])
        guarded = rf"if \( ! {name} \. includes \( ({ID}(?: \. {ID})?) \) \) " + _REJECT
        for guard in islice(re.compile(guarded).finditer(code, declared.end()), 16):
            operand = guard[1]
            if " . " in operand:
                options, property_name = operand.split(" . ")
                matched = next(
                    (
                        (binding, flags[property_name], method)
                        for _, opts_var, binding, flags in chains
                        if opts_var == options and property_name in flags
                        for method in [binding]
                    ),
                    None,
                )
                if not matched:
                    continue
                binding, (switch, parse_match), _ = matched
                parse_call = re.search(r"\. parse \( process \. argv \)", code[parse_match.start() : binding.start()])
                trace = [parse_match, parse_call or parse_match, binding]
            else:
                assignments = re.compile(
                    rf'if \( ({ID}) = = = "({FLAG})" \) \{{ {re.escape(operand)} = ({ID}) \[ \+ \+ ({ID}) \] ;'
                )
                assign = next(
                    reversed(list(assignments.finditer(code, declared.end(), guard.start()))), None
                )
                if not assign:
                    continue
                arg, switch, args, index = assign.groups()
                headers = list(
                    re.finditer(rf"function ({ID}) \( {re.escape(args)} \) \{{", code[: assign.start()])
                )
                if not headers:
                    continue
                head = headers[-1]
                brace = bisect.bisect_left(module.offsets, head.end() - 1)
                if module.offsets[module.pairs[brace]] < guard.end():
                    continue
                read = re.compile(
                    rf"const {re.escape(arg)} = {re.escape(args)} \[ {re.escape(index)} \] ;"
                ).search(code, head.end(), assign.start())
                argv = re.search(rf"({ID}) = process \. argv \. slice \( 2 \)", code)
                call = argv and re.compile(rf"{re.escape(head[1])} \( {re.escape(argv[1])} \)").search(
                    code, argv.end()
                )
                if not read or not call:
                    continue
                trace = [argv, call, read, assign]
            choices = ", ".join(re.findall(values, declared[2])).replace('"', "")
            yield (
                f"When supplying {switch}, choose one of {choices} to pass the value check.",
                [module.evidence(m) for m in [*trace, declared, guard]],
            )


def _cross_option_compatibility(module):
    """Detect Commander cross-option incompatibilities that reject incompatible flag combinations."""
    tokens, pairs = module.tokens, module.pairs
    chains = list(_commander_chains(module))
    if not chains:
        return
    n = len(tokens)
    for parser_var, opts_var, opts_binding, flags in chains:
        opts_tok_start = bisect.bisect_right(module.offsets, opts_binding.end()) - 1
        # Map derived local aliases back to Commander option fields:
        # e.g. `const T = opts.transport || "stdio"`, `const passedPort = parser.getOptionValueSource("port") === "cli"`,
        # `const exp = opts.experimental === true || opts.researchPreview === true`.
        var_to_field = {}
        for i in range(opts_tok_start, min(n - 6, opts_tok_start + 300)):
            if tokens[i].text == "const" and i + 2 < n and tokens[i + 2].text == "=":
                alias = tokens[i + 1].text
                stmt_end = _statement_end(tokens, pairs, i + 3, min(n, i + 32))
                slice_toks = tokens[i + 3 : stmt_end]
                for k, tok in enumerate(slice_toks):
                    if (
                        k + 2 < len(slice_toks)
                        and tok.text == opts_var
                        and slice_toks[k + 1].text == "."
                        and slice_toks[k + 2].text in flags
                    ):
                        var_to_field.setdefault(alias, slice_toks[k + 2].text)
                        break
                    if (
                        k + 4 < len(slice_toks)
                        and tok.text == parser_var
                        and slice_toks[k + 1].text == "."
                        and slice_toks[k + 2].text == "getOptionValueSource"
                        and slice_toks[k + 3].text == "("
                        and (lit := _literal(slice_toks[k + 4])) in flags
                    ):
                        var_to_field.setdefault(alias, lit)
                        break

        for if_idx, cond_open, cond_close, body_start, body_end in _iter_if_statements(tokens, pairs):
            if if_idx <= opts_tok_start:
                continue
            rejected, reject_idx = _is_reject_stmt(tokens, pairs, body_start, body_end)
            if not rejected:
                continue
            cond = tokens[cond_open + 1 : cond_close]
            terms = []
            cur = []
            idx = 0
            while idx < len(cond):
                if idx + 1 < len(cond) and cond[idx].text == "&" and cond[idx + 1].text == "&":
                    terms.append(cur)
                    cur = []
                    idx += 2
                else:
                    cur.append(cond[idx])
                    idx += 1
            terms.append(cur)
            if len(terms) != 2:
                continue
            eq_term = None
            bool_terms = []
            for term in terms:
                if (
                    len(term) == 7
                    and term[0].text == opts_var
                    and term[1].text == "."
                    and term[2].text in flags
                    and term[3].text in {"=", "!"}
                    and term[4].text == "="
                    and term[5].text == "="
                    and (lit := _literal(term[6])) is not None
                ):
                    eq_term = (term[2].text, term[3].text == "=", lit)
                elif (
                    len(term) == 5
                    and term[0].text in var_to_field
                    and term[1].text in {"=", "!"}
                    and term[2].text == "="
                    and term[3].text == "="
                    and (lit := _literal(term[4])) is not None
                ):
                    eq_term = (var_to_field[term[0].text], term[1].text == "=", lit)
                elif (
                    len(term) == 3
                    and term[0].text == opts_var
                    and term[1].text == "."
                    and term[2].text in flags
                ):
                    bool_terms.append(term[2].text)
                elif len(term) == 1 and term[0].text in var_to_field:
                    bool_terms.append(var_to_field[term[0].text])
            if eq_term and len(bool_terms) == 1 and eq_term[0] != bool_terms[0]:
                f1, is_eq, val = eq_term
                flag1, opt1 = flags[f1]
                flag2, opt2 = flags[bool_terms[0]]
                cond_msg = (
                    f"Do not combine {flag2} when {flag1} is {val}; incompatible options exit at startup."
                    if is_eq
                    else f"Only supply {flag2} when {flag1} is {val}; incompatible options exit at startup."
                )
                yield (
                    cond_msg,
                    [
                        module.evidence(opt1),
                        module.evidence(opt2),
                        module.evidence(opts_binding),
                        module.evidence(if_idx),
                        module.evidence(reject_idx),
                    ],
                )
            elif len(bool_terms) == 2 and bool_terms[0] != bool_terms[1]:
                flag1, opt1 = flags[bool_terms[0]]
                flag2, opt2 = flags[bool_terms[1]]
                yield (
                    f"Do not combine {flag1} and {flag2}; mutually exclusive options exit at startup.",
                    [
                        module.evidence(opt1),
                        module.evidence(opt2),
                        module.evidence(opts_binding),
                        module.evidence(if_idx),
                        module.evidence(reject_idx),
                    ],
                )


def _positional(module):
    pattern = (
        rf"const ({ID}) = process \. argv \. slice \( 2 \) ; "
        rf"if \( \1 \. length = = = 0 \) " + _REJECT
    )
    for match in re.finditer(pattern, module.code):
        if module.code.count("{", 0, match.start()) == module.code.count("}", 0, match.start()):
            yield "Supply at least one command-line argument to pass the startup check.", [
                module.evidence(match)
            ]


def _positional_transport_switch(module):
    """Detect `process.argv[2] || "default"` dispatched directly or via a helper into a switch with rejecting default."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    # List of (var_name, default_val, read_idx, fn_start_idx, fn_end_idx)
    targets = []
    # Map function name -> (param_name, fn_body_start, fn_body_end)
    fn_defs = {}
    for i in range(n - 6):
        if tokens[i].text == "function" and re.fullmatch(ID, tokens[i + 1].text) and tokens[i + 2].text == "(":
            p_close = pairs.get(i + 2)
            if p_close and p_close == i + 4 and re.fullmatch(ID, tokens[i + 3].text) and p_close + 1 < n and tokens[p_close + 1].text == "{":
                b_close = pairs.get(p_close + 1)
                if b_close:
                    fn_defs[tokens[i + 1].text] = (tokens[i + 3].text, p_close + 2, b_close)

    for i in range(n - 8):
        if (
            tokens[i].text == "process"
            and tokens[i + 1].text == "."
            and tokens[i + 2].text == "argv"
            and tokens[i + 3].text == "["
            and tokens[i + 4].text == "2"
            and tokens[i + 5].text == "]"
            and tokens[i + 6].text == "|"
            and tokens[i + 7].text == "|"
            and (default_val := _literal(tokens[i + 8])) is not None
        ):
            if i >= 2 and tokens[i - 1].text == "=" and re.fullmatch(ID, tokens[i - 2].text):
                targets.append((tokens[i - 2].text, default_val, i, 0, n))
            elif i >= 2 and tokens[i - 1].text == "(" and tokens[i - 2].text in fn_defs:
                param, b_start, b_end = fn_defs[tokens[i - 2].text]
                targets.append((param, default_val, i, b_start, b_end))
    if not targets:
        return
    for var_name, default_val, read_idx, scope_start, scope_end in targets:
        for i in range(scope_start, scope_end - 5):
            if (
                tokens[i].text == "switch"
                and tokens[i + 1].text == "("
                and tokens[i + 2].text == var_name
                and tokens[i + 3].text == ")"
                and tokens[i + 4].text == "{"
            ):
                sw_close = pairs.get(i + 4)
                if sw_close is None:
                    continue
                choices = []
                default_reject = None
                cursor = i + 5
                while cursor < sw_close:
                    if (
                        cursor + 2 < sw_close
                        and tokens[cursor].text == "case"
                        and tokens[cursor + 2].text == ":"
                        and (label := _literal(tokens[cursor + 1])) is not None
                    ):
                        if label not in choices:
                            choices.append(label)
                        cursor += 3
                        continue
                    if (
                        cursor + 1 < sw_close
                        and tokens[cursor].text == "default"
                        and tokens[cursor + 1].text == ":"
                    ):
                        ok, rej = _is_reject_stmt(tokens, pairs, cursor + 2, sw_close)
                        if ok:
                            default_reject = rej
                    cursor = pairs.get(cursor, cursor) + 1
                if len(choices) >= 2 and default_reject is not None:
                    yield (
                        f"When passing a positional argument (default: {default_val}), choose one of {', '.join(choices)} to avoid startup rejection.",
                        [
                            module.evidence(read_idx),
                            module.evidence(i),
                            module.evidence(default_reject),
                        ],
                    )


def _forwarded(entry, read):
    """Trace an argv parser returning an options object into a named ESM factory."""
    code = entry.code
    for imp in islice(re.finditer(rf'import \{{ ({ID}) \}} from "(\.[./\w-]+)"', code), 32):
        factory, relative = imp.groups()
        call = re.search(rf"(?<![\w$]){re.escape(factory)} \( {ID} , \{{ ([\w$ ,]+)", code)
        if not call:
            continue
        passed = {x.strip() for x in call[1].split(",")}
        target = _relative(entry, relative, read)
        if target is None:
            continue
        definition = target.block(rf"export function {re.escape(factory)} \( ({ID}) , ({ID}) = \{{ \}} \) \{{")
        if not definition:
            continue
        signature, start, end = definition
        dirs, options = map(re.escape, signature.groups())
        for parsed in re.finditer(rf"const \{{ ([\w$ ,]+) \}} = ({ID}) \( ({ID}) \)", code):
            keys, parser, argv = parsed.groups()
            if not re.search(rf"(?<![\w$]){re.escape(argv)} = process \. argv \. slice \( 2 \)", code):
                continue
            body = entry.block(rf"function {re.escape(parser)} \( ({ID}) \) \{{")
            if not body:
                continue
            head, begin, finish = body
            args = re.escape(head[1])
            for readarg in re.compile(rf"const ({ID}) = {args} \[ {ID} \]").finditer(code, begin, finish):
                parse = re.compile(
                    rf'if \( (?:{ID} & & )?{re.escape(readarg[1])} = = = "({FLAG})" \) \{{ ({ID}) \. ({ID}) = true ; \}}'
                )
                for flag in parse.finditer(code, readarg.end(), finish):
                    switch, obj, field = flag.groups()
                    if field not in passed or field not in keys.replace(",", " ").split():
                        continue
                    if not re.compile(rf"return {re.escape(obj)} ;").search(code, flag.end(), finish):
                        continue
                    prop = options + r" \. " + re.escape(field)
                    # Require the effect inside the positive branch, including the
                    # annotation test and removal on the actual registration result.
                    ro = re.compile(
                        rf"if \( {prop} \) \{{ const ({ID}) = ({ID}) \. registerTool \. bind \( \2 \) ; \2 \. registerTool = \( \( ({ID}) , ({ID}) , ({ID}) \) => \{{ const ({ID}) = \1 \( \3 , \4 , \5 \) ; if \( \4 \. annotations \? \. readOnlyHint ! = = true \) \6 \. remove \( \)"
                    ).search(target.code, start, end)
                    if ro:
                        yield (
                            f"For read-only use, set {switch} and verify that tools without readOnlyHint are absent.",
                            [
                                entry.evidence(flag),
                                entry.evidence(parsed),
                                entry.evidence(imp),
                                entry.evidence(call),
                                target.evidence(ro),
                            ],
                        )
                    fence = re.compile(rf"const ({ID}) = {prop} = = = true & & {dirs} \. length > 0 ;").search(
                        target.code, start, end
                    )
                    if fence:
                        restrict = re.compile(
                            rf"if \( ! {re.escape(fence[1])} \) return ({ID}) ; const \{{ ({ID}) , {ID} \}} = ({ID}) \( \1 , {dirs} \)"
                        ).search(target.code, fence.end(), end)
                        trace = restrict and _directory_filter(target, restrict[3], read)
                        if trace and re.compile(rf"return {re.escape(restrict[2])} ; \}}").search(
                            target.code, restrict.end(), end
                        ):
                            yield (
                                f"To restrict client Roots, supply explicit allowed directories and set {switch}; verify the deployed scope.",
                                [
                                    entry.evidence(flag),
                                    entry.evidence(parsed),
                                    entry.evidence(imp),
                                    entry.evidence(call),
                                    target.evidence(fence),
                                    target.evidence(restrict),
                                    *trace,
                                ],
                            )


def _object_entries(tokens, pairs, brace_idx):
    """Yield (key_str, key_idx, val_start, val_end) for top-level entries of `{ ... }`."""
    close = pairs.get(brace_idx)
    if close is None:
        return
    i = brace_idx + 1
    while i < close:
        key_str = _literal(tokens[i]) or (tokens[i].text if re.fullmatch(ID, tokens[i].text) else None)
        if key_str is None:
            i = pairs.get(i, i) + 1
            continue
        if i + 1 < close and tokens[i + 1].text == ":":
            val_start = i + 2
            val_end = val_start
            while val_end < close and tokens[val_end].text != ",":
                val_end = pairs.get(val_end, val_end) + 1
            yield key_str, i, val_start, val_end
            i = val_end + 1
        elif i + 1 < close and tokens[i + 1].text in {",", "}"}:
            yield key_str, i, i, i + 1
            i += 2
        else:
            i = pairs.get(i, i) + 1


def _array_literals(tokens, pairs, bracket_idx):
    """Return list of string literals from `["a", "b"]` or None."""
    close = pairs.get(bracket_idx)
    if close is None:
        return None
    items = []
    i = bracket_idx + 1
    while i < close:
        lit = _literal(tokens[i])
        if lit is not None:
            items.append(lit)
        elif tokens[i].text != ",":
            return None
        i += 1
    return items or None


def _yargs_analysis(module):
    """Extract yargs required/choices/conflicts conditions and parsed option flag bindings."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    conditions = []
    bindings = []
    for i in range(n - 3):
        if tokens[i].text != "yargs":
            continue
        if i > 0 and tokens[i - 1].text in {"from", "import", "."}:
            continue
        # Walk chained `.method(...)` / `.argv` starting at yargs(...) or yargs.option(...)
        cursor = i + 1
        if cursor < n and tokens[cursor].text == "(":
            c = pairs.get(cursor)
            if c is None:
                continue
            cursor = c + 1
        chain_parsed = False
        pending = []
        chain_flags = []
        while cursor + 2 < n and tokens[cursor].text == ".":
            method_idx = cursor + 1
            method = tokens[method_idx].text
            if method == "argv":
                chain_parsed = True
                cursor += 2
                break
            if tokens[method_idx + 1].text != "(":
                break
            arg_open = method_idx + 1
            arg_close = pairs.get(arg_open)
            if arg_close is None:
                break
            if method in {"parse", "parseSync", "parseAsync"}:
                chain_parsed = True
            elif method in {"option", "options"} and arg_open + 1 < arg_close:
                first_lit = _literal(tokens[arg_open + 1])
                if method == "option" and first_lit and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", first_lit):
                    flag = "--" + first_lit.lstrip("-")
                    chain_flags.append((flag, {first_lit, _camel_case(flag)}, arg_open + 1))
                    # Inspect optional config object `{ demandOption: true, choices: [...] }`
                    if (
                        arg_open + 3 < arg_close
                        and tokens[arg_open + 2].text == ","
                        and tokens[arg_open + 3].text == "{"
                    ):
                        for k_str, k_idx, v_start, v_end in _object_entries(tokens, pairs, arg_open + 3):
                            if k_str == "demandOption" and v_start < v_end and tokens[v_start].text == "true":
                                pending.append((f"Provide a value for {flag} when starting this CLI.", [module.evidence(i), module.evidence(k_idx)]))
                            elif k_str == "choices" and v_start < v_end and tokens[v_start].text == "[":
                                vals = _array_literals(tokens, pairs, v_start)
                                if vals and len(vals) >= 2:
                                    pending.append((f"When supplying {flag}, choose one of {', '.join(vals)} to pass the value check.", [module.evidence(i), module.evidence(k_idx)]))
                elif tokens[arg_open + 1].text == "{":
                    for opt_name, opt_idx, ov_start, ov_end in _object_entries(tokens, pairs, arg_open + 1):
                        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", opt_name):
                            continue
                        flag = "--" + opt_name.lstrip("-")
                        chain_flags.append((flag, {opt_name, _camel_case(flag)}, opt_idx))
                        if ov_start < ov_end and tokens[ov_start].text == "{":
                            for k_str, k_idx, v_start, v_end in _object_entries(tokens, pairs, ov_start):
                                if k_str == "demandOption" and v_start < v_end and tokens[v_start].text == "true":
                                    pending.append((f"Provide a value for {flag} when starting this CLI.", [module.evidence(i), module.evidence(k_idx)]))
                                elif k_str == "choices" and v_start < v_end and tokens[v_start].text == "[":
                                    vals = _array_literals(tokens, pairs, v_start)
                                    if vals and len(vals) >= 2:
                                        pending.append((f"When supplying {flag}, choose one of {', '.join(vals)} to pass the value check.", [module.evidence(i), module.evidence(k_idx)]))
            elif method == "demandOption" and arg_open + 1 < arg_close:
                if (lit := _literal(tokens[arg_open + 1])) and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", lit):
                    flag = "--" + lit.lstrip("-")
                    pending.append((f"Provide a value for {flag} when starting this CLI.", [module.evidence(i), module.evidence(arg_open + 1)]))
                elif tokens[arg_open + 1].text == "[":
                    for lit in _array_literals(tokens, pairs, arg_open + 1) or ():
                        if re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", lit):
                            flag = "--" + lit.lstrip("-")
                            pending.append((f"Provide a value for {flag} when starting this CLI.", [module.evidence(i), module.evidence(arg_open + 1)]))
            elif method == "choices" and arg_open + 3 < arg_close:
                if (
                    (lit := _literal(tokens[arg_open + 1]))
                    and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", lit)
                    and tokens[arg_open + 2].text == ","
                    and tokens[arg_open + 3].text == "["
                ):
                    vals = _array_literals(tokens, pairs, arg_open + 3)
                    if vals and len(vals) >= 2:
                        flag = "--" + lit.lstrip("-")
                        pending.append((f"When supplying {flag}, choose one of {', '.join(vals)} to pass the value check.", [module.evidence(i), module.evidence(arg_open + 1)]))
            elif method == "conflicts" and arg_open + 3 < arg_close:
                a = _literal(tokens[arg_open + 1])
                b = _literal(tokens[arg_open + 3]) if tokens[arg_open + 2].text == "," else None
                if a and b and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", a) and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", b):
                    fa, fb = "--" + a.lstrip("-"), "--" + b.lstrip("-")
                    pending.append((f"Do not combine {fa} and {fb}; mutually exclusive options exit at startup.", [module.evidence(i), module.evidence(arg_open + 1)]))
            cursor = arg_close + 1
        if chain_parsed:
            conditions.extend(pending)
            bindings.extend(chain_flags)
    return conditions, bindings


def _node_parse_args_analysis(module):
    """Extract `node:util` `parseArgs({ options: { ... } })` flag bindings and positional checks."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    has_import = any(
        tokens[i].text == "parseArgs"
        and (
            _literal(tokens[k]) in {"node:util", "util"}
            for k in range(i + 1, min(n, i + 12))
            if tokens[k].text == "from" and k + 1 < n
        )
        for i in range(n)
    )
    if not has_import and not any(
        i + 2 < n and tokens[i].text == "util" and tokens[i + 1].text == "." and tokens[i + 2].text == "parseArgs"
        for i in range(n)
    ):
        return [], []
    conditions = []
    bindings = []
    for i in range(n - 3):
        if tokens[i].text != "parseArgs" or tokens[i + 1].text != "(":
            continue
        if i > 0 and tokens[i - 1].text in {"function", "import", "{"}:
            continue
        arg_close = pairs.get(i + 1)
        if arg_close is None:
            continue
        # Find `options: { ... }` inside `parseArgs({ ... })`
        if i + 2 < arg_close and tokens[i + 2].text == "{":
            for k_str, _, v_start, v_end in _object_entries(tokens, pairs, i + 2):
                if k_str == "options" and v_start < v_end and tokens[v_start].text == "{":
                    for opt_name, opt_idx, _, _ in _object_entries(tokens, pairs, v_start):
                        if re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", opt_name):
                            flag = "--" + opt_name.lstrip("-")
                            bindings.append((flag, {opt_name, _camel_case(flag)}, opt_idx))
        # Check `const { positionals } = parseArgs(...)` followed by `if (positionals.length === 0) exit/throw`
        pos_var = None
        if i >= 2 and tokens[i - 1].text == "=" and re.fullmatch(ID, tokens[i - 2].text):
            pos_var = tokens[i - 2].text
        elif i >= 4 and tokens[i - 1].text == "=" and tokens[i - 2].text == "}":
            for k in range(i - 3, max(-1, i - 16), -1):
                if tokens[k].text == "positionals":
                    pos_var = "positionals"
                    break
                if tokens[k].text == "{":
                    break
        if pos_var:
            for if_idx, cond_open, cond_close, body_start, body_end in _iter_if_statements(tokens, pairs):
                if if_idx <= arg_close:
                    continue
                cond_words = [t.text for t in tokens[cond_open + 1 : cond_close]]
                if (
                    cond_words == [pos_var, ".", "length", "=", "=", "=", "0"]
                    or cond_words == [pos_var, ".", "positionals", ".", "length", "=", "=", "=", "0"]
                ):
                    ok, rej = _is_reject_stmt(tokens, pairs, body_start, body_end)
                    if ok:
                        conditions.append(
                            (
                                "Supply at least one command-line argument to pass the startup check.",
                                [module.evidence(i), module.evidence(if_idx), module.evidence(rej)],
                            )
                        )
    return conditions, bindings


def _parsed_flag_bindings(module):
    """Find CLI flags parsed into variables/fields (excluding help text and comments)."""
    tokens = module.tokens
    n = len(tokens)
    bindings = []
    # Map local variable -> property names via `<prop> : <var>` in object literals
    prop_aliases = {}
    for i in range(n - 2):
        if tokens[i + 1].text == ":" and re.fullmatch(ID, tokens[i].text) and re.fullmatch(ID, tokens[i + 2].text):
            prop_aliases.setdefault(tokens[i + 2].text, set()).add(tokens[i].text)

    for i, tok in enumerate(tokens):
        lit = _literal(tok)
        if not lit or not re.fullmatch(FLAG, lit):
            continue
        camel = _camel_case(lit)
        # Case 1: `=== "--flag"` / `== "--flag"` / `case "--flag":` followed by `?/{/: var = !0/true`
        is_eq = i >= 2 and tokens[i - 1].text == "=" and tokens[i - 2].text == "="
        is_case = i >= 1 and tokens[i - 1].text == "case"
        if is_eq or is_case:
            delims = {":"} if is_case else {"?", "{"}
            for j in range(i + 1, min(n - 4, i + 14)):
                if tokens[j].text in delims:
                    # Match `<var> = ...` or `<obj>.<prop> = ...`
                    lhs = None
                    rhs_idx = None
                    if (
                        j + 4 < n
                        and re.fullmatch(ID, tokens[j + 1].text)
                        and tokens[j + 2].text == "="
                    ):
                        lhs = tokens[j + 1].text
                        rhs_idx = j + 3
                    elif (
                        j + 6 < n
                        and re.fullmatch(ID, tokens[j + 1].text)
                        and tokens[j + 2].text == "."
                        and re.fullmatch(ID, tokens[j + 3].text)
                        and tokens[j + 4].text == "="
                    ):
                        lhs = tokens[j + 3].text
                        rhs_idx = j + 5
                    if lhs and rhs_idx is not None:
                        is_bool = tokens[rhs_idx].text in {"true", "false"} or (
                            rhs_idx + 1 < n
                            and tokens[rhs_idx].text == "!"
                            and tokens[rhs_idx + 1].text in {"0", "1"}
                        )
                        if is_bool:
                            refs = {lhs, camel} | {
                                p for p in prop_aliases.get(lhs, ()) if p.lower() == camel.lower()
                            }
                            bindings.append((lit, refs, i))
                    break
                if tokens[j].text == ";":
                    break
        # Case 2: `<lhs> = ... . includes ( "--flag" )` or `<prop> : ... . includes ( "--flag" )`
        if (
            i >= 5
            and i + 1 < n
            and tokens[i - 1].text == "("
            and tokens[i - 2].text == "includes"
            and tokens[i - 3].text == "."
            and tokens[i + 1].text == ")"
        ):
            lhs = None
            for k in range(i - 4, max(-1, i - 14), -1):
                if tokens[k].text in {"=", ":"} and k > 0 and re.fullmatch(ID, tokens[k - 1].text):
                    lhs = tokens[k - 1].text
                    break
                if tokens[k].text in {";", "{", "if"}:
                    break
            if lhs:
                refs = {lhs, camel} | {
                    p for p in prop_aliases.get(lhs, ()) if p.lower() == camel.lower()
                }
                bindings.append((lit, refs, i))
    return bindings


def _auth_middleware_flags(module, extra_bindings=()):
    """Link parsed CLI auth flags (e.g. --unsafe-disable-auth) to HTTP auth middleware guards."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    local_bindings = [
        (flag, refs, module.evidence(parse_idx))
        for flag, refs, parse_idx in _parsed_flag_bindings(module)
    ]
    all_bindings = [*local_bindings, *extra_bindings]
    if not all_bindings:
        return
    for flag, refs, parse_ev in all_bindings:
        lower_flag = flag.lower()
        if "auth" not in lower_flag:
            continue
        disable_flag = "disable" in lower_flag or lower_flag.startswith("--no-")
        # Scan `if ([...,] !<ref>) <app>.use("/route", ...)`
        for if_idx, cond_open, cond_close, body_start, body_end in _iter_if_statements(tokens, pairs):
            # Support comma expression in `if(...)`, e.g. `if(s.get(...), !i.unsafeDisableAuth)s.use("/mcp", l)`
            last_start = cond_open + 1
            k = cond_open + 1
            while k < cond_close:
                if tokens[k].text == ",":
                    last_start = k + 1
                k = pairs.get(k, k) + 1
            cond = tokens[last_start:cond_close]
            negated = len(cond) >= 2 and cond[0].text == "!"
            ident_seq = cond[1:] if negated else cond
            matched_ref = None
            if len(ident_seq) == 1 and ident_seq[0].text in refs:
                matched_ref = ident_seq[0].text
            elif (
                len(ident_seq) == 3
                and ident_seq[1].text == "."
                and ident_seq[2].text in refs
            ):
                matched_ref = ident_seq[2].text
            if not matched_ref:
                continue
            # Look for `.use("/mcp", ...)` or `.use("/sse", ...)` or auth middleware call in body
            for k in range(body_start, min(body_end, n - 4)):
                if (
                    tokens[k].text == "."
                    and tokens[k + 1].text == "use"
                    and tokens[k + 2].text == "("
                    and (route := _literal(tokens[k + 3])) is not None
                    and route.startswith("/")
                ):
                    if disable_flag and negated:
                        yield (
                            f"Omit {flag} so the HTTP server keeps authentication middleware enabled on {route}.",
                            [parse_ev, module.evidence(if_idx), module.evidence(k + 1)],
                        )
                    elif not disable_flag and not negated:
                        yield (
                            f"Set {flag} to enable authentication middleware on {route}.",
                            [parse_ev, module.evidence(if_idx), module.evidence(k + 1)],
                        )
                    break


def _http_protocol_guard(module, extra_bindings=()):
    """Detect --allow-http (or similar) guarding non-loopback http:// URL rejection."""
    tokens, pairs = module.tokens, module.pairs
    local_bindings = [
        (flag, refs, module.evidence(parse_idx))
        for flag, refs, parse_idx in _parsed_flag_bindings(module)
    ]
    all_bindings = [*local_bindings, *extra_bindings]
    if not all_bindings:
        return
    http_bindings = [(f, refs, p_ev) for f, refs, p_ev in all_bindings if "http" in f.lower()]
    if not http_bindings:
        return

    # Collect helper functions mentioning loopback/localhost so indirect helpers like `isLoopback(url)` resolve.
    loopback_helpers = {}
    for i in range(len(tokens) - 4):
        if tokens[i].text == "function" and re.fullmatch(ID, tokens[i + 1].text):
            fn_name = tokens[i + 1].text
            if tokens[i + 2].text == "(":
                p_close = pairs.get(i + 2)
                if p_close and p_close + 1 < len(tokens) and tokens[p_close + 1].text == "{":
                    b_close = pairs.get(p_close + 1)
                    if b_close:
                        for k in range(p_close + 2, b_close):
                            lit = _literal(tokens[k])
                            if lit in {"localhost", "127.0.0.1", "::1", "[::1]"}:
                                loopback_helpers[fn_name] = k
                                break

    for if_idx, cond_open, cond_close, body_start, body_end in _iter_if_statements(tokens, pairs):
        rejected, reject_idx = _is_reject_stmt(tokens, pairs, body_start, body_end)
        if not rejected:
            continue
        window_start = max(0, if_idx - 250)
        cond_tokens = tokens[cond_open + 1 : cond_close]
        window_tokens = tokens[window_start:cond_close]
        cond_names = {t.text for t in cond_tokens}

        for flag, refs, parse_ev in http_bindings:
            if not (cond_names & refs):
                continue
            # Accept either `!allowHttp` / `!opts.allowHttp` OR negated disjunction `!(... || allowHttp)`.
            has_direct_neg = any(
                cond_tokens[j].text == "!"
                and (
                    (j + 1 < len(cond_tokens) and cond_tokens[j + 1].text in refs)
                    or (
                        j + 3 < len(cond_tokens)
                        and cond_tokens[j + 2].text == "."
                        and cond_tokens[j + 3].text in refs
                    )
                )
                for j in range(len(cond_tokens))
            )
            has_grouped_neg = (
                len(cond_tokens) >= 4
                and cond_tokens[0].text == "!"
                and cond_tokens[1].text == "("
                and any(t.text == "|" for t in cond_tokens[2:-1])
            )
            if not (has_direct_neg or has_grouped_neg):
                continue
            proto_idx = None
            host_idx = None
            for offset, tok in enumerate(window_tokens):
                lit = _literal(tok)
                if (lit in {"http:", "http://", "https:"} or tok.text == "protocol") and proto_idx is None:
                    proto_idx = window_start + offset
                if (
                    lit in {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}
                    or re.search(r"loopback|localhost", tok.text, re.IGNORECASE)
                ) and host_idx is None:
                    host_idx = window_start + offset
                if tok.text in loopback_helpers and host_idx is None:
                    host_idx = loopback_helpers[tok.text]
            if proto_idx is not None and host_idx is not None:
                yield (
                    f"Omit {flag} to enforce HTTPS or loopback-only HTTP and reject non-loopback plaintext HTTP URLs.",
                    [
                        parse_ev,
                        module.evidence(proto_idx),
                        module.evidence(host_idx),
                        module.evidence(if_idx),
                        module.evidence(reject_idx),
                    ],
                )


def _port_range_and_http_branch(module):
    """Detect `--port` parsed via parseInt, validated against 1-65535, and branching to HTTP mode."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    port_refs = []
    for i, tok in enumerate(tokens):
        if _literal(tok) != "--port":
            continue
        # Look for `=== "--port"` followed within ~24 tokens by `parseInt` and an assignment to `<var>` or `<obj>.<prop>`
        if i >= 2 and tokens[i - 1].text == "=" and tokens[i - 2].text == "=":
            parseint_idx = None
            assigned = None
            for j in range(i + 1, min(n - 3, i + 32)):
                if tokens[j].text == "parseInt" and tokens[j + 1].text == "(":
                    parseint_idx = j
                if tokens[j].text == "=" and j >= 1:
                    if j >= 3 and tokens[j - 2].text == "." and re.fullmatch(ID, tokens[j - 1].text):
                        assigned = (tokens[j - 3].text, tokens[j - 1].text)
                    elif re.fullmatch(ID, tokens[j - 1].text):
                        assigned = (None, tokens[j - 1].text)
                if parseint_idx is not None and assigned is not None:
                    port_refs.append((i, parseint_idx, assigned))
                    break
    if not port_refs:
        return
    for parse_idx, parseint_idx, (obj_name, field_name) in port_refs:
        range_guard = None
        http_branch = None
        for if_idx, cond_open, cond_close, body_start, body_end in _iter_if_statements(tokens, pairs):
            if if_idx <= parse_idx:
                continue
            cond = tokens[cond_open + 1 : cond_close]
            cond_text = [t.text for t in cond]
            if field_name not in cond_text:
                continue
            if obj_name and obj_name not in cond_text:
                continue
            rejected, reject_idx = _is_reject_stmt(tokens, pairs, body_start, body_end)
            if rejected and ("65535" in cond_text or "isNaN" in cond_text) and range_guard is None:
                range_guard = (if_idx, reject_idx)
            elif not rejected and range_guard is not None and http_branch is None:
                # Confirm the branch activates HTTP server / listen
                body_words = [t.text for t in tokens[body_start:min(body_end, body_start + 64)]]
                if any(re.search(r"http|listen", w, re.IGNORECASE) for w in body_words):
                    http_branch = if_idx
        if range_guard and http_branch:
            yield (
                "Supplying --port parses via parseInt, validates 1-65535 (exiting otherwise), and switches startup to HTTP mode.",
                [
                    module.evidence(parse_idx),
                    module.evidence(parseint_idx),
                    module.evidence(range_guard[0]),
                    module.evidence(range_guard[1]),
                    module.evidence(http_branch),
                ],
            )


def _node_version_guard(module):
    """Detect startup Node.js major/minor version checks that exit on unsupported versions."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    node_ver_idx = None
    for i in range(n - 4):
        if (
            tokens[i].text == "process"
            and tokens[i + 1].text == "."
            and tokens[i + 2].text == "versions"
            and tokens[i + 3].text == "."
            and tokens[i + 4].text == "node"
        ):
            node_ver_idx = i
            break
        if (
            tokens[i].text == "import"
            and tokens[i + 1].text == "{"
            and (close := pairs.get(i + 1)) is not None
            and close + 2 < n
            and tokens[close + 1].text == "from"
            and _literal(tokens[close + 2]) in {"node:process", "process"}
            and any(tokens[k].text == "version" for k in range(i + 2, close))
        ):
            node_ver_idx = i
            break
    if node_ver_idx is None:
        return
    for if_idx, cond_open, cond_close, body_start, body_end in _iter_if_statements(tokens, pairs):
        if if_idx <= node_ver_idx:
            continue
        cond_words = [t.text for t in tokens[cond_open + 1 : cond_close]]
        if not (any("major" in w.lower() for w in cond_words) and ("<" in cond_words or "<=" in cond_words or "=" in cond_words)):
            continue
        rejected, reject_idx = _is_reject_stmt(tokens, pairs, body_start, body_end)
        if rejected:
            yield (
                "Requires a supported Node.js major/minor version; unsupported Node.js versions exit at startup.",
                [
                    module.evidence(node_ver_idx),
                    module.evidence(if_idx),
                    module.evidence(reject_idx),
                ],
            )
            return


def _fips_flag_guard(module):
    """Detect `--tlsFIPSMode` enabling setFips(1) and exiting after checking getFips()."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    top_calls = {}
    depth = 0
    for i in range(n - 2):
        if tokens[i].text == "{":
            depth += 1
        elif tokens[i].text == "}":
            depth = max(0, depth - 1)
        elif depth == 0 and re.fullmatch(ID, tokens[i].text) and tokens[i + 1].text == "(" and tokens[i + 2].text == ")":
            top_calls.setdefault(tokens[i].text, i)

    for i in range(n - 7):
        if (
            tokens[i].text == "process"
            and tokens[i + 1].text == "."
            and tokens[i + 2].text == "argv"
            and tokens[i + 3].text == "."
            and tokens[i + 4].text == "includes"
            and tokens[i + 5].text == "("
            and _literal(tokens[i + 6]) == "--tlsFIPSMode"
        ):
            # Find enclosing function body if inside a top-level called helper
            enclosing_call = None
            scope_end = min(n, i + 200)
            for j in range(i - 1, max(-1, i - 40), -1):
                if tokens[j].text == "function" and j + 1 < i and tokens[j + 1].text in top_calls:
                    enclosing_call = top_calls[tokens[j + 1].text]
                    if j + 3 < i and tokens[j + 2].text == "(":
                        p_close = pairs.get(j + 2)
                        if p_close and p_close + 1 < i and tokens[p_close + 1].text == "{":
                            scope_end = pairs.get(p_close + 1, scope_end)
                    break
            if enclosing_call is None and module.code.count("{", 0, module.offsets[i]) != module.code.count("}", 0, module.offsets[i]):
                continue
            set_idx = get_idx = exit_idx = None
            for k in range(i + 7, scope_end):
                if tokens[k].text == "setFips" and set_idx is None:
                    set_idx = k
                if tokens[k].text == "getFips" and get_idx is None:
                    get_idx = k
                if (
                    k + 5 < scope_end
                    and tokens[k].text == "process"
                    and tokens[k + 1].text == "."
                    and tokens[k + 2].text == "exit"
                    and tokens[k + 3].text == "("
                    and re.fullmatch(r"[1-9][0-9]?", tokens[k + 4].text)
                    and tokens[k + 5].text == ")"
                ):
                    exit_idx = k
                    break
            if set_idx and get_idx and exit_idx:
                ev = [
                    module.evidence(i + 6),
                    module.evidence(set_idx),
                    module.evidence(get_idx),
                    module.evidence(exit_idx),
                ]
                if enclosing_call is not None:
                    ev.append(module.evidence(enclosing_call))
                yield (
                    "Supplying --tlsFIPSMode enables FIPS mode via setFips(1) and exits if crypto.getFips() fails.",
                    ev,
                )
                return


def _env_reference(tokens, i):
    """Return a literal process.env key and the first token after the read."""
    if (i + 4 >= len(tokens) or tokens[i].text != "process"
            or tokens[i + 1].text != "." or tokens[i + 2].text != "env"):
        return None
    if tokens[i + 3].text == ".":
        name, end = tokens[i + 4].text, i + 5
    elif (i + 5 < len(tokens) and tokens[i + 3].text == "["
          and tokens[i + 5].text == "]"):
        name, end = _literal(tokens[i + 4]), i + 6
    else:
        return None
    if name and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        return name, end
    return None


def _env_rebindings(tokens, pairs, closers, scope_open, scope_of, scope_parent, names):
    """Distinguish local declarations from writes to an enclosing binding."""
    writes, params = {}, {}
    if not names:
        return writes, params
    for sc, brace in scope_open.items():
        end = brace - 1
        if end >= 1 and tokens[end].text == "=>":
            end -= 1
            if tokens[end].text in names:
                params[sc] = {tokens[end].text: end}
                continue
        opening = closers.get(end)
        if opening is None or tokens[opening].text != "(":
            continue
        if opening and tokens[opening - 1].text in {"if", "while", "for", "switch", "with"}:
            continue
        for start, _ in _parts(tokens, pairs, opening):
            if tokens[start].text == "...":
                start += 1
            if tokens[start].text in ("{", "["):
                # Conservatively treat all matching names in a pattern as local.
                for k in range(start + 1, pairs[start]):
                    if tokens[k].text in names:
                        params.setdefault(sc, {})[tokens[k].text] = k
            elif tokens[start].text in names:
                params.setdefault(sc, {})[tokens[start].text] = start

    locals_ = {(sc, name) for sc, fields in params.items() for name in fields}
    parameters = {index for fields in params.values() for index in fields.values()}
    for i, tok in enumerate(tokens):
        if i in parameters or i + 1 >= len(tokens):
            continue
        name = tok.text
        before = tokens[i - 1].text if i else ""
        if before == ".":
            if i < 2 or tokens[i - 2].text != "this":
                continue
            name = "this." + name
        if name not in names:
            continue
        sc = scope_of[i]
        after = tokens[i + 1].text
        if before in ("let", "var", "const"):
            locals_.add((sc, name))
        elif ((after == "=" and (i + 2 == len(tokens) or tokens[i + 2].text != "="))
              or (after in ("|", "&", "?") and i + 3 < len(tokens)
                  and tokens[i + 2].text == after and tokens[i + 3].text == "=")):
            # An assignment in a conditional block can replace an outer value.
            for _ in range(64):
                if not sc or (sc, name) in locals_ or name.startswith("this."):
                    break
                sc = scope_parent[sc]
        else:
            continue
        writes.setdefault((sc, name), []).append(i)
    return writes, params


def _env_credentials(module):
    """Classify process.env.<NAME> reads as required (startup exit), optional (auth header), or unconfirmed."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    # Compute enclosing function/block scope ID per token so short minified variable names
    # (e.g. `t`, `e`, `a`) never cross-link across unrelated functions in a bundle.
    scope_of = [0] * n
    scope_parent = {0: None}
    scope_open = {}
    closers = {close: open_ for open_, close in pairs.items()}

    def _in_function(sc):
        """Whether a scope lies inside a function body rather than top-level module code."""
        for _ in range(256):
            if not sc:
                return False
            opener = scope_open[sc]
            before = tokens[opener - 1].text if opener else ""
            if before == "=>":
                return True
            if before == ")":
                paren = closers.get(opener - 1)
                head = tokens[paren - 1].text if paren else ""
                if head not in {"if", "for", "while", "switch", "catch", "with"}:
                    return True
            sc = scope_parent.get(sc)
        return True
    scope_stack = [0]
    next_scope = 0
    for idx, tok in enumerate(tokens):
        scope_of[idx] = scope_stack[-1]
        if tok.text == "{":
            next_scope += 1
            scope_parent[next_scope] = scope_stack[-1]
            scope_open[next_scope] = idx
            scope_stack.append(next_scope)
        elif tok.text == "}" and len(scope_stack) > 1:
            scope_stack.pop()

    reads = []  # list of (env_name, bound_var_or_None, read_idx, scope_id)
    bindings = []  # (scope_id, local name, environment name, read index)
    alternatives = {}  # read_idx -> [(env_name, read_idx)] joined by `||`/`??`
    unproven_missing = set()  # bindings whose absence does not prove a falsy value
    via_option = {}  # read_idx -> option property that can stand in for the variable
    module.env_defaults = {}  # env_name -> safe literal fallback

    i = 0
    while i < n:
        # Pattern 1: const/let/var { A, B: alias } = process.env
        if (
            tokens[i].text in {"const", "let", "var"}
            and i + 6 < n
            and tokens[i + 1].text == "{"
            and (close := pairs.get(i + 1)) is not None
            and close + 4 < n
            and tokens[close + 1].text == "="
            and tokens[close + 2].text == "process"
            and tokens[close + 3].text == "."
            and tokens[close + 4].text == "env"
        ):
            sc = scope_of[i]
            k = i + 2
            while k < close:
                # Skip nested expressions so default arguments cannot become bindings.
                end = k
                while end < close and tokens[end].text != ",":
                    end = pairs.get(end, end) + 1 if tokens[end].text in ("(", "[", "{") else end + 1
                start, k = k, end + 1
                if start == end or not re.fullmatch(ID, tokens[start].text):
                    continue
                env_name = tokens[start].text
                alias_idx = start
                if start + 2 < end and tokens[start + 1].text == ":":
                    alias_idx += 2
                alias = tokens[alias_idx].text
                if not re.fullmatch(ID, alias):
                    continue
                reads.append((env_name, alias, start, sc))
                # Only a missing or empty-string default proves a falsy value on absence.
                if alias_idx + 1 == end or (
                    alias_idx + 3 == end and tokens[alias_idx + 1].text == "="
                    and _literal(tokens[alias_idx + 2]) == ""
                ):
                    bindings.append((sc, alias, env_name, alias_idx))
                else:
                    bindings.append((sc, alias, None, alias_idx))
            i = close + 5
            continue

        ref = _env_reference(tokens, i)
        if not ref:
            i += 1
            continue
        env_name, end = ref
        sc = scope_of[i]
        bound = None
        if (i >= 8 and tokens[i - 2].text == tokens[i - 1].text == "|"
                and tokens[i - 4].text == "." and re.fullmatch(ID, tokens[i - 5].text)
                and re.fullmatch(r"[A-Za-z_$][\w$]{2,40}", tokens[i - 3].text)
                and tokens[i - 6].text == "=" and re.fullmatch(ID, tokens[i - 7].text)
                and tokens[i - 8].text in ("const", "let", "var")):
            bound = tokens[i - 7].text
            via_option[i] = tokens[i - 3].text
        elif i >= 2 and tokens[i - 1].text == "=" and re.fullmatch(ID, tokens[i - 2].text):
            bound = tokens[i - 2].text
            if i >= 3 and tokens[i - 3].text == ".":
                bound = "this." + bound if i >= 4 and tokens[i - 4].text == "this" else None
        reads.append((env_name, bound, i, sc))

        # Follow fallback chains once, from the binding. A computed fallback may
        # supply a value, so a later rejection cannot prove the key is required.
        if bound:
            bindings.append((sc, bound, env_name, i))
            alts, j = [], end
            while j + 2 < n and tokens[j].text == tokens[j + 1].text in ("|", "?"):
                k = j + 2
                alt = _env_reference(tokens, k)
                if alt:
                    alt_name, j = alt
                    alts.append((alt_name, k))
                    continue
                literal = _literal(tokens[k])
                if literal and not alts and re.fullmatch(r"[\w./@:+-]{1,80}", literal):
                    module.env_defaults.setdefault(env_name, literal)
                if literal != "" and tokens[k].text not in ("null", "undefined"):
                    unproven_missing.add(i)
                j = k + 1
                break
            if alts:
                alternatives[i] = alts
            if (j < n and tokens[j].text not in (";", ",", ")", "}", "]")
                    and tokens[j].line == tokens[j - 1].line):
                # A transformation or larger expression has unknown missing-value semantics.
                unproven_missing.add(i)
        i = end

    if not reads:
        return [], []

    required_groups = []
    required_vars = {}
    optional_vars = {}
    any_of = {}  # env_name -> the alternatives, any one of which passes the check

    writes, params = _env_rebindings(
        tokens, pairs, closers, scope_open, scope_of, scope_parent,
        {name for _, name, _, _ in bindings},
    )
    # A default parameter is tokenized before the opening brace, but its
    # binding belongs to the function body, never to the enclosing scope.
    defaults = {(name, start + 2): sc for sc, fields in params.items()
                for name, start in fields.items() if tokens[start + 1].text == "="}
    var_to_env = {}
    for sc, name, env_name, idx in bindings:
        sc = defaults.get((name, idx), sc)
        var_to_env.setdefault((sc, name), []).append((idx, env_name))

    def _lookup_var(sc, var_name, before_idx):
        for _ in range(65):
            positions = writes.get((sc, var_name), ())
            history = var_to_env.get((sc, var_name))
            if history:
                stop = bisect.bisect_left(history, (before_idx,))
                if not stop:
                    return None
                idx, env_name = history[stop - 1]
                write = bisect.bisect_left(positions, before_idx)
                if not env_name or (write and positions[write - 1] > idx):
                    return None
                return env_name, idx
            if positions or len(var_name) < 4 or sc == 0 or var_name in params.get(sc, {}):
                return None
            sc = scope_parent[sc]
        return None

    def _resolve_missing_part(part, sc, if_idx):
        """Return (env_name, read_idx) if part checks missingness of an env var in the same scope, else None."""
        item = _resolve_missing_binding(part, sc, if_idx)
        if item and item[1] in unproven_missing:
            return None
        return item

    def _resolve_missing_binding(part, sc, if_idx):
        if len(part) == 2 and part[0].text == "!":
            return _lookup_var(sc, part[1].text, if_idx)
        if len(part) == 4 and part[0].text == "!" and part[1].text == "this" and part[2].text == ".":
            return _lookup_var(sc, "this." + part[3].text, if_idx)
        if (
            len(part) == 7
            and [t.text for t in part[:5]] == ["!", "process", ".", "env", "["]
            and part[6].text == "]"
            and (name := _literal(part[5])) is not None
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name)
        ):
            return (name, None)
        if (
            len(part) == 6
            and part[0].text == "!"
            and part[1].text == "process"
            and part[2].text == "."
            and part[3].text == "env"
            and part[4].text == "."
        ):
            return (part[5].text, None)
        if (
            len(part) >= 4
            and part[1].text == "="
            and part[2].text == "="
            and part[-1].text in {"undefined", "null"}
        ):
            return _lookup_var(sc, part[0].text, if_idx)
        return None

    def record_requirement(env_name, read_idx, guard, reject, evidence):
        group = [(env_name, read_idx), *alternatives.get(read_idx, [])]
        names = list(dict.fromkeys(name for name, _ in group))
        for name, index in group:
            evidence.append(module.evidence(index))
            if len(names) == 1:
                any_of.pop(name, None)
            elif name not in required_vars or any_of.get(name) == names:
                any_of[name] = names
            else:
                any_of.pop(name, None)
            required_vars.setdefault(name, []).extend([index, guard, reject])
        label = " or ".join(names)
        if read_idx in via_option:
            label += f" (or the {via_option[read_idx]} option)"
        return label

    extra_conditions = []
    for if_idx, cond_open, cond_close, body_start, body_end in _iter_if_statements(tokens, pairs):
        sc = scope_of[if_idx]
        rejected, reject_idx = _is_reject_stmt(tokens, pairs, body_start, body_end)
        if rejected:
            parts = _split_top_or(tokens, pairs, cond_open + 1, cond_close)
            resolved = []
            valid = bool(parts)
            for s, e in parts:
                item = _resolve_missing_part(tokens[s:e], sc, if_idx)
                if not item:
                    valid = False
                    break
                resolved.append(item)
            if valid and resolved:
                names = []
                ev = []
                for env_name, read_idx in resolved:
                    if read_idx is None:
                        read_idx = next(
                            (k for k in range(cond_open, cond_close)
                             if tokens[k].text == env_name or _literal(tokens[k]) == env_name),
                            if_idx,
                        )
                    label = record_requirement(env_name, read_idx, if_idx, reject_idx, ev)
                    if label not in names:
                        names.append(label)
                ev.extend([module.evidence(if_idx), module.evidence(reject_idx)])
                # A throw inside a function may run on first use rather than at startup.
                deferred = tokens[reject_idx].text == "throw" and _in_function(sc)
                required_groups.append((names, ev, deferred))
            else:
                # Check `!fs.existsSync(var)` or `!existsSync(var)` where `var` comes from `process.env.<ENV>`
                cslice = tokens[cond_open + 1 : cond_close]
                target_var = None
                if (
                    len(cslice) == 7
                    and cslice[0].text == "!"
                    and cslice[2].text == "."
                    and cslice[3].text == "existsSync"
                    and cslice[4].text == "("
                    and cslice[6].text == ")"
                ):
                    target_var = cslice[5].text
                elif (
                    len(cslice) == 5
                    and cslice[0].text == "!"
                    and cslice[1].text == "existsSync"
                    and cslice[2].text == "("
                    and cslice[4].text == ")"
                ):
                    target_var = cslice[3].text
                if target_var:
                    env_item = _lookup_var(sc, target_var, if_idx)
                    if env_item:
                        env_name, read_idx = env_item
                        ev = [
                            module.evidence(read_idx),
                            module.evidence(if_idx),
                            module.evidence(reject_idx),
                        ]
                        has_fallback = (
                            read_idx + 6 < n
                            and any(
                                (tokens[k].text == "|" and tokens[k + 1].text == "|")
                                or (tokens[k].text == "?" and tokens[k + 1].text == "?")
                                for k in range(read_idx + 4, min(read_idx + 7, n - 1))
                            )
                        )
                        if not has_fallback:
                            required_vars.setdefault(env_name, []).extend([read_idx, if_idx, reject_idx])
                        else:
                            optional_vars.setdefault(env_name, []).extend([read_idx, if_idx, reject_idx])
                        extra_conditions.append(
                            (
                                f"Ensure the target file exists at the default path or set {env_name} to an existing file path to pass the startup check."
                                if has_fallback
                                else f"Set {env_name} to an existing file path to pass the startup check.",
                                ev,
                            )
                        )
        else:
            cond_slice = tokens[cond_open + 1 : cond_close]
            positive_env = None
            if len(cond_slice) == 1:
                positive_env = _lookup_var(sc, cond_slice[0].text, if_idx)
            elif (
                len(cond_slice) == 5
                and cond_slice[0].text == "process"
                and cond_slice[1].text == "."
                and cond_slice[2].text == "env"
                and cond_slice[3].text == "."
            ):
                positive_env = (cond_slice[4].text, cond_open + 1)
            if positive_env is not None:
                env_name, read_idx = positive_env
                if env_name in required_vars:
                    continue
                for k in range(body_start, min(body_end, n)):
                    lit = _literal(tokens[k])
                    if (lit and lit.lower() in {"authorization", "x-api-key"}) or tokens[k].text.lower() == "authorization":
                        optional_vars.setdefault(env_name, []).extend(
                            [idx for idx in (read_idx, if_idx, k) if idx is not None]
                        )
                        break

        # Detect negated boolean safety override: `!(... || process.env.ALLOW_DANGEROUS === 'true')`
        for k in range(cond_open + 1, max(cond_open + 1, cond_close - 7)):
            if (
                tokens[k].text == "process"
                and tokens[k + 1].text == "."
                and tokens[k + 2].text == "env"
                and tokens[k + 3].text == "."
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tokens[k + 4].text)
                and tokens[k + 5].text == "="
                and tokens[k + 6].text == "="
                and (_literal(tokens[k + 8]) if tokens[k + 7].text == "=" and k + 8 < cond_close else _literal(tokens[k + 7])) in {"true", "1"}
            ):
                env_name = tokens[k + 4].text
                if re.search(r"(?:DANGEROUS|UNSAFE|DISABLE|BYPASS|SKIP|ALLOW)", env_name):
                    extra_conditions.append(
                        (
                            f"Set {env_name}=true only if you intend to override the default safety check.",
                            [module.evidence(k), module.evidence(if_idx)],
                        )
                    )

    conditions = [(cond, _dedup_ev(ev)) for cond, ev in extra_conditions]
    # Minified form of `if (!KEY) { ...; process.exit(1) }`: `KEY || (..., process.exit(1));`
    for i in range(1, n - 4):
        if not (
            tokens[i - 1].text in (";", "{", "}")
            and re.fullmatch(ID, tokens[i].text)
            and (tokens[i + 1].text, tokens[i + 2].text) == ("|", "|")
        ):
            continue
        k = i + 3
        close = pairs.get(k) if tokens[k].text == "(" else None
        end = close if close is not None else min(n, k + 8)
        start = k + 1 if close is not None else k
        exit_idx = next(
            (
                j
                for j in range(start, min(end, n - 5))
                if [t.text for t in tokens[j : j + 4]] == ["process", ".", "exit", "("]
                and tokens[j + 4].text not in ("0", ")")
            ),
            None,
        )
        if exit_idx is None:
            continue
        after = (close if close is not None else exit_idx + 5) + 1
        if after < n and tokens[after].text not in (";", ",", "}"):
            continue
        sc = scope_of[i]
        item = _lookup_var(sc, tokens[i].text, i)
        if not item or item[1] in unproven_missing:
            continue
        env_name, read_idx = item
        ev = []
        label = record_requirement(env_name, read_idx, i, exit_idx, ev)
        ev.extend([module.evidence(i), module.evidence(exit_idx)])
        required_groups.append(([label], ev, False))

    for names, ev, deferred in required_groups:
        conditions.append(
            (
                f"Set {', '.join(names)} in the environment; without it the code at this location "
                "throws (whether at startup or on first use is not traced)."
                if deferred
                else f"Set {', '.join(names)} in the environment to pass the startup check.",
                _dedup_ev(ev),
            )
        )

    cred_records = []
    seen_env = set()
    for env_name, _, read_idx, _ in reads:
        if env_name in seen_env:
            continue
        seen_env.add(env_name)
        if env_name in required_vars:
            idxs = list(dict.fromkeys(required_vars[env_name]))
            record = {
                "variable": env_name,
                "requirement": "required",
                "tokenScope": "unknown",
                "evidence": [module.evidence(idx) for idx in idxs],
            }
            if env_name in any_of:
                record["anyOf"] = any_of[env_name]
            cred_records.append(record)
        elif env_name in optional_vars:
            idxs = list(dict.fromkeys(optional_vars[env_name]))
            cred_records.append(
                {
                    "variable": env_name,
                    "requirement": "optional",
                    "tokenScope": "unknown",
                    "evidence": [module.evidence(idx) for idx in idxs],
                }
            )
        elif env_name not in _COMMON_ENV_VARS:
            cred_records.append(
                {
                    "variable": env_name,
                    "requirement": "unconfirmed",
                    "tokenScope": "unknown",
                    "evidence": [module.evidence(read_idx)],
                }
            )
    return conditions, cred_records


_ENV_KEY = re.compile(r"[A-Z][A-Z0-9_]{1,63}")
_ZOD_NOT_REQUIRED = {"optional", "default", "nullish", "catch", "nullable", "prefault"}


def _brace_depths(tokens):
    depths, depth = [0] * len(tokens), 0
    for i, token in enumerate(tokens):
        depths[i] = depth
        if token.text == "{":
            depth += 1
        elif token.text == "}":
            depth -= 1
    return depths


def _zod_chain(tokens, pairs, start, end):
    """Top-level method names of a schema expression and the args of each, in order."""
    methods = []
    i = start
    while i < end:
        if tokens[i].text == "." and i + 2 < end and re.fullmatch(ID, tokens[i + 1].text) and tokens[i + 2].text == "(":
            methods.append((tokens[i + 1].text, i + 2))
            i = pairs.get(i + 2, i + 2) + 1
            continue
        i = pairs.get(i, i) + 1
    return methods


def _env_schema(module):
    """Required keys and enum choices of an object schema parsed against `process.env`.

    Matches ``NAME.parse(process.env)`` where ``const NAME = <z>.object({...})`` is declared
    once in the module, or ``<z>.object({...}).parse(process.env)``. ``parse`` throws on a
    missing required key or an unlisted enum value; ``safeParse`` does not and is ignored.
    """
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    closers = None
    depths = None
    conditions, records = [], []
    for i in range(1, n - 6):
        if not (
            tokens[i].text == "."
            and tokens[i + 1].text == "parse"
            and [t.text for t in tokens[i + 2 : i + 7]] == ["(", "process", ".", "env", ")"]
        ):
            continue
        receiver = tokens[i - 1].text
        brace = None
        tail = None  # Methods chained on the object call, such as `.partial()`.
        if re.fullmatch(ID, receiver):
            found = [
                k + 3
                for k in range(n - 6)
                if tokens[k].text in ("const", "let", "var")
                and tokens[k + 1].text == receiver
                and tokens[k + 2].text == "="
            ]
            if len(found) != 1:
                continue
            k = found[0]
            if not (k + 4 < n and tokens[k + 1].text == "." and tokens[k + 2].text == "object"
                    and tokens[k + 3].text == "(" and tokens[k + 4].text == "{"):
                continue
            brace = k + 4
            stop = _statement_end(tokens, pairs, k, n)
            tail = _zod_chain(tokens, pairs, pairs[k + 3] + 1, stop)
        elif receiver == ")":
            if closers is None:
                closers = {close: open_ for open_, close in pairs.items()}
            opener = closers.get(i - 1)
            if opener and tokens[opener - 1].text == "object" and tokens[opener + 1].text == "{":
                brace = opener + 1
                tail = []
        if brace is None or pairs.get(brace) is None:
            continue
        if any(name in ("partial", "deepPartial") for name, _ in tail):
            continue
        if depths is None:
            depths = _brace_depths(tokens)
        deferred = depths[i] > 0
        required, evidence = [], []
        for key, key_idx, v_start, v_end in _object_entries(tokens, pairs, brace):
            if not _ENV_KEY.fullmatch(key) or v_start >= v_end:
                continue
            methods = _zod_chain(tokens, pairs, v_start, v_end)
            names = {name for name, _ in methods}
            for name, paren in methods:
                if name == "enum" and tokens[paren + 1].text == "[":
                    values = _array_literals(tokens, pairs, paren + 1)
                    if values and len(values) >= 2 and all(re.fullmatch(r"[\w.:/-]{1,48}", v) for v in values):
                        conditions.append((
                            (
                                f"When setting {key}, choose one of {', '.join(values)}; "
                                "the environment schema rejects other values."
                            ),
                            [module.evidence(key_idx), module.evidence(paren), module.evidence(i)],
                        ))
                if name == "default" and pairs.get(paren) == paren + 2:
                    value = _literal(tokens[paren + 1])
                    if value and re.fullmatch(r"[\w./@:+-]{1,80}", value):
                        module.env_defaults.setdefault(key, value)
            is_required = bool(methods) and not names & _ZOD_NOT_REQUIRED
            records.append({
                "variable": key,
                "requirement": "required" if is_required else "unconfirmed",
                "tokenScope": "unknown",
                "evidence": [module.evidence(key_idx), module.evidence(i)],
            })
            if is_required:
                required.append(key)
                evidence.append(module.evidence(key_idx))
        if required:
            when = (
                "whether at startup or on first use is not traced"
                if deferred
                else "it is parsed when the module loads"
            )
            conditions.append((
                (
                    f"Set {', '.join(required[:16])} in the environment; the environment schema "
                    f"rejects a missing value ({when})."
                ),
                [*evidence[:8], module.evidence(i)],
            ))
    return conditions, records


def _argv_checks(module):
    """Argument-count and allowlist checks on `process.argv` that reject at startup."""
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    arrays = {}  # name -> offset of user arguments (2 for process.argv, 0 for slice(2))
    positions = {}  # name -> (user position, index)
    for i in range(2, n - 6):
        if tokens[i].text != "process" or tokens[i - 1].text != "=" or not re.fullmatch(ID, tokens[i - 2].text):
            continue
        words = [t.text for t in tokens[i + 1 : i + 8]]
        if words[:2] == [".", "argv"] and words[2:3] in ([";"], [","], ["}"]):
            arrays[tokens[i - 2].text] = 2
        elif words[:7] == [".", "argv", ".", "slice", "(", "2", ")"]:
            arrays[tokens[i - 2].text] = 0
    if not arrays:
        return
    for i in range(2, n - 4):
        name = tokens[i].text
        if (
            name in arrays
            and tokens[i - 1].text == "="
            and re.fullmatch(ID, tokens[i - 2].text)
            and tokens[i + 1].text == "["
            and re.fullmatch(r"\d", tokens[i + 2].text)
            and tokens[i + 3].text == "]"
            and tokens[i + 4].text in (";", ",")
        ):
            position = int(tokens[i + 2].text) - arrays[name] + 1
            if position >= 1:
                positions[tokens[i - 2].text] = (position, i)
    lists = {}
    for i in range(n - 4):
        if tokens[i].text == "const" and tokens[i + 2].text == "=" and tokens[i + 3].text == "[":
            values = _array_literals(tokens, pairs, i + 3)
            if values and len(values) >= 2 and all(re.fullmatch(r"[\w.:/-]{1,48}", v) for v in values):
                lists[tokens[i + 1].text] = (values, i + 1)
    def returns_before(idx):
        """Whether the enclosing block has a `return` before idx (an earlier exit path)."""
        depth = 0
        for k in range(idx - 1, -1, -1):
            text = tokens[k].text
            if text == "}":
                depth += 1
            elif text == "{":
                if depth == 0:
                    return False
                depth -= 1
            elif text == "return":
                return True
        return False

    for if_idx, cond_open, cond_close, body_start, body_end in _iter_if_statements(tokens, pairs):
        words = [t.text for t in tokens[cond_open + 1 : cond_close]]
        rejected, reject_idx = _is_reject_stmt(tokens, pairs, body_start, body_end)
        if not rejected or returns_before(if_idx):
            continue  # After an earlier return the check covers only some invocations.
        # args.length < K
        if len(words) == 5 and words[0] in arrays and words[1:4] == [".", "length", "<"] and re.fullmatch(r"\d", words[4]):
            needed = int(words[4]) - arrays[words[0]]
            if needed >= 1:
                noun = "argument" if needed == 1 else "arguments"
                count = "one" if needed == 1 else str(needed)
                yield (
                    f"Supply at least {count} command-line {noun} to pass the startup check.",
                    [module.evidence(cond_open + 1), module.evidence(if_idx), module.evidence(reject_idx)],
                )
        # !LIST.includes(var)
        if (
            len(words) == 7
            and words[0] == "!"
            and words[1] in lists
            and words[2:5] == [".", "includes", "("]
            and words[5] in positions
            and words[6] == ")"
        ):
            values, list_idx = lists[words[1]]
            position, read_idx = positions[words[5]]
            yield (
                (
                    f"Command-line argument {position} must be one of {', '.join(values)}; "
                    "other values exit at startup."
                ),
                [
                    module.evidence(read_idx),
                    module.evidence(list_idx),
                    module.evidence(if_idx),
                    module.evidence(reject_idx),
                ],
            )


def collect(report, members):
    cache = {}
    remaining = _MAX_TOTAL_BYTES

    def read(path):
        nonlocal remaining
        if path not in cache:
            data = members.get(path)
            cache[path] = None
            if data is not None and len(data) <= min(remaining, _MAX_MODULE_BYTES) and len(cache) <= _MAX_MODULES:
                remaining -= len(data)
                try:
                    cache[path] = Module(path, data)
                except (ValueError, UnicodeError):
                    pass
        return cache[path]

    queue = deque()
    queued = set()
    for entry in report["details"]["entrypoints"]:
        if not entry.get("present") or entry["label"] == "(main)":
            continue
        path = PurePosixPath(entry["member"])
        if path in members and path not in queued:
            queued.add(path)
            queue.append(path)
            if len(queued) >= _MAX_MODULES:
                break

    reachable = []
    while queue and len(reachable) < _MAX_MODULES:
        path = queue.popleft()
        module = read(path)
        if module is None:
            continue
        reachable.append(module)
        for spec in module.relative_imports():
            dep = _relative(module, spec, read)
            if dep is not None:
                dep_path = PurePosixPath(dep.path)
                if dep_path not in queued:
                    queued.add(dep_path)
                    queue.append(dep_path)

    # Pre-collect per-module yargs/parseArgs conditions and descriptive cross-module flag bindings
    module_yargs = {}
    module_parse_args = {}
    module_local_extra = {}
    cross_bindings = {}  # module.path -> [(flag, descriptive_refs, parse_ev)]
    for module in reachable:
        y_conds, y_binds = _yargs_analysis(module)
        p_conds, p_binds = _node_parse_args_analysis(module)
        module_yargs[module.path] = y_conds
        module_parse_args[module.path] = p_conds
        module_local_extra[module.path] = [
            (flag, refs, module.evidence(idx)) for flag, refs, idx in (*y_binds, *p_binds)
        ]
        descriptive = []
        for flag, refs, idx in (*_parsed_flag_bindings(module), *y_binds, *p_binds):
            long_refs = {r for r in refs if len(r) >= 4}
            if long_refs:
                descriptive.append((flag, long_refs, module.evidence(idx)))
        cross_bindings[module.path] = descriptive

    seen = set(report.get("conditions", []))
    cred_by_var = {}
    rank = {"unconfirmed": 0, "optional": 1, "required": 2}
    for module in reachable:
        env_conditions, env_records = _env_credentials(module)
        schema_conditions, schema_records = _env_schema(module)
        for rec in (*env_records, *schema_records):
            var = rec["variable"]
            prev = cred_by_var.get(var)
            if prev is None or rank[rec["requirement"]] > rank[prev["requirement"]]:
                cred_by_var[var] = rec
            elif rank[rec["requirement"]] == rank[prev["requirement"]]:
                prev["evidence"] = _dedup_ev([*prev["evidence"], *rec["evidence"]])

        extra = [
            item
            for path, items in cross_bindings.items()
            if path != module.path
            for item in items
        ]
        local_extra = module_local_extra[module.path]
        detectors = (
            *_direct(module),
            *_commander(module),
            *_positional(module),
            *_enum_checks(module),
            *_cross_option_compatibility(module),
            *_forwarded(module, read),
            *module_yargs[module.path],
            *module_parse_args[module.path],
            *_auth_middleware_flags(module, (*local_extra, *extra)),
            *_http_protocol_guard(module, (*local_extra, *extra)),
            *_positional_transport_switch(module),
            *_port_range_and_http_branch(module),
            *_node_version_guard(module),
            *_fips_flag_guard(module),
            *env_conditions,
            *schema_conditions,
            *_argv_checks(module),
        )
        for condition, evidence in detectors:
            if condition in seen:
                continue
            seen.add(condition)
            report.setdefault("conditions", []).append(condition)
            report["details"].setdefault("installationConditions", []).append(
                {
                    "condition": condition,
                    "evidence": _dedup_ev(evidence),
                    "effectiveAuthorization": "unknown",
                }
            )
    conditions = report.get("conditions", [])
    _declared_switches(report, reachable, conditions)
    defaults = {}
    for module in reachable:
        for variable, value in getattr(module, "env_defaults", {}).items():
            defaults.setdefault(variable, value)
    _env_switches(report, cred_by_var, conditions, defaults)
    # Source trees can expose both Python and JS entry points. Merge only
    # after classifying JS switches so a Python credential stays a credential.
    for prior in report["details"].get("credentialRequirements", []):
        var = prior["variable"]
        current = cred_by_var.get(var)
        if current is None or rank[prior["requirement"]] >= rank[current["requirement"]]:
            cred_by_var[var] = prior
            if current and prior["requirement"] == current["requirement"]:
                prior["evidence"] = _dedup_ev([*prior["evidence"], *current["evidence"]])
        elif prior.get("uses"):
            current["uses"] = prior["uses"]
    if cred_by_var:
        report["details"]["credentialRequirements"] = list(cred_by_var.values())[:64]
    report["coverage"]["installation_conditions"] = "partial"


def _switch(report, subject, source, kind, note, evidence):
    report["details"].setdefault("declaredSwitches", []).append(
        {
            "subject": subject,
            "source": source,
            "kind": kind,
            "note": note,
            "evidence": evidence,
            "effect": "not_traced",
            "effectiveAuthorization": "unknown",
        }
    )


def _explained(subject, conditions):
    return any(re.search(rf"(?<![\w-]){re.escape(subject)}(?![\w-])", c) for c in conditions)


_ALL_INTERFACES = {"0.0.0.0", "::", "[::]"}


def _env_switches(report, cred_by_var, conditions, defaults=None):
    """Unconfirmed environment reads named like safety switches: settings, not credentials.

    A variable whose declared default is an all-interfaces address is a bind address.
    """
    defaults = defaults or {}
    for variable in list(cred_by_var):
        row = cred_by_var[variable]
        switch = env_switch(variable)
        if switch is None and defaults.get(variable) in _ALL_INTERFACES:
            switch = (
                "bind_address",
                (
                    f"{variable} sets the listen address and defaults to {defaults[variable]} (all "
                    "interfaces); set it to a loopback address unless remote clients must connect."
                ),
            )
        if row["requirement"] != "unconfirmed" or switch is None:
            continue
        kind, note = switch
        evidence = row["evidence"][:4]
        report["details"].setdefault("environmentSettings", []).append(
            {"variable": variable, "kind": f"{kind}_switch", "evidence": evidence}
        )
        del cred_by_var[variable]
        if not _explained(variable, conditions):
            _switch(report, variable, "environment", kind, note, evidence)


def _declared_switches(report, reachable, conditions):
    """Declared CLI options and positional defaults whose effect the detectors did not trace.

    Flags that a traced installation condition already explains are skipped. The full
    option inventory, switch or not, is kept in ``cliOptions``.
    """
    objects = {}
    for module in reachable:
        tokens = module.tokens
        for i in range(len(tokens) - 3):
            if (
                tokens[i].text in ("const", "let", "var")
                and tokens[i + 2].text == "="
                and tokens[i + 3].text == "{"
            ):
                objects.setdefault(tokens[i + 1].text, []).append((module, i + 3))

    def resolve(name):
        hits = objects.get(name, ())
        return hits[0] if len(hits) == 1 else None

    uses_yargs = any(token.text == "yargs" for module in reachable for token in module.tokens)
    inventory = {}
    for module in reachable:
        tables = yargs_tables(module) if uses_yargs else []
        for option in (*declared_options(module, resolve), *tables):
            flag = option["flag"]
            evidence = option["module"].evidence(option["index"])
            known = inventory.get(flag)
            if known is None:
                inventory[flag] = known = {
                    "flag": flag,
                    "parser": option["parser"],
                    "takesValue": option["value"],
                    "evidence": [evidence],
                    "_options": [option],
                }
            else:
                known["evidence"] = _dedup_ev([*known["evidence"], evidence])[:8]
                known["_options"].append(option)
                if known["takesValue"] is None:
                    known["takesValue"] = option["value"]
            for key in ("choices", "default"):
                if option[key] and key not in known:
                    known[key] = option[key]
    count = 0
    for flag, known in inventory.items():
        if _explained(flag, conditions):
            continue
        merged = {
            "flag": flag,
            "value": known["takesValue"],
            "choices": known.get("choices"),
            "default": known.get("default"),
            "hints": set().union(*(o["hints"] for o in known["_options"])),
        }
        for kind, note in option_notes(merged):
            if count < 48:
                _switch(report, flag, "cli_option", kind, note, known["evidence"])
                count += 1
    for module in reachable:
        for subject, value, index in positional_defaults(module):
            if any(f"(default: {value})" in c for c in conditions):
                continue  # A positional switch detector already explained this argument.
            _switch(
                report,
                subject,
                "positional_argument",
                "default_override",
                f"Command-line {subject} overrides the built-in default ({value}).",
                [module.evidence(index)],
            )
    if inventory:
        report["details"]["cliOptions"] = [
            {k: v for k, v in known.items() if not k.startswith("_")}
            for known in list(inventory.values())[:128]
        ]


def _py_attr_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _py_ev(member, node):
    return {
        "member": member,
        "line": node.lineno,
        "column": node.col_offset + 1,
        "layer": "static",
    }


def _py_is_reject_body(stmts):
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
            break
        if isinstance(stmt, ast.Raise):
            return stmt
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            fn = _py_attr_name(stmt.value.func)
            if fn in {"sys.exit", "exit", "quit"}:
                arg = stmt.value.args[0] if stmt.value.args else None
                if isinstance(arg, ast.Constant) and isinstance(arg.value, int) and arg.value > 0:
                    return stmt
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    return stmt
    return None


def _py_collect_constants(py_files):
    """Resolve unambiguous module constants and explicit imports from scanned files."""
    per_file, counts = {}, {}

    def _extract(value):
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return value.value
        if isinstance(value, (ast.List, ast.Tuple)):
            elts = [
                e.value
                for e in value.elts
                if isinstance(e, ast.Constant) and isinstance(e.value, str)
            ]
            if len(elts) == len(value.elts) and len(elts) >= 2:
                return elts
        return None

    for member, tree in py_files[:64]:
        fmap = {}
        counts[member] = _py_binding_counts(tree)
        for stmt in tree.body:
            target = None
            val_node = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                target = stmt.targets[0].id
                val_node = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                target = stmt.target.id
                val_node = stmt.value
            if not target or val_node is None or counts[member][target] != 1:
                continue
            val = _extract(val_node)
            if val is None:
                continue
            fmap[target] = (member, stmt, val)
        per_file[member] = fmap

    # Only follow direct imports. A same-named constant in an unrelated file
    # says nothing about a local argument or a dynamically computed key.
    resolved = {member: dict(values) for member, values in per_file.items()}
    for member, tree in py_files[:64]:
        for stmt in tree.body:
            if not isinstance(stmt, ast.ImportFrom):
                continue
            module = (stmt.module or "").replace(".", "/")
            if stmt.level:
                parents = PurePosixPath(member).parents
                if stmt.level > len(parents):
                    continue
                stem = parents[stmt.level - 1] / module
                paths = [str(stem / "__init__.py")]
                if module:
                    paths.append(f"{stem}.py")
                matches = [path for path in paths if path in per_file]
            else:
                paths = (f"/{module}.py", f"/{module}/__init__.py")
                matches = [path for path in per_file if ("/" + path).endswith(paths)]
            if len(matches) != 1:
                continue
            constants = per_file[matches[0]]
            for alias in stmt.names:
                local = alias.asname or alias.name
                if counts[member][local] == 1 and alias.name in constants:
                    resolved[member][local] = constants[alias.name]
    return resolved


def _py_resolve_str(node, file_consts):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, []
    if isinstance(node, ast.Name):
        entry = file_consts.get(node.id)
        if entry and isinstance(entry[2], str):
            return entry[2], [_py_ev(entry[0], entry[1])]
    return None, []


def _py_resolve_str_seq(node, file_consts):
    if isinstance(node, (ast.List, ast.Tuple)):
        vals = [
            e.value
            for e in node.elts
            if isinstance(e, ast.Constant) and isinstance(e.value, str)
        ]
        if len(vals) == len(node.elts) and len(vals) >= 2:
            return vals, []
    if isinstance(node, ast.Name):
        entry = file_consts.get(node.id)
        if entry and isinstance(entry[2], list):
            return entry[2], [_py_ev(entry[0], entry[1])]
    return None, []


def _py_scope_flag_condition(flag, is_bool):
    if re.search(r"(?:^|-)(?:allow(?:ed)?-private|allow-dangerous|unsafe|disable-?auth|ignore-robots)", flag):
        return f"Passing {flag} relaxes default restrictions; omit it unless explicitly needed."
    if is_bool:
        return f"Pass {flag} when starting this CLI to apply its restriction."
    return f"Pass {flag} when starting this CLI to restrict scope."


_PY_SCOPE_FLAG_RE = re.compile(
    r"(?:^|-)(?:allow(?:ed)?|private|repo(?:sitory)?|read-?only|root|dir|unsafe|disable-?auth|ignore-robots)(?:-|$)"
)


def _py_find_attr_uses(stmts, obj_name, attr_name):
    uses = []
    for stmt in stmts:
        for sub in ast.walk(stmt):
            if (
                isinstance(sub, ast.Attribute)
                and isinstance(sub.value, ast.Name)
                and sub.value.id == obj_name
                and sub.attr == attr_name
            ):
                uses.append(sub)
                break
    return uses


def _py_find_name_uses(stmts, var_name):
    uses = []
    for stmt in stmts:
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Name) and sub.id == var_name:
                uses.append(sub)
                break
    return uses


@dataclass
class _PythonEnvRead:
    variable: str
    default: ast.expr | None
    direct_lookup: bool
    evidence: list


def _py_binding_counts(tree):
    counts = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.alias):
            counts[node.asname or node.name.split(".")[0]] += 1
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] += 1
        elif isinstance(node, ast.arg):
            counts[node.arg] += 1
        elif isinstance(node, (
            ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef,
            ast.ExceptHandler, ast.MatchAs, ast.MatchStar,
        )):
            counts[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            counts[node.rest] += 1
    return counts


def _py_imports(tree):
    """Resolve unambiguous module-level imports, dropping potentially shadowed names."""
    counts = _py_binding_counts(tree)
    imports = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for item in stmt.names:
                root = item.name.split(".")[0]
                imports[item.asname or root] = item.name if item.asname else root
        elif isinstance(stmt, ast.ImportFrom) and not stmt.level:
            for item in stmt.names:
                imports[item.asname or item.name] = f"{stmt.module}.{item.name}"
    return {name: target for name, target in imports.items() if counts[name] == 1}


def _py_qualified(node, imports):
    if not isinstance(node, (ast.Attribute, ast.Name)):
        return ""
    head, dot, tail = _py_attr_name(node).partition(".")
    return imports.get(head, "") + dot + tail


def _py_env_read(node, member, file_consts, imports):
    direct = (isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load)
              and _py_qualified(node.value, imports) == "os.environ")
    default = None
    if direct:
        key = node.slice
    elif isinstance(node, ast.Call) and _py_qualified(node.func, imports) in {"os.getenv", "os.environ.get"} and node.args:
        key = node.args[0]
        default = node.args[1] if len(node.args) > 1 else next(
            (kw.value for kw in node.keywords if kw.arg == "default"), None
        )
        if any(kw.arg is None for kw in node.keywords):
            return None
    else:
        return None
    var, extra_ev = _py_resolve_str(key, file_consts)
    if not var or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var):
        return None
    return _PythonEnvRead(var, default, direct, [_py_ev(member, node), *extra_ev])


def _py_missing_env(test, bindings, read_env):
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        operand = test.operand
        comparison = "falsy"
    elif (isinstance(test, ast.Compare) and len(test.ops) == 1
          and isinstance(test.comparators[0], ast.Constant)):
        literal = test.comparators[0].value
        if isinstance(test.ops[0], ast.Is) and literal is None:
            comparison = "none"
        elif isinstance(test.ops[0], ast.Eq) and literal == "":
            comparison = "empty"
        else:
            return None
        operand = test.left
    else:
        return None
    read = bindings.get(operand.id) if isinstance(operand, ast.Name) else read_env(operand)
    if read is None or read.direct_lookup:
        return None
    if read.default is None or isinstance(read.default, ast.Constant):
        fallback = None if read.default is None else read.default.value
        if ((comparison == "falsy" and not fallback) or (comparison == "none" and fallback is None)
                or (comparison == "empty" and fallback == "")):
            return read
    return None


def _py_rebound_names(stmt):
    pending = [stmt]
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield node.name
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            yield node.id
        elif isinstance(node, ast.alias):
            yield node.asname or node.name.split(".")[0]
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            yield node.name
        elif isinstance(node, ast.MatchMapping) and node.rest:
            yield node.rest
        pending.extend(ast.iter_child_nodes(node))


def _py_eager_subscripts(expr):
    """Only descend into expression parts evaluated without a branch or iteration."""
    pending = [expr]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Subscript):
            yield node
        if isinstance(node, (ast.Call, ast.keyword, ast.Attribute, ast.Subscript, ast.Slice,
                             ast.BinOp, ast.UnaryOp, ast.JoinedStr, ast.FormattedValue,
                             ast.List, ast.Dict, ast.Set, ast.Tuple, ast.Starred)):
            pending.extend(ast.iter_child_nodes(node))
        elif isinstance(node, ast.BoolOp):
            pending.append(node.values[0])
        elif isinstance(node, ast.IfExp):
            pending.append(node.test)
        elif isinstance(node, ast.Compare):
            pending.extend((node.left, node.comparators[0]))


def _py_auth_header_use(stmts, variable):
    """Find the guarded value in an actual header assignment or dictionary entry."""
    for stmt in stmts:
        if variable in _py_rebound_names(stmt):
            break
        pairs = []
        if isinstance(stmt, ast.Assign):
            pairs.extend((t.slice, stmt.value) for t in stmt.targets if isinstance(t, ast.Subscript))
        value = getattr(stmt, "value", None)
        if isinstance(value, ast.expr):
            for mapping in (n for n in ast.walk(value) if isinstance(n, ast.Dict)):
                pairs.extend(zip(mapping.keys, mapping.values))
        for key, expr in pairs:
            if (isinstance(key, ast.Constant) and isinstance(key.value, str)
                    and key.value.lower() in {"authorization", "x-api-key"}
                    and any(isinstance(n, ast.Name) and n.id == variable for n in ast.walk(expr))):
                return key
    return None


def _py_click_sources(keywords):
    """Return literal environment alternatives and whether other input paths are possible."""
    spec = keywords.get("envvar")
    candidates = spec.elts if isinstance(spec, (ast.List, ast.Tuple)) else [spec]
    names = []
    uncertain = None in keywords  # **kwargs
    for item in candidates:
        if item is None or (isinstance(item, ast.Constant) and item.value is None):
            continue
        if (isinstance(item, ast.Constant) and isinstance(item.value, str)
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", item.value)):
            names.append(item.value)
        else:
            uncertain = True
    default = keywords.get("default")
    prompt = keywords.get("prompt")
    multiple = keywords.get("multiple")
    empty_multi = (isinstance(multiple, ast.Constant) and multiple.value is True
                   and isinstance(default, (ast.List, ast.Tuple)) and not default.elts)
    # Click 8.1 and 8.5 differ on explicit default=None for a required option.
    # Treat a declared default as a possible source unless it is known to be missing.
    has_default = default is not None and not empty_multi
    has_prompt = prompt is not None and not (
        isinstance(prompt, ast.Constant) and (prompt.value is False or prompt.value is None)
    )
    return names, uncertain or has_default or has_prompt


def _py_config_reads(tree, read_env, member, imports):
    """Recognize path construction and logging-level lookups following an environment read."""
    levels = {"logging.DEBUG", "logging.INFO", "logging.WARNING", "logging.ERROR", "logging.CRITICAL"}
    maps = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
        elif isinstance(stmt, ast.AnnAssign):
            target = stmt.target
        else:
            continue
        value = stmt.value
        if (isinstance(target, ast.Name) and isinstance(value, ast.Dict) and value.keys
                and all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in value.keys)
                and all(_py_qualified(v, imports) in levels for v in value.values)):
            maps[target.id] = stmt
    if maps:
        counts = _py_binding_counts(tree)
        maps = {name: stmt for name, stmt in maps.items() if counts[name] == 1}
        # A map passed elsewhere or mutated through a subscript is no longer proven literal.
        receivers = {n.func.value for n in ast.walk(tree) if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Attribute) and n.func.attr == "get"}
        for n in ast.walk(tree):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n not in receivers:
                maps.pop(n.id, None)
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for binding, use in zip(fn.body, fn.body[1:]):
            if not (isinstance(binding, ast.Assign) and len(binding.targets) == 1
                    and isinstance(binding.targets[0], ast.Name)):
                continue
            local = binding.targets[0].id
            value = binding.value
            if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                    and value.func.attr == "upper" and not value.args and not value.keywords):
                value = value.func.value
            read = read_env(value)
            if not read:
                continue
            if read.variable.endswith("_CONFIG_PATH") and isinstance(use, ast.If):
                if not (isinstance(use.test, ast.Name) and use.test.id == local and use.body
                        and isinstance(use.body[0], (ast.Assign, ast.AnnAssign))):
                    continue
                call = use.body[0].value
                if (isinstance(call, ast.Call) and _py_qualified(call.func, imports) == "pathlib.Path"
                        and len(call.args) == 1 and not call.keywords and isinstance(call.args[0], ast.Name)
                        and call.args[0].id == local):
                    yield read.variable, "config_path", [*read.evidence, _py_ev(member, call)]
            elif read.variable.endswith("_LOG_LEVEL") and isinstance(use, ast.Return):
                call = use.value
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "get"
                        and len(call.args) == 2 and isinstance(call.args[0], ast.Name) and call.args[0].id == local
                        and _py_qualified(call.args[1], imports) in levels
                        and isinstance(call.func.value, ast.Name) and call.func.value.id in maps):
                    yield read.variable, "log_level", [*read.evidence, _py_ev(member, maps[call.func.value.id]),
                                                       _py_ev(member, call)]


def _py_connection_defaults(tree, read_env, member):
    """Recognize connection parameters with environment-backed literal defaults."""
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        args = fn.args
        positional = args.posonlyargs + args.args
        defaults = zip(reversed(positional), reversed(args.defaults))
        for arg, expr in [*defaults, *zip(args.kwonlyargs, args.kw_defaults)]:
            if arg.arg not in {"protocol", "host", "port"}:
                continue
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "lower" and not expr.args and not expr.keywords:
                expr = expr.func.value
            if isinstance(expr, ast.Call) and _py_attr_name(expr.func) in {"str", "int"} and len(expr.args) == 1 and not expr.keywords:
                expr = expr.args[0]
            read = read_env(expr)
            if (read and read.variable.lower().split("_")[-1] == arg.arg
                    and isinstance(read.default, ast.Constant) and read.default.value is not None):
                yield read.variable, arg.arg, [_py_ev(member, arg), *read.evidence]


def _py_transport_settings(tree, read_env, member, imports):
    """Match normalized connection options inside a FastMCP run function."""
    writes = Counter(name for stmt in tree.body for name in _py_rebound_names(stmt))
    servers = {target.id for stmt in tree.body if isinstance(stmt, ast.Assign)
               and isinstance(stmt.value, ast.Call)
               and _py_qualified(stmt.value.func, imports) in {"fastmcp.FastMCP", "mcp.server.fastmcp.FastMCP"}
               for target in stmt.targets if isinstance(target, ast.Name) and writes[target.id] == 1}
    if not servers:
        return
    # Resolve a local helper only when its key parameter is read directly
    # before any assignment, and its result is passed to the boolean run option.
    helpers = {}
    for helper in tree.body:
        if not isinstance(helper, ast.FunctionDef) or helper.decorator_list or not helper.args.args:
            continue
        body = helper.body[1:] if ast.get_docstring(helper) is not None else helper.body
        if not body or not isinstance(body[0], ast.Assign):
            continue
        lookup = body[0].value
        if (isinstance(lookup, ast.Call) and _py_qualified(lookup.func, imports) in {"os.getenv", "os.environ.get"}
                and len(lookup.args) == 1 and not lookup.keywords and isinstance(lookup.args[0], ast.Name)
                and lookup.args[0].id == helper.args.args[0].arg and not helper.args.posonlyargs
                and writes[helper.name] == 1):
            helpers[helper.name] = lookup
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        local_names = {arg.arg for arg in ast.walk(fn.args) if isinstance(arg, ast.arg)}
        local_names.update(name for stmt in fn.body for name in _py_rebound_names(stmt))
        visible_servers = servers - local_names
        if not visible_servers:
            continue
        nodes = []
        pending = list(reversed(fn.body))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
                                 ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                continue
            nodes.append(node)
            pending.extend(reversed(list(ast.iter_child_nodes(node))))
        runs = [n for n in nodes if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name) and n.func.value.id in visible_servers and n.func.attr == "run"]
        if helpers:
            run_ids = {id(run) for run in runs}
            for parent in [fn, *nodes]:
                for _, statements in ast.iter_fields(parent):
                    if not isinstance(statements, list):
                        continue
                    for assignment, invocation in pairwise(statements):
                        if not (isinstance(invocation, ast.Expr) and id(invocation.value) in run_ids
                                and isinstance(assignment, ast.Assign) and len(assignment.targets) == 1
                                and isinstance(assignment.targets[0], ast.Name)):
                            continue
                        run = invocation.value
                        option = next((kw.value for kw in run.keywords if kw.arg == "stateless_http"), None)
                        call = assignment.value
                        if not (isinstance(option, ast.Name) and option.id == assignment.targets[0].id
                                and isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                                and call.func.id in helpers and call.func.id not in local_names and call.args
                                and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)
                                and re.fullmatch(r"[A-Z_][A-Z_0-9]*", call.args[0].value)):
                            continue
                        yield call.args[0].value, "stateless_http", [
                            _py_ev(member, helpers[call.func.id]), _py_ev(member, assignment), _py_ev(member, run)]
        options = {k.arg for run in runs for k in run.keywords}
        for stmt in nodes:
            if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                continue
            role = stmt.targets[0].id.removesuffix("_raw")
            if role not in options or role not in {"transport", "host", "port", "path"}:
                continue
            expr = stmt.value
            if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or) and isinstance(expr.values[-1], ast.Constant):
                expr = expr.values[0]
            while (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
                   and expr.func.attr in {"strip", "lower"} and not expr.args and not expr.keywords):
                expr = expr.func.value
            read = read_env(expr)
            if read and read.variable.endswith("_" + role.upper()):
                yield read.variable, role, [*read.evidence, _py_ev(member, stmt)]


def _py_tool_header_uses(tree, read_env, member):
    """Follow a stable module binding into a request header in a tool handler."""
    bindings = {}
    writes = Counter(name for stmt in tree.body for name in _py_rebound_names(stmt))
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            read = read_env(stmt.value)
            if read and writes[name] == 1:
                bindings[name] = read
    for fn in tree.body:
        if not bindings or not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decorator = next((d for d in fn.decorator_list if isinstance(d, ast.Call)
                          and isinstance(d.func, ast.Attribute) and d.func.attr in {"tool", "call_tool"}), None)
        if decorator is None:
            continue
        hidden = {a.arg for a in ast.walk(fn.args) if isinstance(a, ast.arg)}
        hidden.update(name for stmt in fn.body for name in _py_rebound_names(stmt))
        pending = list(reversed(fn.body))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            pending.extend(ast.iter_child_nodes(node))
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"request", "get", "put", "post", "patch", "delete"}):
                continue
            for kw in node.keywords:
                if kw.arg != "headers" or not isinstance(kw.value, ast.Dict):
                    continue
                for key, value in zip(kw.value.keys, kw.value.values):
                    if not (isinstance(key, ast.Constant) and isinstance(key.value, str)
                            and key.value.lower() in {"authorization", "x-api-key"}):
                        continue
                    # Restrict the flow to a direct value or direct f-string interpolation.
                    parts = [v.value for v in value.values if isinstance(v, ast.FormattedValue)] if isinstance(value, ast.JoinedStr) else [value]
                    for part in parts:
                        if isinstance(part, ast.Name) and part.id not in hidden and part.id in bindings:
                            read = bindings[part.id]
                            yield read.variable, {"kind": "tool_request_header", "handler": fn.name,
                                "header": key.value, "evidence": [*read.evidence, _py_ev(member, decorator), _py_ev(member, key)]}


def _py_settings_credentials(tree, imports, member):
    """Inspect explicit environment aliases on credential fields of Pydantic settings."""
    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef) or len(cls.bases) != 1 or cls.keywords or cls.decorator_list:
            continue
        if _py_qualified(cls.bases[0], imports) != "pydantic_settings.BaseSettings":
            continue
        config_nodes = [s.value for s in cls.body if isinstance(s, ast.Assign)
                        and any(isinstance(t, ast.Name) and t.id == "model_config" for t in s.targets)]
        plain_config = all(isinstance(c, ast.Call) and not c.args
                           and _py_qualified(c.func, imports) == "pydantic_settings.SettingsConfigDict"
                           and all(k.arg in {"env_file", "extra"} for k in c.keywords) for c in config_nodes)
        custom = [s for s in cls.body if isinstance(s, ast.FunctionDef) and s.name == "settings_customise_sources"]
        env_enabled = all(len(s.body) == 1 and isinstance(s.body[0], ast.Return)
                          and isinstance(s.body[0].value, ast.Tuple)
                          and any(isinstance(n, ast.Name) and n.id == "env_settings" for n in s.body[0].value.elts)
                          and any(a.arg == "env_settings" for a in s.args.args) for s in custom)
        if not env_enabled:
            continue
        fields = {}
        defaults = {}
        for stmt in cls.body:
            if (plain_config and isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                    and isinstance(stmt.value, ast.Constant)):
                name = stmt.target.id
                defaults[name] = stmt.value.value
                if re.search(r"(?:^|_)(?:api_key|token|password|secret|credential)$", name, re.IGNORECASE):
                    fields[name] = (name.upper(), stmt)
                continue
            if not (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                    and isinstance(stmt.value, ast.Call) and _py_qualified(stmt.value.func, imports) == "pydantic.Field"):
                continue
            options = {kw.arg: kw.value for kw in stmt.value.keywords}
            default = options.get("default", stmt.value.args[0] if stmt.value.args else None)
            if isinstance(default, ast.Constant) and default.value is not Ellipsis:
                defaults[stmt.target.id] = default.value
            alias = options.get("validation_alias", options.get("alias"))
            if alias is None and plain_config and None not in options:
                alias = ast.Constant(stmt.target.id.upper())
            if (isinstance(alias, ast.Constant) and isinstance(alias.value, str)
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", alias.value)
                    and re.search(r"(?:^|_)(?:api_key|token|password|secret|credential)$", stmt.target.id)):
                fields[stmt.target.id] = (alias.value, stmt)
        if not fields:
            continue
        # A validator can override a declared default. Follow only after-validators
        # whose guarded branches are skipped under the literal default configuration.
        simple = True
        for stmt in cls.body:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                target = stmt.target if isinstance(stmt, ast.AnnAssign) else stmt.targets[0]
                if isinstance(target, ast.Name) and target.id == "model_config" and not plain_config:
                    simple = False
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if stmt in custom:
                continue
            if (len(stmt.decorator_list) == 1 and isinstance(stmt.decorator_list[0], ast.Name)
                    and stmt.decorator_list[0].id == "property" and stmt.name not in fields):
                continue
            if stmt.name == "model_post_init" and not stmt.decorator_list:
                # A hook which only normalizes numeric settings and logs messages
                # does not impose a presence check on a string credential.
                numeric = {n for n, value in defaults.items() if type(value) in (float, int)}
                numeric_receivers = {id(a.value) for a in ast.walk(stmt) if isinstance(a, ast.Attribute)
                                     and a.attr in numeric}
                safe = all(
                    not isinstance(n, (ast.Raise, ast.Assert, ast.Subscript))
                    and (not isinstance(n, ast.Call) or _py_attr_name(n.func) in {"logger.warning", "hasattr"})
                    and (not isinstance(n, ast.Name) or n.id != "self" or id(n) in numeric_receivers)
                    for n in ast.walk(stmt)
                )
                if safe:
                    continue
            if stmt.name in {"__init__", "model_post_init"}:
                simple = False
            if not stmt.decorator_list:
                continue
            dec = stmt.decorator_list[0]
            if not (len(stmt.decorator_list) == 1 and isinstance(dec, ast.Call)
                    and _py_qualified(dec.func, imports) == "pydantic.model_validator"
                    and any(k.arg == "mode" and isinstance(k.value, ast.Constant) and k.value.value == "after" for k in dec.keywords)):
                simple = False
                continue
            for step in stmt.body:
                if isinstance(step, ast.Return) and isinstance(step.value, ast.Name) and step.value.id == "self":
                    continue
                if (isinstance(step, ast.If) and not step.orelse and isinstance(step.test, ast.Attribute)
                        and isinstance(step.test.value, ast.Name) and step.test.value.id == "self"
                        and step.test.attr in defaults and not defaults[step.test.attr]):
                    continue
                simple = False
        for name, (alias, field) in fields.items():
            annotation = field.annotation
            nullable = ((isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr)
                         and any(isinstance(t, ast.Constant) and t.value is None for t in (annotation.left, annotation.right)))
                        or (isinstance(annotation, ast.Subscript) and _py_qualified(annotation.value, imports) == "typing.Optional"))
            # Validate just the supported literal defaults. A non-nullable field with
            # default None can itself fail BaseSettings default validation.
            has_default = (name in defaults and (
                (nullable and defaults[name] is None)
                or (isinstance(defaults[name], str) and _py_attr_name(annotation) == "str")
            ))
            status = "optional" if simple and has_default else "unconfirmed"
            yield alias, status, {"kind": "settings_field", "model": cls.name, "field": name,
                                  "evidence": [_py_ev(member, cls), _py_ev(member, field)]}


def _py_cli_env_alternatives(tree, member, file_consts):
    """Match a parser's credential option, environment fallback and missing-value rejection."""
    module_imports = _py_imports(tree)
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        scope = ast.Module(body=fn.body, type_ignores=[])
        writes = _py_binding_counts(fn)
        imports = {key: value for key, value in module_imports.items() if not writes[key]}
        imports.update({key: value for key, value in _py_imports(scope).items() if writes[key] == 1})
        for start, factory in enumerate(fn.body):
            if not (isinstance(factory, ast.Assign) and len(factory.targets) == 1
                    and isinstance(factory.targets[0], ast.Name) and isinstance(factory.value, ast.Call)
                    and _py_qualified(factory.value.func, imports) == "argparse.ArgumentParser"):
                continue
            parser = factory.targets[0].id
            options = {}
            pos = start + 1
            while pos < len(fn.body):
                option = fn.body[pos]
                if not (isinstance(option, ast.Expr) and isinstance(option.value, ast.Call)
                        and _py_attr_name(option.value.func) == parser + ".add_argument"):
                    break
                call = option.value
                if not (len(call.args) == 1 and isinstance(call.args[0], ast.Constant)
                        and isinstance(call.args[0].value, str) and call.args[0].value.startswith("--")
                        and all(k.arg not in {"dest", None} for k in call.keywords)):
                    break
                flag = call.args[0].value
                dest = flag[2:].replace("-", "_")
                if dest in options:
                    break
                options[dest] = (flag, option)
                pos += 1
            if not options or pos + 3 > len(fn.body):
                continue
            parse, bind, guard = fn.body[pos:pos + 3]
            if not all(isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
                       for s in (parse, bind)):
                continue
            args, local = parse.targets[0].id, bind.targets[0].id
            if any(writes[name] != 1 for name in (parser, args, local)):
                continue
            if not (isinstance(parse.value, ast.Call) and _py_attr_name(parse.value.func) == parser + ".parse_args"
                    and not parse.value.args and not parse.value.keywords):
                continue
            value = bind.value
            if not (isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or) and len(value.values) == 2):
                continue
            attr = value.values[0]
            if not (isinstance(attr, ast.Attribute) and isinstance(attr.value, ast.Name)
                    and attr.value.id == args and attr.attr in options):
                continue
            flag, option = options[attr.attr]
            if (flag not in {"--api-key", "--access-token", "--auth-token", "--password", "--client-secret"}
                    or any(k.arg not in {"type", "help"} for k in option.value.keywords)):
                continue
            read = _py_env_read(value.values[1], member, file_consts, imports)
            if not read or read.direct_lookup or read.default is not None:
                continue
            if (isinstance(guard, ast.If) and isinstance(guard.test, ast.UnaryOp)
                    and isinstance(guard.test.op, ast.Not) and isinstance(guard.test.operand, ast.Name)
                    and guard.test.operand.id == local and guard.body and isinstance(guard.body[0], ast.Expr)
                    and isinstance(guard.body[0].value, ast.Call)
                    and _py_attr_name(guard.body[0].value.func) == parser + ".error"):
                yield read.variable, flag, [_py_ev(member, n) for n in (option, parse, bind, guard.body[0])]


_PY_CONFIG_OPTIONS = {
    "client-type", "host", "port", "ssl", "tenant", "database", "dotenv-path", "data-dir",
    "region", "transport", "log-level", "config-path", "output-format",
}


def _py_argparse_env_defaults(tree, imports, read_env, member):
    """Match environment defaults on a locally constructed ArgumentParser."""
    factories = {}
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        parsers = {}
        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                name = stmt.targets[0].id
                parsers.pop(name, None)
                if isinstance(stmt.value, ast.Call) and _py_qualified(stmt.value.func, imports) == "argparse.ArgumentParser":
                    parsers[name] = {}
            if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Name) and stmt.value.id in parsers:
                factories[fn.name] = parsers[stmt.value.id]
            if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
                continue
            call = stmt.value
            if not (isinstance(call.func, ast.Attribute) and call.func.attr == "add_argument"
                    and isinstance(call.func.value, ast.Name) and call.func.value.id in parsers):
                continue
            flags = [a.value for a in call.args if isinstance(a, ast.Constant)
                     and isinstance(a.value, str) and a.value.startswith("--")]
            opts = {k.arg: k.value for k in call.keywords}
            if len(flags) != 1 or any(k in opts for k in ("action", "dest", None)):
                continue
            flag = flags[0]
            default = opts.get("default")
            if isinstance(default, ast.Compare) and len(default.ops) == 1 and isinstance(default.ops[0], ast.In):
                default = default.left
            if isinstance(default, ast.Call) and isinstance(default.func, ast.Attribute) and default.func.attr == "lower" and not default.args:
                default = default.func.value
            read = read_env(default)
            if not read:
                continue
            key = flag[2:]
            credential = bool(re.search(r"(?:^|-)(?:api-key|token|password|credentials?)$", key))
            if not credential and key not in _PY_CONFIG_OPTIONS:
                continue
            evidence = [_py_ev(member, stmt), *read.evidence]
            parsers[call.func.value.id][key.replace("-", "_")] = (flag, read.variable)
            yield read.variable, flag, credential, evidence, None

    # Associate mode-specific rejection with the factory that supplied parse_args().
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        parsers, namespaces = {}, {}
        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                name = stmt.targets[0].id
                parsers.pop(name, None)
                namespaces.pop(name, None)
                if isinstance(stmt.value, ast.Call):
                    func = stmt.value.func
                    if isinstance(func, ast.Name) and func.id in factories:
                        parsers[name] = factories[func.id]
                    if isinstance(func, ast.Attribute) and func.attr == "parse_args" and isinstance(func.value, ast.Name) and func.value.id in parsers:
                        namespaces[name] = func.value.id
            branch = stmt
            while isinstance(branch, ast.If):
                test = branch.test
                if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
                        and isinstance(test.left, ast.Attribute) and isinstance(test.left.value, ast.Name)
                        and isinstance(test.comparators[0], ast.Constant) and isinstance(test.comparators[0].value, str)):
                    ns = test.left.value.id
                    parser = namespaces.get(ns)
                    fields = parsers.get(parser, {})
                    if test.left.attr in fields:
                        for guard in branch.body:
                            if not isinstance(guard, ast.If) or not isinstance(guard.test, ast.UnaryOp) or not isinstance(guard.test.op, ast.Not):
                                continue
                            attr = guard.test.operand
                            if not (isinstance(attr, ast.Attribute) and isinstance(attr.value, ast.Name)
                                    and attr.value.id == ns and attr.attr in fields and guard.body):
                                continue
                            reject = guard.body[0]
                            if isinstance(reject, ast.Expr) and isinstance(reject.value, ast.Call) and _py_attr_name(reject.value.func) == f"{parser}.error":
                                flag, var = fields[attr.attr]
                                mode = test.comparators[0].value
                                condition = f"When {fields[test.left.attr][0]} is {mode}, supply {flag} or set {var}."
                                yield var, flag, False, [_py_ev(member, n) for n in (branch, guard, reject)], condition
                branch = branch.orelse[0] if len(branch.orelse) == 1 else None


def _py_guarded_credential_resolver(fn, read_env, member):
    """Prove the missing-value path when all guarded instance alternatives are unset."""
    body = fn.body[1:] if ast.get_docstring(fn) is not None else fn.body
    if len(body) < 3 or not isinstance(body[-1], ast.Raise):
        return
    read = None
    local = None
    returned = False
    alternatives = []
    evidence = []
    for stmt in body[:-1]:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            if read is not None:
                return
            read = read_env(stmt.value)
            if (not read or read.direct_lookup or read.default is not None
                    or not re.search(r"(?:^|_)(?:TOKEN|API_KEY|SECRET|PASSWORD)$", read.variable)):
                return
            local = stmt.targets[0].id
            evidence.extend(read.evidence)
        elif isinstance(stmt, ast.If) and not stmt.orelse:
            test = stmt.test
            if (isinstance(test, ast.Name) and test.id == local and len(stmt.body) == 1
                    and isinstance(stmt.body[0], ast.Return) and isinstance(stmt.body[0].value, ast.Name)
                    and stmt.body[0].value.id == local):
                returned = True
            elif (isinstance(test, ast.Attribute) and isinstance(test.value, ast.Name)
                    and test.value.id == "self"):
                alternatives.append("self." + test.attr)
            else:
                return
            evidence.append(_py_ev(member, stmt))
        else:
            return
    if returned and alternatives:
        return read.variable, alternatives, [*evidence, _py_ev(member, body[-1])]


def collect_python_conditions(report, py_files):
    """Bounded static startup-condition and credential analysis for Python entrypoints and sources."""
    seen = set(report.get("conditions", []))
    cred_by_var = {
        r["variable"]: r for r in report["details"].get("credentialRequirements", [])
    }
    rank = {"unconfirmed": 0, "optional": 1, "required": 2}
    settings = {}
    uses = {}

    def record_cred(var, req, ev_list):
        deduped = _dedup_ev(ev_list)
        prev = cred_by_var.get(var)
        if prev is None or rank[req] > rank[prev["requirement"]]:
            cred_by_var[var] = {
                "variable": var,
                "requirement": req,
                "tokenScope": "unknown",
                "evidence": deduped,
            }
        elif rank[req] == rank[prev["requirement"]]:
            prev["evidence"] = _dedup_ev([*prev["evidence"], *deduped])

    def add_condition(condition, evidence):
        if condition in seen:
            return
        seen.add(condition)
        report.setdefault("conditions", []).append(condition)
        report["details"].setdefault("installationConditions", []).append(
            {
                "condition": condition,
                "evidence": _dedup_ev(evidence),
                "effectiveAuthorization": "unknown",
            }
        )

    per_file_consts = _py_collect_constants(py_files)

    for member, tree in py_files[:64]:
        file_consts = per_file_consts.get(member, {})
        imports = _py_imports(tree)

        def read_env(node, member=member, file_consts=file_consts, imports=imports):
            return _py_env_read(node, member, file_consts, imports)

        for cls in (node for node in tree.body if isinstance(node, ast.ClassDef)):
            for method in (node for node in cls.body if isinstance(node, ast.FunctionDef)):
                resolver = _py_guarded_credential_resolver(method, read_env, member)
                if resolver:
                    var, alternatives, evidence = resolver
                    record_cred(var, "required", evidence)
                    uses.setdefault(var, []).append({"kind": "conditional_resolver", "method": method.name,
                                                      "whenFalsy": alternatives, "evidence": evidence})
                    add_condition(f"Set {var} when calling {cls.name}.{method.name} with "
                                  f"{', '.join(alternatives)} unset.", evidence)
        for block in tree.body:
            if not (isinstance(block, ast.If) and isinstance(block.test, ast.Compare)
                    and isinstance(block.test.left, ast.Name) and block.test.left.id == "__name__"
                    and len(block.test.ops) == 1 and isinstance(block.test.ops[0], ast.Eq)
                    and isinstance(block.test.comparators[0], ast.Constant)
                    and block.test.comparators[0].value == "__main__"):
                continue
            scoped = _py_imports(ast.Module(body=block.body, type_ignores=[]))
            for binding, guard in zip(block.body, block.body[1:]):
                if not (isinstance(binding, ast.Assign) and len(binding.targets) == 1
                        and isinstance(binding.targets[0], ast.Name) and isinstance(guard, ast.If)
                        and guard.body and isinstance(guard.body[0], ast.Raise)):
                    continue
                read = _py_env_read(binding.value, member, file_consts, imports | scoped)
                if (read and _py_missing_env(guard.test, {binding.targets[0].id: read}, read_env)
                        and re.search(r"(?:^|_)(?:API_KEY|TOKEN|PASSWORD|SECRET)$", read.variable)):
                    ev = [_py_ev(member, n) for n in (block, binding, guard.body[0])]
                    add_condition(f"Set {read.variable} when running {member} as __main__.", ev)
        for var, flag, evidence in _py_cli_env_alternatives(tree, member, file_consts):
            record_cred(var, "optional", evidence)
            uses.setdefault(var, []).append({"kind": "cli_alternative", "flag": flag, "evidence": evidence})
            add_condition(f"Supply {flag} or set {var} in the environment when starting this CLI.", evidence)
        for var, flag, credential, evidence, condition in _py_argparse_env_defaults(tree, imports, read_env, member):
            if condition:
                add_condition(condition, evidence)
            elif credential:
                record_cred(var, "optional", evidence)
                uses.setdefault(var, []).append({"kind": "cli_alternative", "flag": flag, "evidence": evidence})
            else:
                settings[var] = {"variable": var, "kind": "cli_option", "flag": flag, "evidence": evidence}
        for var, role, evidence in _py_config_reads(tree, read_env, member, imports):
            settings[var] = {"variable": var, "kind": role, "evidence": evidence}
        for var, role, evidence in _py_connection_defaults(tree, read_env, member):
            settings[var] = {"variable": var, "kind": role, "evidence": evidence}
        for var, role, evidence in _py_transport_settings(tree, read_env, member, imports):
            record_cred(var, "unconfirmed", evidence)
            settings[var] = {"variable": var, "kind": role, "evidence": evidence}
        for var, usage in _py_tool_header_uses(tree, read_env, member):
            uses.setdefault(var, []).append(usage)
            record_cred(var, "unconfirmed", usage["evidence"])
        for var, requirement, usage in _py_settings_credentials(tree, imports, member):
            uses.setdefault(var, []).append(usage)
            record_cred(var, requirement, usage["evidence"])
        # 1. Inspect scopes (module + each function) for env vars & argparse
        scopes = [tree.body] + [
            n.body for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        for body in scopes:
            var_to_env = {}
            parsers = {}  # parser_var -> list of (flag, kind, payload, node, extra_ev)
            parsed_vars = {}  # parser_var -> list of (target_name_or_None, parse_node)

            for stmt in body:
                # Only a lookup evaluated directly on this path proves a missing-key failure.
                if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
                    value = stmt.value
                elif isinstance(stmt, (ast.If, ast.While)):
                    value = stmt.test
                elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                    value = stmt.iter
                else:
                    value = None
                read = read_env(value)
                for sub in _py_eager_subscripts(value):
                    lookup = read_env(sub)
                    if lookup:
                        record_cred(lookup.variable, "required", lookup.evidence)
                        add_condition(f"Set {lookup.variable} in the environment for this direct lookup.", lookup.evidence)
                # Track argparse declarations and parser invocations.
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call)
                    and _py_attr_name(stmt.value.func) in {"argparse.ArgumentParser", "ArgumentParser"}
                ):
                    parsers[stmt.targets[0].id] = []
                # `parser.add_argument(...)` / `parser.parse_args()`
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute):
                    obj = stmt.value.func.value
                    attr = stmt.value.func.attr
                    if isinstance(obj, ast.Name) and obj.id in parsers:
                        if attr in {"parse_args", "parse_known_args"}:
                            parsed_vars.setdefault(obj.id, []).append((None, stmt))
                        elif attr == "add_argument":
                            flags = [
                                a.value
                                for a in stmt.value.args
                                if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.startswith("--")
                            ]
                            if flags:
                                flag = flags[0]
                                matched_spec = False
                                is_bool = False
                                for kw in stmt.value.keywords:
                                    if kw.arg == "required" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                        parsers[obj.id].append((flag, "required", None, stmt, []))
                                        matched_spec = True
                                    elif kw.arg == "choices":
                                        vals, extra_ev = _py_resolve_str_seq(kw.value, file_consts)
                                        if vals and len(vals) >= 2:
                                            parsers[obj.id].append((flag, "choices", vals, stmt, extra_ev))
                                            matched_spec = True
                                    elif kw.arg == "action" and isinstance(kw.value, ast.Constant) and kw.value.value in {"store_true", "store_false"}:
                                        is_bool = True
                                if not matched_spec and _PY_SCOPE_FLAG_RE.search(flag):
                                    parsers[obj.id].append((flag, "scope", is_bool, stmt, []))
                if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute):
                    obj = stmt.value.func.value
                    if isinstance(obj, ast.Name) and obj.id in parsers and stmt.value.func.attr in {"parse_args", "parse_known_args"}:
                        target_name = stmt.targets[0].id if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) else None
                        parsed_vars.setdefault(obj.id, []).append((target_name, stmt))

                # `if not tok:` / `if not a or not b:` -> exit/raise => required
                # `if tok:` -> sets Authorization / x-api-key => optional
                if isinstance(stmt, ast.If):
                    rej = _py_is_reject_body(stmt.body)
                    if rej is not None:
                        disjuncts = (
                            stmt.test.values
                            if isinstance(stmt.test, ast.BoolOp) and isinstance(stmt.test.op, ast.Or)
                            else [stmt.test]
                        )
                        matched = []
                        for d in disjuncts:
                            missing = _py_missing_env(d, var_to_env, read_env)
                            if missing:
                                matched.append(missing)
                        if matched:
                            names = list(dict.fromkeys(r.variable for r in matched))
                            ev = [loc for r in matched for loc in r.evidence]
                            ev.extend([_py_ev(member, stmt), _py_ev(member, rej)])
                            for env_name in names:
                                record_cred(env_name, "required", ev)
                            add_condition(
                                f"Set {', '.join(names)} in the environment to pass this check.",
                                ev,
                            )
                    elif isinstance(stmt.test, ast.Name) and stmt.test.id in var_to_env:
                        guarded_read = var_to_env[stmt.test.id]
                        header = _py_auth_header_use(stmt.body, stmt.test.id)
                        if header:
                            record_cred(guarded_read.variable, "optional", [
                                *guarded_read.evidence, _py_ev(member, stmt), _py_ev(member, header),
                            ])

                # Conditional writes also break the proof that a later guard checks this read.
                if var_to_env:
                    for name in _py_rebound_names(stmt):
                        var_to_env.pop(name, None)
                if read and isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    for target in targets:
                        if isinstance(target, ast.Name):
                            var_to_env[target.id] = read

            for pid, parse_entries in parsed_vars.items():
                args_names = [name for name, _ in parse_entries if name]
                parse_evs = [_py_ev(member, pnode) for _, pnode in parse_entries[:2]]
                for flag, kind, payload, node, extra_ev in parsers[pid]:
                    attr_name = flag.lstrip("-").replace("-", "_")
                    use_evs = []
                    for aname in args_names:
                        for unode in _py_find_attr_uses(body, aname, attr_name)[:2]:
                            use_evs.append(_py_ev(member, unode))
                    ev = [_py_ev(member, node), *extra_ev, *parse_evs, *use_evs]
                    if kind == "required":
                        add_condition(f"Provide a value for {flag} when starting this CLI.", ev)
                    elif kind == "choices":
                        add_condition(
                            f"When supplying {flag}, choose one of {', '.join(payload)} to pass the value check.",
                            ev,
                        )
                    elif kind == "scope" and use_evs:
                        add_condition(_py_scope_flag_condition(flag, payload), ev)

        # 2. Click / Typer decorators
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call):
                    continue
                if _py_qualified(dec.func, imports) != "click.option":
                    continue
                flags = [
                    a.value
                    for a in dec.args
                    if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.startswith("--")
                ]
                flag = flags[0] if flags else None
                param_name = flag.lstrip("-").replace("-", "_") if flag else None
                use_evs = [_py_ev(member, u) for u in _py_find_name_uses(node.body, param_name)[:2]] if param_name else []
                is_req = any(
                    kw.arg == "required" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in dec.keywords
                )
                is_flag = any(
                    kw.arg == "is_flag" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in dec.keywords
                )
                env_names, other_source = _py_click_sources({kw.arg: kw.value for kw in dec.keywords})
                ev = [_py_ev(member, dec), *use_evs]
                for env_name in env_names:
                    option_name = flag[2:] if flag else ""
                    if option_name in _PY_CONFIG_OPTIONS:
                        record_cred(env_name, "unconfirmed", ev)
                        settings[env_name] = {"variable": env_name, "kind": "cli_option", "flag": flag, "evidence": ev}
                    elif option_name in {
                        "key", "api-key", "password", "secret", "client-secret", "credentials",
                        "token", "auth-token", "access-token", "api-token", "refresh-token", "bearer-token",
                    }:
                        record_cred(env_name, "optional", ev)
                    else:
                        record_cred(env_name, "unconfirmed", ev)
                emitted = False
                if is_req and flag and not other_source:
                    options = " or ".join(env_names)
                    alternative = f" or set {options} in the environment" if options else ""
                    add_condition(f"Supply {flag}{alternative} when starting this CLI.", ev)
                    emitted = True
                if flag:
                    for kw in dec.keywords:
                        if (
                            kw.arg == "type"
                            and isinstance(kw.value, ast.Call)
                            and _py_attr_name(kw.value.func) in {"click.Choice", "Choice"}
                            and kw.value.args
                        ):
                            vals, extra_ev = _py_resolve_str_seq(kw.value.args[0], file_consts)
                            if vals and len(vals) >= 2:
                                add_condition(
                                    f"When supplying {flag}, choose one of {', '.join(vals)} to pass the value check.",
                                    [_py_ev(member, dec), *extra_ev, *use_evs],
                                )
                                emitted = True
                    if not emitted and _PY_SCOPE_FLAG_RE.search(flag) and use_evs:
                        add_condition(
                            _py_scope_flag_condition(flag, is_flag),
                            [_py_ev(member, dec), *use_evs],
                        )

        # Keep a location for reads whose execution or failure path is unknown.
        for sub in ast.walk(tree):
            read = read_env(sub)
            if read and read.variable not in _COMMON_ENV_VARS:
                record_cred(read.variable, "unconfirmed", read.evidence)
                if read.variable == "PYTHONIOENCODING":
                    settings[read.variable] = {"variable": read.variable, "kind": "stdio_encoding",
                                               "evidence": read.evidence}

    for var, evidence_uses in uses.items():
        cred_by_var[var]["uses"] = evidence_uses[:64]
    for var, setting in settings.items():
        row = cred_by_var.get(var)
        if row and row["requirement"] == "unconfirmed" and var not in uses:
            setting["evidence"] = _dedup_ev([*setting["evidence"], *row["evidence"]])
            report["details"].setdefault("environmentSettings", []).append(setting)
            del cred_by_var[var]
    if cred_by_var:
        report["details"]["credentialRequirements"] = list(cred_by_var.values())[:64]
    report["coverage"]["installation_conditions"] = "partial"

