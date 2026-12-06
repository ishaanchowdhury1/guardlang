"""
The `guard` command.

    guard check   policy.guard "message"        run a message through the policy
    guard check   policy.guard "reply" --output check a bot reply instead
    guard compile policy.guard -o policy.py     compile to standalone Python
    guard compile policy.guard --target js      compile to standalone JavaScript
    guard test    policy.guard                  run the policy's test blocks
    guard repl    policy.guard                  try messages interactively
    guard lint    policy.guard                  find unreachable rules, unused topics, test coverage
    guard ast     policy.guard                  show the parsed tree (debugging)
"""

import argparse
import os
import sys
from pprint import pformat

from . import __version__
from .analyzer import analyze
from .compiler import compile_guard
from .compiler_js import compile_guard_js
from .interpreter import Interpreter
from .lexer import GuardSyntaxError
from .parser import parse

# ---------- colours (switched off when piped or NO_COLOR is set) ----------

if os.name == "nt":
    os.system("")  # turns on colour support in the Windows terminal

USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def green(t): return paint(t, "32")
def red(t): return paint(t, "31")
def yellow(t): return paint(t, "33")
def dim(t): return paint(t, "2")
def bold(t): return paint(t, "1")


# ---------- helpers ----------

def load(path):
    """Read and parse a .guard file, printing a friendly error if it fails."""
    try:
        with open(path, encoding="utf-8") as f:
            source = f.read()
    except FileNotFoundError:
        print(red(f"error: file not found: {path}"))
        sys.exit(2)
    try:
        return parse(source)
    except GuardSyntaxError as e:
        print(red(f"{path}: syntax error") + str(e))
        sys.exit(2)


def show_result(result, show_trace):
    if result.allowed:
        print(green("✔ ALLOWED"))
        print(f"  text:  {result.text}")
    else:
        print(red(f"✘ DENIED") + dim(f"  (line {result.denied_by_line})"))
        print(f"  reply: {result.reply}")
    if show_trace:
        print(dim("  trace:"))
        for step in result.trace:
            print(dim(f"    • {step}"))


# ---------- commands ----------

def cmd_check(args):
    guard = Interpreter(load(args.policy))
    stage = "output" if args.output else "input"
    result = guard.check(args.message, stage)
    show_result(result, args.trace)
    return 0 if result.allowed else 1


def cmd_compile(args):
    guard = load(args.policy)
    ext = ".js" if args.target == "js" else ".py"
    out = args.out or os.path.splitext(args.policy)[0].replace("-", "_") + "_guard" + ext
    compiler = compile_guard_js if args.target == "js" else compile_guard
    code = compiler(guard, os.path.basename(args.policy))
    with open(out, "w", encoding="utf-8") as f:
        f.write(code)
    print(green("✔ compiled") + f" {args.policy} → {out}  ({len(code.splitlines())} lines)")
    return 0


def cmd_test(args):
    guard = load(args.policy)
    outcomes = Interpreter(guard).run_tests()
    if not outcomes:
        print(yellow("no test blocks found in ") + args.policy)
        return 0
    current = None
    for o in outcomes:
        if o.test != current:
            current = o.test
            print(bold(f"\n{o.test}"))
        mark = green("  ✔") if o.passed else red("  ✘")
        detail = "" if o.passed else red(f"  expected {o.expected}, got {o.actual} (line {o.line})")
        print(f"{mark} {o.stage} {o.text!r} => {o.actual}{detail}")
    failed = sum(not o.passed for o in outcomes)
    total = len(outcomes)
    summary = f"\n{total - failed}/{total} tests passed"
    print(green(summary) if not failed else red(summary))
    return 1 if failed else 0


def cmd_repl(args):
    guard_ast = load(args.policy)
    guard = Interpreter(guard_ast)
    stage = "input"
    print(bold(f"GuardLang {__version__} — {guard_ast.name}"))
    print(dim("Type a message to check it. Commands: :input  :output  :quit"))
    while True:
        try:
            line = input(f"{stage}> ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not line.strip():
            continue
        if line.strip() in (":q", ":quit", ":exit"):
            return 0
        if line.strip() in (":input", ":output"):
            stage = line.strip()[1:]
            continue
        show_result(guard.check(line, stage), show_trace=True)


def cmd_lint(args):
    findings, coverage = analyze(load(args.policy))
    colour = {"error": red, "warning": yellow, "info": dim}
    print(bold(args.policy))
    if not findings:
        print(green("  no problems found"))
    for f in findings:
        label = colour[f.level](f"{f.level:<7}")
        print(f"  line {f.line:<4} {label}  {f.message}")
    if coverage:
        covered, total = coverage
        pct = round(100 * covered / total)
        paint_fn = green if pct == 100 else (yellow if pct >= 50 else red)
        print(paint_fn(f"\nRule coverage: {covered}/{total} rules exercised by tests ({pct}%)"))
    errors = sum(f.level == "error" for f in findings)
    print(red(f"{errors} error(s)") if errors else green("✔ no errors"))
    return 1 if errors else 0


def cmd_ast(args):
    print(pformat(load(args.policy)))
    return 0


# ---------- entry point ----------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="guard",
        description="GuardLang: a DSL for writing AI chatbot guardrails.",
    )
    parser.add_argument("--version", action="version", version=f"GuardLang {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="run one message through a policy")
    p.add_argument("policy")
    p.add_argument("message")
    p.add_argument("--output", action="store_true", help="check a bot reply (on output rules)")
    p.add_argument("--trace", action="store_true", help="explain every step")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("compile", help="compile a policy to standalone Python or JavaScript")
    p.add_argument("policy")
    p.add_argument("-o", "--out", help="output file")
    p.add_argument("-t", "--target", choices=["python", "js"], default="python",
                   help="output language (default: python)")
    p.set_defaults(func=cmd_compile)

    p = sub.add_parser("test", help="run the test blocks inside a policy")
    p.add_argument("policy")
    p.set_defaults(func=cmd_test)

    p = sub.add_parser("repl", help="try messages against a policy interactively")
    p.add_argument("policy")
    p.set_defaults(func=cmd_repl)

    p = sub.add_parser("lint", help="find unreachable rules, unused topics and untested rules")
    p.add_argument("policy")
    p.set_defaults(func=cmd_lint)

    p = sub.add_parser("ast", help="print the parsed syntax tree")
    p.add_argument("policy")
    p.set_defaults(func=cmd_ast)

    args = parser.parse_args(argv)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
