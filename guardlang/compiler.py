"""
GuardLang compiler.

Turns a parsed policy (Guard AST) into ONE standalone Python file.
The output needs no GuardLang install: the built-in detectors are copied
in, and every rule becomes plain Python with a comment pointing back to
its line in the .guard file.

    from guardlang.parser import parse
    from guardlang.compiler import compile_guard

    python_code = compile_guard(parse(open("bot.guard").read()), "bot.guard")
"""

import os

from .ast_nodes import (
    And, Contains, DenyRule, Detector, LengthCheck, Matches, Mentions, Not, Or,
    RedactRule,
)
from . import __version__

DEFAULT_OFF_TOPIC = "Sorry, I can't help with that topic."


def _detectors_source():
    """Read detectors.py so its code can be pasted into the output."""
    path = os.path.join(os.path.dirname(__file__), "detectors.py")
    with open(path, encoding="utf-8") as f:
        return f.read().split('"""', 2)[2].strip()  # drop the module docstring


class Compiler:
    def __init__(self, guard, source_name="policy.guard"):
        self.guard = guard
        self.source_name = source_name
        self.lines = []

    def emit(self, line="", indent=0):
        self.lines.append("    " * indent + line)

    # ---------- conditions -> Python expressions ----------

    def expr(self, cond):
        if isinstance(cond, Detector):
            return f"run_detector({cond.name!r}, text)"
        if isinstance(cond, LengthCheck):
            return f"len(text) {cond.op} {cond.value}"
        if isinstance(cond, Contains):
            return f"contains_any(text, {cond.phrases!r})"
        if isinstance(cond, Matches):
            return f"matches_regex(text, {cond.pattern!r}, {cond.flags!r})"
        if isinstance(cond, Mentions):
            return f"mentions_topic(text, TOPICS[{cond.topic!r}])"
        if isinstance(cond, Not):
            return f"not ({self.expr(cond.operand)})"
        if isinstance(cond, And):
            return f"({self.expr(cond.left)}) and ({self.expr(cond.right)})"
        if isinstance(cond, Or):
            return f"({self.expr(cond.left)}) or ({self.expr(cond.right)})"
        raise TypeError(f"unknown condition: {cond!r}")

    # ---------- one stage -> one function ----------

    def stage_function(self, stage, rules):
        self.emit(f"def check_{stage}(text):")
        self.emit(f'"""Run the `on {stage}` rules. Returns a dict with allowed, text, reply."""', 1)
        redactions = []
        for rule in rules:
            if isinstance(rule, DenyRule):
                self.emit(f"# {self.source_name}:{rule.line}", 1)
                self.emit(f"if {self.expr(rule.condition)}:", 1)
                self.emit(f'return {{"allowed": False, "text": text, "reply": {rule.message!r}, "line": {rule.line}}}', 2)
            elif isinstance(rule, RedactRule):
                redactions.append(rule)

        self.emit("clean = text", 1)
        for rule in redactions:
            self.emit(f"# {self.source_name}:{rule.line}", 1)
            for kind in rule.kinds:
                self.emit(f"clean = redact_pii({kind!r}, clean)", 1)

        policy = self.guard.topic_policy
        if stage == "input" and policy:
            reply = policy.otherwise or DEFAULT_OFF_TOPIC
            names = ", ".join(repr(n) for n in policy.allowed)
            self.emit(f"# {self.source_name}:{policy.line}", 1)
            self.emit(f"if not any(mentions_topic(text, TOPICS[n]) for n in ({names},)):", 1)
            self.emit(f'return {{"allowed": False, "text": clean, "reply": {reply!r}, "line": {policy.line}}}', 2)

        self.emit('return {"allowed": True, "text": clean, "reply": None, "line": None}', 1)
        self.emit()
        self.emit()

    # ---------- whole file ----------

    def compile(self):
        g = self.guard
        self.emit(f'"""')
        self.emit(f"Guardrail policy: {g.name}")
        self.emit(f"Compiled from {self.source_name} by GuardLang {__version__}. Do not edit by hand.")
        self.emit()
        self.emit("Usage:")
        self.emit("    from this_file import check_input, check_output")
        self.emit('    result = check_input(user_message)')
        self.emit('    if not result["allowed"]: send(result["reply"])')
        self.emit(f'"""')
        self.emit()
        self.emit("# ===== GuardLang runtime (built-in detectors) =====")
        self.emit()
        self.lines.append(_detectors_source())
        self.emit()
        self.emit()
        self.emit("# ===== Compiled policy =====")
        self.emit()
        self.emit(f"POLICY_NAME = {g.name!r}")
        self.emit("TOPICS = {")
        for t in g.topics:
            self.emit(f"{t.name!r}: {t.keywords!r},", 1)
        self.emit("}")
        self.emit()
        self.emit()
        self.stage_function("input", g.input_rules)
        self.stage_function("output", g.output_rules)

        self.emit("TESTS = [")
        for block in g.tests:
            for c in block.cases:
                self.emit(f"({block.name!r}, {c.stage!r}, {c.text!r}, {c.expected!r}),", 1)
        self.emit("]")
        self.emit()
        self.emit()
        self.emit('if __name__ == "__main__":')
        self.emit("failed = 0", 1)
        self.emit("for name, stage, text, expected in TESTS:", 1)
        self.emit('result = check_input(text) if stage == "input" else check_output(text)', 2)
        self.emit('actual = "allowed" if result["allowed"] else "denied"', 2)
        self.emit('ok = actual == expected', 2)
        self.emit("failed += not ok", 2)
        self.emit('print(("PASS" if ok else "FAIL"), name, "|", text, "->", actual)', 2)
        self.emit('print(f"{len(TESTS) - failed}/{len(TESTS)} tests passed")', 1)
        self.emit("raise SystemExit(1 if failed else 0)", 1)
        return "\n".join(self.lines) + "\n"


def compile_guard(guard, source_name="policy.guard"):
    """Shortcut: compile_guard(Guard AST) -> Python source code (str)."""
    return Compiler(guard, source_name).compile()
