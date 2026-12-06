"""
GuardLang static analyzer: `guard lint`.

Finds problems in a policy WITHOUT running real traffic:

  • unreachable rules   a deny rule that can never fire because an earlier
                        rule with the same condition always fires first
  • duplicate redacts   the same PII kind redacted twice
  • unused topics       topics that are defined but never used
  • shared keywords     the same keyword in two topics (ambiguous routing)
  • rule coverage       which rules are never exercised by any test case
"""

from dataclasses import dataclass, fields, is_dataclass

from .ast_nodes import DenyRule, Mentions, RedactRule
from .interpreter import Interpreter
from .parser import walk_conditions


@dataclass
class Finding:
    level: str      # "error", "warning" or "info"
    line: int
    message: str


def _shape(node):
    """A comparable form of an AST node that ignores line numbers."""
    if is_dataclass(node):
        return (type(node).__name__,) + tuple(
            _shape(getattr(node, f.name)) for f in fields(node) if f.name != "line"
        )
    if isinstance(node, list):
        return tuple(_shape(x) for x in node)
    return node


class Analyzer:
    def __init__(self, guard):
        self.guard = guard
        self.findings = []

    def add(self, level, line, message):
        self.findings.append(Finding(level, line, message))

    # ---------- checks ----------

    def check_unreachable(self):
        for stage, rules in (("input", self.guard.input_rules), ("output", self.guard.output_rules)):
            seen = {}
            for rule in rules:
                if not isinstance(rule, DenyRule):
                    continue
                key = _shape(rule.condition)
                if key in seen:
                    self.add("error", rule.line,
                             f"unreachable rule: line {seen[key]} has the same condition and always fires first")
                else:
                    seen[key] = rule.line

    def check_duplicate_redacts(self):
        for rules in (self.guard.input_rules, self.guard.output_rules):
            seen = {}
            for rule in rules:
                if not isinstance(rule, RedactRule):
                    continue
                for kind in rule.kinds:
                    if kind in seen:
                        self.add("warning", rule.line, f'"{kind}" is already redacted on line {seen[kind]}')
                    else:
                        seen[kind] = rule.line

    def check_topics(self):
        used = set()
        for rule in self.guard.input_rules + self.guard.output_rules:
            if isinstance(rule, DenyRule):
                used |= {n.topic for n in walk_conditions(rule.condition) if isinstance(n, Mentions)}
        if self.guard.topic_policy:
            used |= set(self.guard.topic_policy.allowed)

        owner = {}
        for topic in self.guard.topics:
            if topic.name not in used:
                self.add("warning", topic.line, f'topic "{topic.name}" is defined but never used')
            for kw in topic.keywords:
                k = kw.lower()
                if k in owner and owner[k] != topic.name:
                    self.add("warning", topic.line,
                             f'keyword "{kw}" is in both "{owner[k]}" and "{topic.name}"')
                owner.setdefault(k, topic.name)

    def check_coverage(self):
        """Run every test case and record which rules it exercised."""
        rules = self.guard.input_rules + self.guard.output_rules
        policy = self.guard.topic_policy
        total = len(rules) + (1 if policy else 0)
        if total == 0:
            return None

        if not self.guard.tests:
            self.add("warning", 1, "policy has no test blocks")
            return (0, total)

        interp = Interpreter(self.guard)
        hit = set()
        for block in self.guard.tests:
            for case in block.cases:
                result = interp.check(case.text, case.stage)
                if result.denied_by_line is not None:
                    hit.add(result.denied_by_line)
                for step in result.trace:
                    if "redacted" in step:
                        hit.add(int(step.split()[1].rstrip(":")))

        covered = 0
        for rule in rules:
            if rule.line in hit:
                covered += 1
            else:
                what = "deny rule" if isinstance(rule, DenyRule) else "redact rule"
                self.add("info", rule.line, f"{what} is never exercised by a test")
        if policy:
            if policy.line in hit:
                covered += 1
            else:
                self.add("info", policy.line, "no test checks an off-topic message")
        return (covered, total)

    # ---------- run all ----------

    def run(self):
        self.check_unreachable()
        self.check_duplicate_redacts()
        self.check_topics()
        coverage = self.check_coverage()
        order = {"error": 0, "warning": 1, "info": 2}
        self.findings.sort(key=lambda f: (order[f.level], f.line))
        return self.findings, coverage


def analyze(guard):
    """Shortcut: analyze(Guard AST) -> (findings, (covered, total) or None)."""
    return Analyzer(guard).run()
