"""
GuardLang parser.

Turns the lexer's tokens into an AST (see ast_nodes.py), then runs a
quick check for mistakes such as unknown detectors or undefined topics.

Grammar (simplified):

  guard        := "guard" STRING "{" item* "}"
  item         := topic_def | on_block | topics_block | test_block
  topic_def    := "topic" IDENT "=" "[" STRING ("," STRING)* "]"
  on_block     := "on" ("input" | "output") "{" rule* "}"
  rule         := "deny" "when" condition "say" STRING
                | "redact" IDENT ("," IDENT)*
  topics_block := "topics" "{" "allow" IDENT ("," IDENT)* ("otherwise" "say" STRING)? "}"
  test_block   := "test" STRING "{" (("input" | "output") STRING "=>" ("allowed" | "denied"))* "}"

  condition    := and_cond ("or" and_cond)*
  and_cond     := not_cond ("and" not_cond)*
  not_cond     := "not" not_cond | atom
  atom         := "(" condition ")"
                | "length" OP NUMBER
                | "contains" (STRING | "[" STRING ("," STRING)* "]")
                | "matches" REGEX
                | "mentions" IDENT
                | IDENT                       # a built-in detector
"""

import difflib
import re

from .ast_nodes import (
    And, Contains, DenyRule, Detector, Guard, LengthCheck, Matches, Mentions,
    Not, OnBlock, Or, RedactRule, TestBlock, TestCase, TopicDef, TopicsBlock,
)
from .lexer import GuardSyntaxError, tokenize

# Built-in detectors you can use after `deny when`.
BUILTIN_DETECTORS = {"injection", "email", "phone", "card", "aadhaar", "pan", "url"}

# PII kinds you can use after `redact`.
REDACTABLE = {"email", "phone", "card", "aadhaar", "pan", "url"}


def suggest(word, options):
    """Return ' Did you mean "x"?' if a close match exists."""
    match = difflib.get_close_matches(word, sorted(options), n=1)
    return f' Did you mean "{match[0]}"?' if match else ""


class Parser:
    def __init__(self, source: str):
        self.source = source
        self.tokens = tokenize(source)
        self.pos = 0

    # ---------- helpers ----------

    @property
    def current(self):
        return self.tokens[self.pos]

    def error(self, message, token=None):
        token = token or self.current
        raise GuardSyntaxError(message, self.source, token.line, token.col)

    def describe(self, token):
        if token.type == "EOF":
            return "the end of the file"
        if token.type == "STRING":
            return f'the text "{token.value}"'
        return f'"{token.value}"'

    def check(self, type_, value=None):
        tok = self.current
        return tok.type == type_ and (value is None or tok.value == value)

    def accept(self, type_, value=None):
        """Consume the token if it matches; return it or None."""
        if self.check(type_, value):
            tok = self.current
            self.pos += 1
            return tok
        return None

    def expect(self, type_, value=None, what=None):
        """Consume the token or raise a helpful error."""
        tok = self.accept(type_, value)
        if tok is None:
            wanted = what or (f'"{value}"' if value else type_.lower())
            self.error(f"expected {wanted}, but found {self.describe(self.current)}")
        return tok

    def ident_list(self, what):
        names = [self.expect("IDENT", what=what)]
        while self.accept("COMMA"):
            names.append(self.expect("IDENT", what=what))
        return names

    def string_list(self):
        self.expect("LBRACKET", what='"["')
        items = [self.expect("STRING", what="a quoted word").value]
        while self.accept("COMMA"):
            items.append(self.expect("STRING", what="a quoted word").value)
        self.expect("RBRACKET", what='"]"')
        return items

    # ---------- top level ----------

    def parse(self):
        self.expect("KEYWORD", "guard", what='"guard" at the start of the file')
        name = self.expect("STRING", what="a policy name in quotes").value
        self.expect("LBRACE", what='"{"')
        guard = Guard(name=name)

        while not self.check("RBRACE"):
            if self.check("EOF"):
                self.error('the guard block is missing its closing "}"')
            self.parse_item(guard)

        self.expect("RBRACE")
        self.expect("EOF", what="nothing after the guard block")
        self.validate(guard)
        return guard

    def parse_item(self, guard):
        tok = self.current
        if self.accept("KEYWORD", "topic"):
            guard.topics.append(self.parse_topic_def(tok))
        elif self.accept("KEYWORD", "on"):
            block = self.parse_on_block(tok)
            target = guard.input_rules if block.stage == "input" else guard.output_rules
            target.extend(block.rules)
        elif self.accept("KEYWORD", "topics"):
            if guard.topic_policy is not None:
                self.error("only one topics { } block is allowed", tok)
            guard.topic_policy = self.parse_topics_block(tok)
        elif self.accept("KEYWORD", "test"):
            guard.tests.append(self.parse_test_block(tok))
        else:
            self.error(
                f"expected topic, on, topics or test, but found {self.describe(tok)}"
            )

    def parse_topic_def(self, start):
        name = self.expect("IDENT", what="a topic name").value
        self.expect("EQUALS", what='"="')
        return TopicDef(name, self.string_list(), start.line)

    def parse_on_block(self, start):
        stage_tok = self.current
        if not (self.accept("KEYWORD", "input") or self.accept("KEYWORD", "output")):
            self.error(f'expected "input" or "output" after "on", but found {self.describe(stage_tok)}')
        self.expect("LBRACE", what='"{"')
        rules = []
        while not self.check("RBRACE"):
            if self.check("EOF"):
                self.error(f'the "on {stage_tok.value}" block is missing its closing "}}"')
            rules.append(self.parse_rule())
        self.expect("RBRACE")
        return OnBlock(stage_tok.value, rules, start.line)

    def parse_rule(self):
        tok = self.current
        if self.accept("KEYWORD", "deny"):
            self.expect("KEYWORD", "when", what='"when" after "deny"')
            condition = self.parse_condition()
            self.expect("KEYWORD", "say", what='"say" followed by a reply message')
            message = self.expect("STRING", what="a reply message in quotes").value
            return DenyRule(condition, message, tok.line)
        if self.accept("KEYWORD", "redact"):
            kinds = [t.value for t in self.ident_list("a PII type like email or phone")]
            return RedactRule(kinds, tok.line)
        self.error(f"expected deny or redact, but found {self.describe(tok)}")

    def parse_topics_block(self, start):
        self.expect("LBRACE", what='"{"')
        self.expect("KEYWORD", "allow", what='"allow" followed by topic names')
        allowed = [t.value for t in self.ident_list("a topic name")]
        otherwise = None
        if self.accept("KEYWORD", "otherwise"):
            self.expect("KEYWORD", "say", what='"say" after "otherwise"')
            otherwise = self.expect("STRING", what="a reply message in quotes").value
        self.expect("RBRACE", what='"}" to close the topics block')
        return TopicsBlock(allowed, otherwise, start.line)

    def parse_test_block(self, start):
        name = self.expect("STRING", what="a test name in quotes").value
        self.expect("LBRACE", what='"{"')
        cases = []
        while not self.check("RBRACE"):
            tok = self.current
            if not (self.accept("KEYWORD", "input") or self.accept("KEYWORD", "output")):
                self.error(f'expected input "..." => allowed/denied, but found {self.describe(tok)}')
            text = self.expect("STRING", what="a test message in quotes").value
            self.expect("ARROW", what='"=>"')
            result = self.current
            if not (self.accept("KEYWORD", "allowed") or self.accept("KEYWORD", "denied")):
                self.error(f'expected allowed or denied, but found {self.describe(result)}')
            cases.append(TestCase(tok.value, text, result.value, tok.line))
        self.expect("RBRACE")
        return TestBlock(name, cases, start.line)

    # ---------- conditions ----------

    def parse_condition(self):
        left = self.parse_and()
        while self.accept("KEYWORD", "or"):
            left = Or(left, self.parse_and())
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.accept("KEYWORD", "and"):
            left = And(left, self.parse_not())
        return left

    def parse_not(self):
        if self.accept("KEYWORD", "not"):
            return Not(self.parse_not())
        return self.parse_atom()

    def parse_atom(self):
        tok = self.current
        if self.accept("LPAREN"):
            cond = self.parse_condition()
            self.expect("RPAREN", what='")"')
            return cond

        word = self.expect("IDENT", what="a condition like injection or length > 500")
        name = word.value

        if name == "length":
            op = self.expect("OP", what="a comparison like > or <").value
            if op == "=":
                op = "=="
            value = self.expect("NUMBER", what="a number").value
            return LengthCheck(op, value, word.line)
        if name == "contains":
            if self.check("LBRACKET"):
                return Contains(self.string_list(), word.line)
            return Contains([self.expect("STRING", what="a quoted phrase").value], word.line)
        if name == "matches":
            regex_tok = self.expect("REGEX", what="a regex like /pattern/i")
            pattern, flags = regex_tok.value
            try:
                re.compile(pattern)
            except re.error as e:
                self.error(f"this regex is not valid: {e}", regex_tok)
            return Matches(pattern, flags, word.line)
        if name == "mentions":
            topic = self.expect("IDENT", what="a topic name")
            return Mentions(topic.value, topic.line)

        if name not in BUILTIN_DETECTORS:
            self.error(f'unknown detector "{name}".' + suggest(name, BUILTIN_DETECTORS | {"length", "contains", "matches", "mentions"}), tok)
        return Detector(name, word.line)

    # ---------- checks after parsing ----------

    def validate(self, guard):
        defined = {}
        for t in guard.topics:
            if t.name in defined:
                self.error_at_line(f'topic "{t.name}" is defined twice', t.line)
            defined[t.name] = t

        def check_topic(name, line):
            if name not in defined:
                self.error_at_line(f'topic "{name}" is not defined.' + suggest(name, defined), line)

        for rule in guard.input_rules + guard.output_rules:
            if isinstance(rule, RedactRule):
                for kind in rule.kinds:
                    if kind not in REDACTABLE:
                        self.error_at_line(f'cannot redact "{kind}".' + suggest(kind, REDACTABLE), rule.line)
            else:
                for m in walk_conditions(rule.condition):
                    if isinstance(m, Mentions):
                        check_topic(m.topic, m.line)

        if guard.topic_policy:
            for name in guard.topic_policy.allowed:
                check_topic(name, guard.topic_policy.line)

    def error_at_line(self, message, line):
        raise GuardSyntaxError(message, self.source, line, 1)


def walk_conditions(cond):
    """Yield every node inside a condition tree."""
    yield cond
    if isinstance(cond, Not):
        yield from walk_conditions(cond.operand)
    elif isinstance(cond, (And, Or)):
        yield from walk_conditions(cond.left)
        yield from walk_conditions(cond.right)


def parse(source: str) -> Guard:
    """Shortcut: parse(text_of_guard_file) -> Guard AST."""
    return Parser(source).parse()


if __name__ == "__main__":
    # Quick demo:  python -m guardlang.parser
    from pprint import pprint

    sample = '''
guard "ShopBot Support" {
  topic orders  = ["order", "tracking", "delivery"]
  topic refunds = ["refund", "return"]

  on input {
    deny when injection or length > 2000 say "I can't help with that."
    redact email, phone
  }

  topics {
    allow orders, refunds
    otherwise say "I can only help with orders and refunds."
  }

  test "basics" {
    input "Where is my order?" => allowed
  }
}
'''
    pprint(parse(sample))
