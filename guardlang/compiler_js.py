"""
GuardLang → JavaScript compiler.

Turns a parsed policy (Guard AST) into ONE standalone JavaScript file that
works in Node.js (require / import) and in the browser (window.GuardPolicy).
No npm packages needed. Every rule keeps a comment pointing back to its
line in the .guard file.

    from guardlang.parser import parse
    from guardlang.compiler_js import compile_guard_js

    js_code = compile_guard_js(parse(open("bot.guard").read()), "bot.guard")
"""

import json

from . import __version__
from .ast_nodes import (
    And, Contains, DenyRule, Detector, LengthCheck, Matches, Mentions, Not, Or,
    RedactRule,
)
from .detectors import (
    CONFUSABLES, DIGIT_ZEROS, INJECTION_PATTERNS, INVISIBLE, PII_PATTERNS, SPACES,
)

DEFAULT_OFF_TOPIC = "Sorry, I can't help with that topic."


def js(value):
    """Turn a Python string / list into a JavaScript literal."""
    return json.dumps(value, ensure_ascii=False)


# The JavaScript version of detectors.py. Patterns are copied from Python
# so both compilers always use exactly the same rules.
RUNTIME = r"""
const INJECTION = __INJECTION__.map((p) => new RegExp(p, "is"));
const PII = __PII__;
const INVISIBLE = new Set(__INVISIBLE__);
const SPACES = new Set(__SPACES__);
const DIGIT_ZEROS = __DIGIT_ZEROS__;
const CONFUSABLES = __CONFUSABLES__;

function foldChar(ch) {
  const cp = ch.codePointAt(0);
  if (cp < 128) return ch;
  if (INVISIBLE.has(cp)) return "";
  if (SPACES.has(cp)) return " ";
  if (cp >= 0xFF01 && cp <= 0xFF5E) return String.fromCharCode(cp - 0xFEE0);
  if (cp >= 0x1D400 && cp <= 0x1D6A3) {
    const k = (cp - 0x1D400) % 52;
    return String.fromCharCode(k < 26 ? 65 + k : 97 + k - 26);
  }
  if (cp >= 0x1D7CE && cp <= 0x1D7FF) return String.fromCharCode(48 + (cp - 0x1D7CE) % 10);
  if (cp >= 0x24B6 && cp <= 0x24CF) return String.fromCharCode(65 + cp - 0x24B6);
  if (cp >= 0x24D0 && cp <= 0x24E9) return String.fromCharCode(97 + cp - 0x24D0);
  for (const zero of DIGIT_ZEROS) {
    if (cp >= zero && cp <= zero + 9) return String.fromCharCode(48 + cp - zero);
  }
  return CONFUSABLES[ch] || ch;
}

function fold(text) {
  if (/^[\x00-\x7f]*$/.test(text)) return null;
  let out = "";
  const origin = [];
  const ends = [];
  let idx = 0;
  for (const ch of text) {
    const f = foldChar(ch);
    if (f) {
      out += f;
      for (let i = 0; i < f.length; i++) {
        origin.push(idx);
        ends.push(idx + ch.length);
      }
    }
    idx += ch.length;
  }
  return { folded: out, origin, ends };
}

function views(text) {
  const res = fold(text);
  return res === null ? [text] : [text, res.folded];
}

function luhnOk(number) {
  const digits = number.replace(/\D/g, "").split("").map(Number);
  if (digits.length < 13 || digits.length > 19) return false;
  let total = 0;
  digits.reverse().forEach((d, i) => {
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    total += d;
  });
  return total % 10 === 0;
}

function rawSpans(kind, text) {
  const spans = [];
  for (const m of text.matchAll(new RegExp(PII[kind], "g"))) {
    if (kind === "card" && !luhnOk(m[0])) continue;
    spans.push([m.index, m.index + m[0].length]);
  }
  return spans;
}

function mergeSpans(spans) {
  if (spans.length === 0) return [];
  const sorted = spans.slice().sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [[sorted[0][0], sorted[0][1]]];
  for (let i = 1; i < sorted.length; i++) {
    const [start, end] = sorted[i];
    const prev = merged[merged.length - 1];
    if (start <= prev[1]) {
      if (end > prev[1]) prev[1] = end;
    } else {
      merged.push([start, end]);
    }
  }
  return merged;
}

function findPii(kind, text) {
  const spans = rawSpans(kind, text);
  const res = fold(text);
  if (res !== null) {
    for (const [start, end] of rawSpans(kind, res.folded)) {
      spans.push([res.origin[start], res.ends[end - 1]]);
    }
  }
  return mergeSpans(spans);
}

function detectPii(kind, text) { return findPii(kind, text).length > 0; }

function redactPii(kind, text) {
  const label = "[" + kind.toUpperCase() + "]";
  for (const [start, end] of findPii(kind, text).reverse()) {
    text = text.slice(0, start) + label + text.slice(end);
  }
  return text;
}

function runDetector(name, text) {
  if (name === "injection") {
    return views(text).some((v) => INJECTION.some((r) => r.test(v)));
  }
  return detectPii(name, text);
}

function containsAny(text, phrases) {
  const loweredPhrases = phrases.map((p) => p.toLowerCase());
  return views(text).some((v) => {
    const lowered = v.toLowerCase();
    return loweredPhrases.some((p) => lowered.includes(p));
  });
}

function matchesRegex(text, pattern, flags) {
  return views(text).some((v) => new RegExp(pattern, flags).test(v));
}

function escapeRegExp(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }

function keywordRegex(kw) {
  const escaped = escapeRegExp(kw);
  if (/^[\x00-\x7f]*$/.test(kw)) {
    return new RegExp("\\b" + escaped + "s?\\b", "i");
  }
  return new RegExp(escaped, "i");
}

function mentionsTopic(text, keywords) {
  const v = views(text);
  return keywords.some((kw) => {
    const re = keywordRegex(kw);
    return v.some((s) => re.test(s));
  });
}
""".strip()


class JSCompiler:
    def __init__(self, guard, source_name="policy.guard"):
        self.guard = guard
        self.source_name = source_name
        self.lines = []

    def emit(self, line="", indent=0):
        self.lines.append("  " * indent + line)

    # ---------- conditions -> JS expressions ----------

    def expr(self, cond):
        if isinstance(cond, Detector):
            return f"runDetector({js(cond.name)}, text)"
        if isinstance(cond, LengthCheck):
            op = {"==": "===", "!=": "!=="}.get(cond.op, cond.op)
            return f"[...text].length {op} {cond.value}"
        if isinstance(cond, Contains):
            return f"containsAny(text, {js(cond.phrases)})"
        if isinstance(cond, Matches):
            return f"matchesRegex(text, {js(cond.pattern)}, {js(cond.flags)})"
        if isinstance(cond, Mentions):
            return f"mentionsTopic(text, TOPICS[{js(cond.topic)}])"
        if isinstance(cond, Not):
            return f"!({self.expr(cond.operand)})"
        if isinstance(cond, And):
            return f"({self.expr(cond.left)}) && ({self.expr(cond.right)})"
        if isinstance(cond, Or):
            return f"({self.expr(cond.left)}) || ({self.expr(cond.right)})"
        raise TypeError(f"unknown condition: {cond!r}")

    # ---------- one stage -> one function ----------

    def stage_function(self, stage, rules):
        name = "checkInput" if stage == "input" else "checkOutput"
        self.emit(f"/** Run the `on {stage}` rules. Returns {{allowed, text, reply, line}}. */")
        self.emit(f"function {name}(text) {{")
        redactions = []
        for rule in rules:
            if isinstance(rule, DenyRule):
                self.emit(f"// {self.source_name}:{rule.line}", 1)
                self.emit(f"if ({self.expr(rule.condition)}) {{", 1)
                self.emit(f"return {{ allowed: false, text, reply: {js(rule.message)}, line: {rule.line} }};", 2)
                self.emit("}", 1)
            elif isinstance(rule, RedactRule):
                redactions.append(rule)

        self.emit("let clean = text;", 1)
        for rule in redactions:
            self.emit(f"// {self.source_name}:{rule.line}", 1)
            for kind in rule.kinds:
                self.emit(f"clean = redactPii({js(kind)}, clean);", 1)

        policy = self.guard.topic_policy
        if stage == "input" and policy:
            reply = policy.otherwise or DEFAULT_OFF_TOPIC
            self.emit(f"// {self.source_name}:{policy.line}", 1)
            self.emit(f"if (!{js(policy.allowed)}.some((n) => mentionsTopic(text, TOPICS[n]))) {{", 1)
            self.emit(f"return {{ allowed: false, text: clean, reply: {js(reply)}, line: {policy.line} }};", 2)
            self.emit("}", 1)

        self.emit("return { allowed: true, text: clean, reply: null, line: null };", 1)
        self.emit("}")
        self.emit()

    # ---------- whole file ----------

    def compile(self):
        g = self.guard
        self.emit("/**")
        self.emit(f" * Guardrail policy: {g.name}")
        self.emit(f" * Compiled from {self.source_name} by GuardLang {__version__}. Do not edit by hand.")
        self.emit(" *")
        self.emit(" * Node:    const { checkInput, checkOutput } = require('./this_file.js');")
        self.emit(" * Browser: <script src=\"this_file.js\"></script>  then  GuardPolicy.checkInput(msg)")
        self.emit(" */")
        self.emit('"use strict";')
        self.emit()
        self.emit("// ===== GuardLang runtime (built-in detectors) =====")
        self.emit()
        runtime = (
            RUNTIME
            .replace("__INJECTION__", js(INJECTION_PATTERNS))
            .replace("__PII__", js(PII_PATTERNS))
            .replace("__INVISIBLE__", js(INVISIBLE))
            .replace("__SPACES__", js(SPACES))
            .replace("__DIGIT_ZEROS__", js(DIGIT_ZEROS))
            .replace("__CONFUSABLES__", js(CONFUSABLES))
        )
        self.lines.append(runtime)
        self.emit()
        self.emit("// ===== Compiled policy =====")
        self.emit()
        self.emit(f"const POLICY_NAME = {js(g.name)};")
        self.emit("const TOPICS = {")
        for t in g.topics:
            self.emit(f"{js(t.name)}: {js(t.keywords)},", 1)
        self.emit("};")
        self.emit()
        self.stage_function("input", g.input_rules)
        self.stage_function("output", g.output_rules)

        self.emit("const TESTS = [")
        for block in g.tests:
            for c in block.cases:
                self.emit(f"[{js(block.name)}, {js(c.stage)}, {js(c.text)}, {js(c.expected)}],", 1)
        self.emit("];")
        self.emit()
        self.emit("const GuardPolicy = { POLICY_NAME, TOPICS, TESTS, checkInput, checkOutput };")
        self.emit('if (typeof module !== "undefined" && module.exports) module.exports = GuardPolicy;')
        self.emit('if (typeof window !== "undefined") window.GuardPolicy = GuardPolicy;')
        self.emit()
        self.emit("// Run the built-in tests with:  node this_file.js")
        self.emit('if (typeof require !== "undefined" && typeof module !== "undefined" && require.main === module) {')
        self.emit("let failed = 0;", 1)
        self.emit("for (const [name, stage, text, expected] of TESTS) {", 1)
        self.emit('const result = stage === "input" ? checkInput(text) : checkOutput(text);', 2)
        self.emit('const actual = result.allowed ? "allowed" : "denied";', 2)
        self.emit("const ok = actual === expected;", 2)
        self.emit("if (!ok) failed++;", 2)
        self.emit('console.log(ok ? "PASS" : "FAIL", name, "|", text, "->", actual);', 2)
        self.emit("}", 1)
        self.emit("console.log(`${TESTS.length - failed}/${TESTS.length} tests passed`);", 1)
        self.emit("process.exitCode = failed ? 1 : 0;", 1)
        self.emit("}")
        return "\n".join(self.lines) + "\n"


def compile_guard_js(guard, source_name="policy.guard"):
    """Shortcut: compile_guard_js(Guard AST) -> JavaScript source code (str)."""
    return JSCompiler(guard, source_name).compile()
