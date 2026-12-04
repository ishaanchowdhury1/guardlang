"""
GuardLang lexer.

Turns the text of a .guard file into a list of tokens.
Example:  deny when length > 2000
becomes:  KEYWORD(deny) KEYWORD(when) IDENT(length) OP(>) NUMBER(2000)
"""

from dataclasses import dataclass

# Words with a fixed meaning in the language.
KEYWORDS = {
    "guard", "topic", "topics", "on", "input", "output",
    "deny", "when", "say", "redact", "allow", "otherwise",
    "test", "allowed", "denied", "and", "or", "not",
}

# Single-character symbols.
SYMBOLS = {
    "{": "LBRACE",
    "}": "RBRACE",
    "[": "LBRACKET",
    "]": "RBRACKET",
    "(": "LPAREN",
    ")": "RPAREN",
    ",": "COMMA",
}

ESCAPES = {"n": "\n", "t": "\t", '"': '"', "\\": "\\"}


@dataclass
class Token:
    type: str      # e.g. KEYWORD, IDENT, STRING, NUMBER, REGEX, OP, LBRACE, EOF
    value: object  # the token's value (text, number, or (pattern, flags) for regex)
    line: int
    col: int

    def __repr__(self):
        return f"{self.type}({self.value!r}) @{self.line}:{self.col}"


class GuardSyntaxError(Exception):
    """A friendly error that shows the line and points at the problem."""

    def __init__(self, message, source, line, col):
        lines = source.splitlines() or [""]
        code_line = lines[line - 1] if 0 < line <= len(lines) else ""
        pointer = " " * (col - 1) + "^"
        super().__init__(
            f"\n  Error on line {line}, column {col}: {message}\n\n"
            f"    {line} | {code_line}\n"
            f"    {' ' * len(str(line))} | {pointer}\n"
        )
        self.line = line
        self.col = col


class Lexer:
    def __init__(self, source: str):
        self.source = source
        self.pos = 0
        self.line = 1
        self.col = 1
        self.tokens = []

    # ---------- small helpers ----------

    def peek(self, offset=0):
        i = self.pos + offset
        return self.source[i] if i < len(self.source) else ""

    def advance(self):
        ch = self.source[self.pos]
        self.pos += 1
        if ch == "\n":
            self.line += 1
            self.col = 1
        else:
            self.col += 1
        return ch

    def error(self, message, line=None, col=None):
        raise GuardSyntaxError(message, self.source, line or self.line, col or self.col)

    def add(self, type_, value, line, col):
        self.tokens.append(Token(type_, value, line, col))

    # ---------- main loop ----------

    def tokenize(self):
        while self.pos < len(self.source):
            ch = self.peek()
            line, col = self.line, self.col

            if ch in " \t\r\n":
                self.advance()
            elif ch == "#":
                self.skip_comment()
            elif ch == '"':
                self.read_string()
            elif ch == "/":
                self.read_regex()
            elif ch.isdigit():
                self.read_number()
            elif ch.isalpha() or ch == "_":
                self.read_word()
            elif ch == "=" and self.peek(1) == ">":
                self.advance(); self.advance()
                self.add("ARROW", "=>", line, col)
            elif ch in "<>=!":
                self.read_operator()
            elif ch in SYMBOLS:
                self.advance()
                self.add(SYMBOLS[ch], ch, line, col)
            else:
                self.error(f"unexpected character {ch!r}")

        self.add("EOF", None, self.line, self.col)
        return self.tokens

    # ---------- token readers ----------

    def skip_comment(self):
        while self.pos < len(self.source) and self.peek() != "\n":
            self.advance()

    def read_string(self):
        line, col = self.line, self.col
        self.advance()  # opening "
        chars = []
        while True:
            if self.pos >= len(self.source) or self.peek() == "\n":
                self.error("string is missing its closing quote \"", line, col)
            ch = self.advance()
            if ch == '"':
                break
            if ch == "\\":
                nxt = self.advance() if self.pos < len(self.source) else ""
                chars.append(ESCAPES.get(nxt, "\\" + nxt))
            else:
                chars.append(ch)
        self.add("STRING", "".join(chars), line, col)

    def read_regex(self):
        # /pattern/flags   e.g.  /ignore (all|previous) instructions/i
        line, col = self.line, self.col
        self.advance()  # opening /
        chars = []
        while True:
            if self.pos >= len(self.source) or self.peek() == "\n":
                self.error("regex is missing its closing /", line, col)
            ch = self.advance()
            if ch == "/":
                break
            if ch == "\\" and self.peek() == "/":
                chars.append(self.advance())  # \/ means a literal /
            elif ch == "\\":
                chars.append(ch + self.advance())
            else:
                chars.append(ch)
        flags = ""
        while self.peek().isalpha():
            flag = self.advance()
            if flag not in "ims":
                self.error(f"unknown regex flag {flag!r} (use i, m or s)")
            flags += flag
        self.add("REGEX", ("".join(chars), flags), line, col)

    def read_number(self):
        line, col = self.line, self.col
        digits = ""
        while self.peek().isdigit() or self.peek() == "_":
            ch = self.advance()
            if ch != "_":
                digits += ch  # allow 2_000 for readability
        if self.peek().isalpha():
            self.error("a number can't be followed directly by letters")
        self.add("NUMBER", int(digits), line, col)

    def read_word(self):
        line, col = self.line, self.col
        word = ""
        while self.peek().isalnum() or self.peek() == "_":
            word += self.advance()
        self.add("KEYWORD" if word in KEYWORDS else "IDENT", word, line, col)

    def read_operator(self):
        line, col = self.line, self.col
        two = self.peek() + self.peek(1)
        if two in (">=", "<=", "==", "!="):
            self.advance(); self.advance()
            self.add("OP", two, line, col)
        elif self.peek() in "<>=":
            self.add("OP" if self.peek() != "=" else "EQUALS", self.advance(), line, col)
        else:
            self.error("'!' must be followed by '=' (did you mean != ?)")


def tokenize(source: str):
    """Shortcut: tokenize('deny when injection') -> list of Tokens."""
    return Lexer(source).tokenize()


if __name__ == "__main__":
    # Quick demo:  python -m guardlang.lexer
    sample = '''
guard "Demo" {
  topic orders = ["order", "tracking"]
  on input {
    deny when injection say "No."
    deny when length > 2_000 say "Too long."
    deny when matches /ignore (all|previous) instructions/i say "Nope."
  }
  test "t" { input "hi" => allowed }
}
'''
    for tok in tokenize(sample):
        print(tok)
