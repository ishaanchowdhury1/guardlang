"""
GuardLang AST (abstract syntax tree) nodes.

The parser turns tokens into these objects. The interpreter and the
compiler both walk this same tree, so they always agree on meaning.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Union


# ---------- conditions (what goes after `deny when`) ----------

@dataclass
class Detector:
    """A built-in check, e.g. `injection` or `email`."""
    name: str
    line: int = 0


@dataclass
class LengthCheck:
    """`length > 2000`"""
    op: str
    value: int
    line: int = 0


@dataclass
class Contains:
    """`contains "internal only"` or `contains ["a", "b"]`"""
    phrases: List[str]
    line: int = 0


@dataclass
class Matches:
    """`matches /pattern/flags`"""
    pattern: str
    flags: str
    line: int = 0


@dataclass
class Mentions:
    """`mentions competitors` (checks a user-defined topic)"""
    topic: str
    line: int = 0


@dataclass
class Not:
    operand: "Condition"


@dataclass
class And:
    left: "Condition"
    right: "Condition"


@dataclass
class Or:
    left: "Condition"
    right: "Condition"


Condition = Union[Detector, LengthCheck, Contains, Matches, Mentions, Not, And, Or]


# ---------- rules (lines inside `on input { ... }`) ----------

@dataclass
class DenyRule:
    """`deny when <condition> say "<message>"`"""
    condition: Condition
    message: str
    line: int = 0


@dataclass
class RedactRule:
    """`redact email, phone, card`"""
    kinds: List[str]
    line: int = 0


Rule = Union[DenyRule, RedactRule]


# ---------- top-level blocks ----------

@dataclass
class TopicDef:
    """`topic orders = ["order", "tracking"]`"""
    name: str
    keywords: List[str]
    line: int = 0


@dataclass
class OnBlock:
    """`on input { ... }` or `on output { ... }`"""
    stage: str            # "input" or "output"
    rules: List[Rule]
    line: int = 0


@dataclass
class TopicsBlock:
    """`topics { allow a, b  otherwise say "..." }`"""
    allowed: List[str]
    otherwise: Optional[str]
    line: int = 0


@dataclass
class TestCase:
    """`input "Where is my order?" => allowed`"""
    stage: str            # "input" or "output"
    text: str
    expected: str         # "allowed" or "denied"
    line: int = 0


@dataclass
class TestBlock:
    """`test "name" { ...cases... }`"""
    name: str
    cases: List[TestCase]
    line: int = 0


@dataclass
class Guard:
    """The whole policy: `guard "Name" { ... }`"""
    name: str
    topics: List[TopicDef] = field(default_factory=list)
    input_rules: List[Rule] = field(default_factory=list)
    output_rules: List[Rule] = field(default_factory=list)
    topic_policy: Optional[TopicsBlock] = None
    tests: List[TestBlock] = field(default_factory=list)
