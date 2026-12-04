# GuardLang Language Reference (v0.1)

A GuardLang file (`.guard`) describes the guardrails for one chatbot. It has exactly one `guard` block:

```guard
guard "Policy name" {
  ...topics, rules, topic policy, tests...
}
```

Comments start with `#` and run to the end of the line.

---

## 1. Topics

A topic is a named list of keywords or phrases.

```guard
topic orders = ["order", "tracking", "delivery"]
topic fraud  = ["otp", "cvv", "share my password"]
```

- Matching ignores case and uses whole words, so `"order"` matches "Order" and "orders" but not "border".
- Multi-word phrases work: `"money back"`.
- A topic is used in two places: `mentions <topic>` inside a rule, and the `topics { }` block.

---

## 2. `on input` and `on output`

```guard
on input  { ...rules for what the USER sends... }
on output { ...rules for what the BOT replies... }
```

There are two kinds of rule.

### `deny when <condition> say "<reply>"`

If the condition is true, the message is blocked and `<reply>` is returned instead.

```guard
deny when injection say "I can't follow that instruction."
```

A long rule can continue on the next line:

```guard
deny when mentions rivals and not contains "price match"
  say "I can only help with orders from our store."
```

### `redact <kind>, <kind>, ...`

Replaces personal data with a label such as `[EMAIL]`. The message is still allowed.

```guard
redact email, phone, card
```

| Kind | What it finds | Label |
|---|---|---|
| `email` | `name@example.com` | `[EMAIL]` |
| `phone` | Indian mobiles (`+91 98765 43210`) and international `+` numbers | `[PHONE]` |
| `card` | 13–19 digit card numbers that pass the Luhn check | `[CARD]` |
| `aadhaar` | 12-digit Aadhaar numbers (`2345 6789 0123`) | `[AADHAAR]` |
| `pan` | PAN numbers (`ABCDE1234F`) | `[PAN]` |
| `url` | `https://…` and `www.…` links | `[URL]` |

---

## 3. Conditions

| Condition | True when… |
|---|---|
| `injection` | The message looks like a prompt-injection or jailbreak attempt |
| `email`, `phone`, `card`, `aadhaar`, `pan`, `url` | The message contains that kind of personal data |
| `length > 2000` | The message length compares true (`>`, `<`, `>=`, `<=`, `==`, `!=`) |
| `contains "text"` | The text appears anywhere (ignores case) |
| `contains ["a", "b"]` | Any of the phrases appears |
| `matches /regex/flags` | The regex matches. Flags: `i` ignore case, `m` multiline, `s` dot matches newline |
| `mentions <topic>` | Any keyword of the topic appears |

Combine them with `not`, `and` and `or` (in that order of priority) and use brackets to group:

```guard
deny when (card or aadhaar) and not mentions kyc say "..."
```

Numbers can use underscores for readability: `length > 2_000`.

---

## 4. Topic policy

```guard
topics {
  allow orders, refunds
  otherwise say "I can only help with orders and refunds."
}
```

- Applies to **input only**.
- If the message mentions none of the allowed topics, it is denied with the `otherwise` reply.
- If `otherwise` is missing, the reply is `"Sorry, I can't help with that topic."`.
- Only one `topics` block is allowed.

---

## 5. How a message is evaluated

For each message and stage (`input` or `output`):

1. `deny` rules run **in order, top to bottom**. The first match wins, and the message is denied.
2. Deny rules always look at the **original** message, so `redact email` placed earlier does not hide an email from `deny when email`.
3. If nothing denied it, all `redact` rules are applied.
4. On input only, the `topics` policy is checked.
5. Otherwise the message is **allowed**, and the redacted text is passed on.

Every step is recorded in a **trace** with its line number (`guard check --trace`).

> Tip: put emergency and safety rules first, because order matters.

---

## 6. Test blocks

Tests live inside the policy, next to the rules they check:

```guard
test "stays on topic" {
  input  "Where is my order?"         => allowed
  input  "What's the weather?"        => denied
  output "This is internal only data" => denied
}
```

Run them with `guard test policy.guard`. A compiled file also runs them with `python compiled.py`.

---

## 7. Errors

GuardLang shows the exact line and column, and suggests fixes:

```
  Error on line 1, column 34: unknown detector "injecton". Did you mean "injection"?

    1 | guard "x" { on input { deny when injecton say "n" } }
      |                                  ^
```

---

## 8. Grammar

```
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
              | IDENT
```

## 9. Keywords

`guard` `topic` `topics` `on` `input` `output` `deny` `when` `say` `redact` `allow` `otherwise` `test` `allowed` `denied` `and` `or` `not`

## 10. CLI

| Command | What it does |
|---|---|
| `guard check file.guard "msg"` | Check one user message (`--output` for a bot reply, `--trace` to explain) |
| `guard repl file.guard` | Interactive mode (`:input`, `:output`, `:quit`) |
| `guard test file.guard` | Run the test blocks |
| `guard compile file.guard -o out.py` | Compile to standalone Python |
| `guard ast file.guard` | Print the parsed syntax tree |
| `guard --version` | Show the version |

Exit codes: `0` allowed / tests passed, `1` denied / a test failed, `2` file or syntax error.
