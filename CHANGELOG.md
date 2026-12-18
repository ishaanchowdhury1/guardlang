# Changelog

## 0.2.0

- Detectors now see through look-alike tricks: invisible characters, full-width and math letters, Cyrillic and Greek look-alikes, digits from other scripts (PR 1).
- Non-English topic keywords (for example Hindi and Bengali) now match correctly, and message length counts characters the same in Python and JavaScript, including emoji (PR 1).
- Prompt-injection patterns rewritten: more phrasings caught, fewer normal messages blocked (PR 2).
- README now says plainly what GuardLang does and does not protect against.

## 0.1.0

- First version: the language, interpreter, analyzer, Python and JavaScript compilers, browser playground, VS Code syntax, examples.
