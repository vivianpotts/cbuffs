# cbuffs

Cbuff is a lightweight command-line scanner for common C functions that may
write past a buffer's bounds. It accepts C source/header files or directories!!

To help run:

```bash
python3 src/cbuffs.py path/to/file.c
python3 src/cbuffs.py path/to/source-tree
```

Findings are lexical patterns for manual review, not proof of an exploitable overflow. The scanner does not parse C syntax or reason about buffer sizes and control flow! It is intended to be a quick, repeatable, and configurable tool for identifying potential buffer overflow risks in C code.

To run the test suite from the repository root:

```bash
python3 -m unittest discover -s src/tests -p 'test.py' -v
```

The suite covers file and recursive directory inputs, filtering of non-C files,
missing and unreadable paths, plus a generated 500-file C/header scan that
prints its elapsed time. The generated benchmark is a repeatable smoke test,
not a performance result for real-world C projects.
