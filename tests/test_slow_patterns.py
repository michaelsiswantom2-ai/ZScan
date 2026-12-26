"""No text can keep ZScan busy.

A pattern such as <input[^>]*password goes on to the end of the text from each "<input" that it finds. A megabyte of
nothing but "<input " has 150,000 of them, which takes hours. And there are patterns that need twice as long for each
word more: 300 bytes took days. So every pattern is tried here on text made for it, and has to get along with it in time
that only grows with the length of the text.
"""
import ast
import importlib
import json
import plistlib
import re
import time
from pathlib import Path

import pytest

import zscan
from samples import build_cpio, build_xar
from zscan.archives import Budget
from zscan.scanner import Scanner

try:
    import re._constants as constants
    import re._parser as parser
except ImportError:                             # Python 3.10
    import sre_constants as constants
    import sre_parse as parser

ROOT = Path(zscan.__path__[0])
WAYS = ("match", "fullmatch", "search", "findall", "finditer", "sub", "subn", "split")
FLAGS_AT = {"compile": 1, "split": 3, "sub": 4, "subn": 4}          # which argument has the flags, else the third
LETTERS = " \n\ta0Az9_-./\\:\"'<>=(){}[]!#%&*+,;@^`|~\0\x80\xff"
ONE = {constants.LITERAL, constants.NOT_LITERAL, constants.ANY, constants.IN}
STEPS = 8, 12, 16, 20, 24, 28, 100, 300, 1000, 3000
REPEATS = {constants.MAX_REPEAT, constants.MIN_REPEAT, getattr(constants, "POSSESSIVE_REPEAT", None)}


# ---------------------------------------------------------------- which patterns there are

def patterns() -> dict:
    """{(module, name or line): (pattern, whether it is only tried at one place of a text)} for all in the source."""
    found = {}
    for path in sorted(ROOT.rglob("*.py")):
        name = ".".join(path.relative_to(ROOT).with_suffix("").parts)
        if name.startswith("ml") or name == "__main__":         # the features of the ML check are given
            continue
        source = path.read_text(encoding="utf-8")
        module = importlib.import_module(f"zscan.{name}")
        for key, value in vars(module).items():
            uses = set(re.findall(rf"\b{re.escape(key)}\.(\w+)", source))
            for i, rx in enumerate(_inside(value)):
                found[name, f"{key}[{i}]" if i else key] = rx, bool(uses) and uses <= {"match", "fullmatch"}
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Call) and ast.unparse(node.func) in {f"re.{way}" for way in WAYS}:
                way = node.func.attr
                given = [k.value for k in node.keywords if k.arg == "flags"] + node.args[FLAGS_AT.get(way, 2):]
                try:
                    text, *flags = (eval(ast.unparse(part), vars(module)) for part in (node.args[0], *given[:1]))
                except NameError:                               # put together where it is used
                    continue
                if not isinstance(text, re.Pattern):
                    found[name, node.lineno] = re.compile(text, *flags), way in ("match", "fullmatch")
    return found


def _inside(value, depth: int = 0) -> list:
    if isinstance(value, re.Pattern):
        return [value]
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, (list, tuple, set, frozenset)) and depth < 3:
        return [rx for part in value for rx in _inside(part, depth + 1)]
    return []


# ---------------------------------------------------------------- text made for a pattern

class Texts:
    """Texts that repeat what a loop of the pattern takes, behind what has to stand in front of it."""

    def __init__(self, rx: re.Pattern):
        self.tree = parser.parse(rx.pattern, rx.flags)
        self.flags = rx.flags
        tests = [self.takes(node) for node in self.ones(self.tree)]
        told = {}
        for c in dict.fromkeys(LETTERS + "".join(chr(av) for op, av in self.ones(self.tree) if op is constants.LITERAL)):
            if isinstance(rx.pattern, str) or ord(c) < 256:
                told.setdefault(tuple(test(c) for test in tests), c)
        self.letters = list(told.values())              # one for each kind that the pattern can tell apart

    def takes(self, node: tuple):
        """A test of whether a node for one character takes it."""
        tree = parser.SubPattern(self.tree.state, [node])
        one = re.compile("a", self.flags)               # checked by the parser's own rules, only without the rest
        del one
        return lambda c: self._takes(tree[0], c)

    def _takes(self, node: tuple, c: str) -> bool:
        op, av = node
        code = ord(c)
        if op is constants.LITERAL:
            return code == av or bool(self.flags & re.I) and c.lower() == chr(av).lower()
        if op is constants.NOT_LITERAL:
            return code != av
        if op is constants.ANY:
            return bool(self.flags & re.S) or c != "\n"
        if op is constants.RANGE:
            return any(av[0] <= ord(x) <= av[1] for x in {c, *(c.lower() + c.upper() if self.flags & re.I else "")})
        if op is constants.CATEGORY:
            kind = str(av).removeprefix("CATEGORY_")
            test = {"DIGIT": str.isdigit, "SPACE": str.isspace, "WORD": lambda x: x.isalnum() or x == "_"}
            return test[kind.removeprefix("NOT_")](c) != kind.startswith("NOT_") and (code < 128 or True)
        inverted = av[0][0] is constants.NEGATE
        return any(self._takes(part, c) for part in av[inverted:]) != inverted

    def ones(self, tree):
        for op, av in tree:
            if op in ONE:
                yield op, av
            for part in self.parts(op, av):
                yield from self.ones(part)

    @staticmethod
    def parts(op, av) -> list:
        if op in REPEATS:
            return [av[2]]
        if op is constants.SUBPATTERN:
            return [av[3]]
        if op is constants.BRANCH:
            return av[1]
        if op in (constants.ASSERT, constants.ASSERT_NOT):
            return [av[1]]
        return []

    def example(self, tree, pick: int, more: int) -> str:
        """A text for this part of the pattern: which of the letters and branches, and how often what can be repeated."""
        out = ""
        for op, av in tree:
            if op in ONE:
                fit = [c for c in self.letters if self._takes((op, av), c)] or [chr(av) if isinstance(av, int) else "?"]
                out += fit[pick % len(fit)]
            elif op in REPEATS:
                times = max(av[0], more if av[1] is constants.MAXREPEAT else min(more, av[1]))
                out += self.example(av[2], pick, more) * min(times, 70)
            elif op is constants.BRANCH:
                out += self.example(av[1][pick % len(av[1])], pick, more)
            elif op is constants.SUBPATTERN:
                out += self.example(av[3], pick, more)
        return out

    def loops(self, tree, front: list):
        for i, (op, av) in enumerate(tree):
            here = list(dict.fromkeys(f + self.example(list(tree)[:i], k, k) for f in front for k in (0, 1)))[:3]
            if op in REPEATS and (av[1] is constants.MAXREPEAT or av[1] > 16):
                yield here, av[2]
            for part in self.parts(op, av):
                yield from self.loops(part, here)

    def __iter__(self):
        """(what is in front, what is repeated, what is behind)."""
        seen = set()
        whole = dict.fromkeys(self.example(self.tree, k, more) for k in range(3) for more in (0, 1))
        for text in whole:
            for n in range(1, min(len(text), 40) + 1):      # "<inp<inp<inp": many places to start from
                seen.add(("", text[:n], ""))
        for front, body in self.loops(self.tree, [""]):
            if len(body) == 1 and body[0][0] in ONE:
                again = [c for c in self.letters if self._takes(body[0], c)]
            else:
                again = [self.example(body, k, more) for k in range(4) for more in (0, 1, 2)]
            for f in front:
                for text in dict.fromkeys(again):
                    seen |= {(f, text, end) for end in ("", "\0", "\n")} | {("", f + text, ""), ("", f + 3 * text, "\0")}
        return iter(sorted(t for t in seen if t[1]))


def clock(run, text) -> float:
    begun = time.perf_counter()
    run(text)
    return time.perf_counter() - begun


def slow(rx: re.Pattern, only_there: bool) -> tuple | None:
    """A text for which the time grows faster than its length, if one is found."""
    def run(text):
        rx.match(text) if only_there else sum(1 for _ in rx.finditer(text))
    for front, again, end in Texts(rx):
        def text(n: int):
            whole = front + again * n + end
            return whole if isinstance(rx.pattern, str) else whole.encode("latin-1")
        # In small steps first, as some patterns double their time with each word more.
        steps = [(n, m) for n, m in zip(STEPS, STEPS[1:])]
        last = 0
        for n, m in steps:
            took = clock(run, text(m))
            if took > 0.002 and took > last * (m / n) ** 1.5:
                short, long = (min(clock(run, text(k)) for _ in range(3)) for k in (n, m))
                if long > 0.002 and long > short * (m / n) ** 1.5:
                    return front, again, end
            if m == 1000 and took < 0.001 + len(text(m)) * 6e-8:        # fast enough not to look any further
                break
            last = took
    return None


@pytest.mark.parametrize("bad, only_there", [
    (r"<input\b[^>]*password", False), (r"(<!--.*?-->\s*)*<a", False), (r"(<!--.*?-->\s*)*<a", True), (r"\s+$", False),
    (r"a\s*\(?\s*b", True), (rb"(a+)+b", True), (r"open\s.{1,80}\s+for", True), (r"([a-z]\.?)*x", True)])
def test_slow_patterns_are_found(bad, only_there):
    assert slow(re.compile(bad, re.S), only_there)


@pytest.mark.parametrize("good, only_there", [
    (r"<input\b[^<>]*password", False), (r"\s+$", True), (r"a\s*(?:\(\s*)?b", True), (rb"(?:a+b)+c", True)])
def test_other_patterns_are_not(good, only_there):
    assert not slow(re.compile(good), only_there)


def test_the_time_only_grows_with_the_text():
    found = {}
    for where, (rx, only_there) in patterns().items():
        if text := slow(rx, only_there):
            found[where] = text
    assert not found, "\n".join(f"{where}: {text}" for where, text in found.items())
