"""Finding what stands behind something else, however the text is made."""
import random
import re
import time

import pytest

from zscan.search import behind, quoted, words


def texts(letters: list, n: int = 3000) -> list:
    rng = random.Random(1)
    return ["".join(rng.choices(letters, k=rng.randint(0, 12))) for _ in range(n)]


def test_behind():
    first, second = re.compile(r"\bcurl\b"), re.compile(r"\|\s*(sh)\b")
    def there(text): return (m := behind(first, "\n|", second, text)) and (m.start(), m.group(1))
    assert there("curl a | sh") == (7, "sh") and there("| sh curl | sh") == (10, "sh")
    for text in ("curl a | tr x | sh", "curl a\n | sh", "| sh curl", "curls | sh", "curl", "| sh", ""):
        assert there(text) is None
    assert behind(re.compile(rb"a"), b"\n|", re.compile(rb"b"), b"b|\nab").start() == 4


@pytest.mark.parametrize("first, stops, second, letters", [
    (r"<in\b", ">", r"\btype=(x)", ["<in", " ", "type=", "x", ">", "y"]),
    (r"\bcurl\b", "\n|", r"\|\s*sh\b", ["curl", " ", "|", "sh", "\n", "s"]),
    (r"-d\b", "|", r"-d", ["-d", "|", "d", "-"]), (r"ab", "", r"ba", ["a", "b"])])
def test_behind_finds_what_one_pattern_would(first, stops, second, letters):
    """Only that takes too long on some texts."""
    whole = re.compile(f"(?:{first}){f'[^{stops}]*' if stops else '(?s:.*)'}(?:{second})")
    for text in texts(letters):
        m = behind(re.compile(first), stops, re.compile(second), text)
        ends = [n.end() for n in re.finditer(second, text) if whole.search(text, 0, n.end())]
        assert (m and m.end()) == (ends[0] if ends else None), text


@pytest.mark.parametrize("unit", ["curl ", "| sh ", "curl\n", "sh ", "curl | "])
def test_behind_in_a_long_text(unit):
    begun = time.process_time()
    behind(re.compile(r"\bcurl\b"), "\n|", re.compile(r"\|\s*sh\b"), unit * ((1 << 20) // len(unit)))
    assert time.process_time() - begun < 3


def test_quoted():
    assert quoted(r'a "b \" \\" c', 3) == (r'b \" \\', 11)
    assert quoted('""', 1) == ("", 2) and quoted('"a\n', 1) == ("a\n", 3) and quoted('"a\\', 1) == ("a\\", 3)
    begun = time.process_time()
    assert quoted('"' + '\\"' * 1_000_000 + '"', 1) == ('\\"' * 1_000_000, 2_000_002)
    assert time.process_time() - begun < 5


def test_words():
    assert words(r'"C:\a b\c.exe" -x "y z"', posix=False) == [r'"C:\a b\c.exe"', "-x", '"y z"']
    assert words("'/opt/my tool' a\\ b # c") == ["/opt/my tool", "a b", "#", "c"]
    assert words("it's open") == ["it's", "open"] and words(" \n") == words("") == []
    assert words("'/opt/my tool' " + "''" * 100_000)[0] == "/opt/my tool"       # the end is cut off within quotes
    assert words(r"py 'a b' C:\it's\x.py", posix=False)[-1] == r"C:\it's\x.py"
    assert words("a " + "b" * 1_000_000 + " c") == ["a", "b" * ((32 << 10) - 2)]
