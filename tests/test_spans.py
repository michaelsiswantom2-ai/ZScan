"""Finding what stands behind, between or in something else, however the text is made."""
import random
import re

import pytest

from zscan import spans


def texts(letters: list, n: int = 3000) -> list:
    rng = random.Random(1)
    return ["".join(rng.choices(letters, k=rng.randint(0, 12))) for _ in range(n)]


def test_behind():
    first, second = re.compile(r"\bcurl\b"), re.compile(r"\|\s*(sh)\b")
    def there(text): return [m.start() for m in spans.behind(first, "\n|", second, text)]
    assert there("curl a | sh") == [7]
    assert there("curl a | tr x | sh") == there("curl a\n | sh") == there("| sh curl") == there("curls | sh") == []
    assert there("curl a | sh; curl b | sh") == [7, 20]                 # each one, not only the first
    assert there("| sh curl | sh") == [10]
    assert [m.group(1) for m in spans.behind(first, "\n|", second, "curl | sh")] == ["sh"]
    assert [m.start() for m in spans.behind(re.compile(rb"a"), b"\n|", re.compile(rb"b"), b"a.b|b\nab")] == [2, 7]


@pytest.mark.parametrize("first, stops, second, letters", [
    (r"<in\b", ">", r"\btype=(x)", ["<in", " ", "type=", "x", ">", "y"]),
    (r"\bcurl\b", "\n|", r"\|\s*sh\b", ["curl", " ", "|", "sh", "\n", "s"]),
    (r"-d\b", "|", r"-d", ["-d", "|", "d", "-"]), (r"ab", "", r"ba", ["a", "b"])])
def test_behind_finds_what_one_pattern_would(first, stops, second, letters):
    """Only that takes too long on some texts."""
    whole = re.compile(f"(?:{first}){f'[^{stops}]*' if stops else '(?s:.*)'}(?:{second})")
    for text in texts(letters):
        found = [m.end() for m in spans.behind(re.compile(first), stops, re.compile(second), text)]
        assert bool(found) == bool(whole.search(text)), text
        assert all(whole.search(text, 0, end) for end in found), text


def test_between():
    opening, closing = re.compile("<(a+)>"), re.compile("</a>")
    assert [(m.group(1), inside) for m, inside in spans.between(opening, closing, "x<a>1</a><aa><a>2</a></a><a>3")] == [
        ("a", "1"), ("aa", "<a>2")]
    assert list(spans.between(re.compile(b"a"), re.compile(b"b"), b"")) == []
    whole = re.compile("(?s)<(a+)>(.*?)</a>")
    for text in texts(["<a>", "</a>", "<aa>", "x", "<", "/"]):
        assert [(m.group(1), inside) for m, inside in spans.between(opening, closing, text)] == whole.findall(text), text


def test_elements():
    def there(text): return list(spans.elements("a|bc", text))
    assert there('<a x="1">2</a><b>3</b><BC>4</bc >') == [(' x="1"', "2"), ("", "4")]
    assert there("<a/><a x='1'/>5<a>6</a>") == [("", ""), (" x='1'", ""), ("", "6")]
    assert there("<x:a>7</x:a><ab>8</ab><a >9</a\n>") == [("", "7"), (" ", "9")]
    assert there("<a>10<bc>11</bc>") == [("", "10<bc>11</bc>")]         # never closed: all that comes
    assert there("<a") == there("</a>") == there("") == []
    assert list(spans.elements("a", b"<a b>c</a>")) == [(b" b", b"c")]


@pytest.mark.parametrize("unit", ["<a ", "<a>", "<a/>", "<a></a>", "<a><a/>", "<", "a:", "<a:"])
def test_elements_of_a_long_text(unit):
    """A megabyte of them within a second. With one pattern it took hours."""
    n = sum(1 for _ in spans.elements("a", unit * ((1 << 20) // len(unit))))
    assert n == {"<a>": 1, "<a/>": 262144, "<a></a>": 149796, "<a><a/>": 1}.get(unit, 0)
