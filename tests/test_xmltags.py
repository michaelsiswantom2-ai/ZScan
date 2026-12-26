"""Reading XML that may be hostile: written to be misread, or to take long."""
import html
import time

import pytest

from zscan import xmltags


def test_character_references():
    for text in ("&#65;&#x42;&amp;&lt;&apos;&quot;&nbsp;", "&#0065;", "a & b &c", "&#;&#x;", "&#1114112;", "&#128;"):
        assert xmltags.unescape(text) == html.unescape(text)
    assert xmltags.unescape("&#" + "0" * 5000 + "65;b") == "Ab"         # Python's own function fails on these
    assert xmltags.unescape("&#" + "0" * 5000 + "9" * 5000 + ";b") == "\ufffdb"
    assert xmltags.unescape("&#x" + "0" * 5000 + "41;b") == "Ab"
    assert xmltags.unescape("&#" + "\u0663" * 12 + ";") == "&#" + "\u0663" * 12 + ";"         # digits, but not those of XML


def test_without_sections():
    xml = "a<!-- <x> -->b<?p <y>?>c<![CDATA[<z> & ]]>d"
    assert xmltags.without_sections(xml) == "abcd"
    assert xmltags.without_sections(xml, keep_text=True) == "abc&lt;z&gt; &amp; d"
    assert xmltags.without_sections("a<!-->-->b<?>?>c") == "abc"
    for never_closed in ("a<!-- b", "a<![CDATA[b"):                     # no program reads on
        assert xmltags.without_sections(never_closed, keep_text=True) == "a"


@pytest.mark.parametrize("front", [
    "", "<?xml version='1.0'?>", " \n", "<!-- <b> -->", "<?xml version='1.0'?>\n<!-- --> <?c a='>'?>\n<!---->" * 300,
    "<!DOCTYPE A>", "<!DOCTYPE A SYSTEM 'a>b' [<!ENTITY e '>'><!-- ]> --> ]>\n", "<!DOCTYPE A [ ] >"])
def test_root(front):
    for text in (f"{front}<A>x</A>", f"{front}<a b='c'><d/></a>", f"{front}<x:a\n/>"):
        assert xmltags.root(text.encode()) == "a", text
        assert xmltags.root(b"\xef\xbb\xbf" + text.encode()) == "a"
        assert xmltags.root(b"\xff\xfe" + text.encode("utf-16-le")) == "a"
        assert xmltags.root(b"\xfe\xff" + text.encode("utf-16-be")) == "a"


@pytest.mark.parametrize("data", [b"", b"a<b>", b"<", b"<!-- <a>", b"<!-- --", b"<? <a>", b"<!DOCTYPE a [ <a>", b"</a>", b"< a>",
                                  b"<!DOCTYPE", b"\xff\xfe", b"\0"])
def test_no_root(data):
    assert xmltags.root(data) == ""


def test_walk():
    def there(xml, names="a|bc", *wanted): return list(xmltags.walk(xml, names, *wanted))
    assert there('<a x="1">2</a><b>3</b><BC>4</bc >5') == [
        ("a", {}, "2"), ("/a", {}, ""), ("bc", {}, "4"), ("/bc", {}, "5")]
    assert there("<x:a>6<b>7</b></x:a><ab>8</ab><a >9</a\n>") == [
        ("a", {}, "6"), ("/a", {}, ""), ("a", {}, "9"), ("/a", {}, "")]
    assert there("<a>1<a>2") == [("a", {}, "1"), ("a", {}, "2")]        # never closed
    assert there("<a/>1<a x='2'/>3") == [("a", {}, ""), ("a", {}, "")]          # what stands behind isn't in them
    assert there("<a") == there("<a ") == there("") == []


def test_walk_reads_attributes():
    def there(tag): return [attributes for _, attributes, _ in xmltags.walk(tag, "a", "x", "y")]
    assert there("""<a x="1" z="0" Y='2'>""") == there("""<a\nn:x = "1"\ty='2'/>""") == [{"x": "1", "y": "2"}]
    assert there("""<a x="&#49;&gt;0" y=">">""") == [{"x": "1>0", "y": ">"}]
    assert there("""<a x="1" damaged y="2">3""") == [{"x": "1"}]
    assert [text for _, _, text in xmltags.walk("""<a x="1" damaged y="2">3""", "a")] == ["3"]
    assert [text for _, _, text in xmltags.walk("""<a x="1" damaged y="2"/>3""", "a")] == [""]


def test_walk_reads_text():
    def there(xml): return [text for _, _, text in xmltags.walk(xml, "a", limit=20)]
    assert there("<a>&#49;<!-- <b> -->&lt;2<![CDATA[<3&amp;]]></a>") == ["1<2<3&amp;", ""]
    assert there("<!-- <a>1</a> --><![CDATA[<a>2</a>]]><a>3") == ["3"]          # these aren't tags
    assert there(f"<a>{'x' * 100}</a>") == ["x" * 20, ""]


@pytest.mark.parametrize("unit", ["<a ", "<a>", "<a/>", "<a></a>", "<", "a:", "<a:", "<!--", "<!-- -->", "<![CDATA[", "<?", "&#1",
                                  "<a x='1' ", "<a x='", "x='1' ", "<!DOCTYPE ", "<!DOCTYPE a[", "]", " ", "\n<!-- --> "])
def test_a_long_text(unit):
    """A megabyte of them within a second or two. With single patterns it took hours, or days."""
    for front in ("", "<a ", "<a x='", "<!DOCTYPE a [", "<!DOCTYPE a "):
        text = front + unit * ((1 << 20) // len(unit))
        begun = time.process_time()
        sum(1 for _ in xmltags.walk(text, "a", "x"))
        xmltags.root(text.encode())
        assert time.process_time() - begun < 5, front
