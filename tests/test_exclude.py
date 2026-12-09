"""--exclude: leave out files and folders by name or by path pattern, and say so."""
import json
import os

from zscan.cli import main
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import EICAR


def tree(tmp_path):
    root = tmp_path / "proj"
    for rel, data in {"src/app.py": b"print(1)", "node_modules/pkg/eicar.com": EICAR,
                      "build/out/eicar.com": EICAR, "disk.iso": EICAR, "src/node_modules.txt": b"x"}.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def names(scanner, root):
    return sorted(os.path.relpath(p, root).replace(os.sep, "/") for p in scanner.iter_paths(root))


def test_name_and_path_patterns(tmp_path):
    root = tree(tmp_path)
    s = Scanner(YaraEngine(community=False))
    s.exclude = ["node_modules", "*.iso", "*/build/*"]
    assert names(s, root) == ["src/app.py", "src/node_modules.txt"]
    # "*/build/*" needs something after build/, so the folder inside it is the one left out.
    assert sorted(os.path.basename(p.rstrip(os.sep)) for p in s.excluded) == ["disk.iso", "node_modules", "out"]


def test_no_patterns_changes_nothing(tmp_path):
    root = tree(tmp_path)
    s = Scanner(YaraEngine(community=False))
    assert len(names(s, root)) == 5 and s.excluded == []


def test_a_file_named_directly_can_be_excluded(tmp_path):
    root = tree(tmp_path)
    s = Scanner(YaraEngine(community=False))
    s.exclude = ["*.iso"]
    assert list(s.iter_paths(root / "disk.iso")) == []
    assert s.excluded == [str(root / "disk.iso")]


def test_cli_counts_what_was_left_out(tmp_path, capsys):
    root = tree(tmp_path)
    assert main(["--no-community", "--no-color", "-q", "--exclude", "node_modules", "--exclude", "*.iso",
                 "--exclude", "*/build/*", str(root)]) == 0
    out = capsys.readouterr().out
    assert "3 left out by --exclude" in out and "Left out by --exclude (3" in out
    main(["--no-community", "--json", "--exclude", "*.iso", str(root)])
    doc = json.loads(capsys.readouterr().out)
    assert doc["summary"]["excluded"] == 1 and doc["excluded"][0].endswith("disk.iso")
