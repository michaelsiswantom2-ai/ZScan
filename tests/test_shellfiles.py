"""Windows shell files that reach out to another computer (.url, .scf, .library-ms). Harmless samples:
the servers are reserved example names and nothing is opened."""
import pytest

from zscan import shellfiles
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False))


def scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def shell(rep):
    return [(f.title, f.severity) for f in rep.findings if f.source == "shellfile"]


@pytest.mark.parametrize("loc,host", [
    (r"\\files.example.net\share\a.exe", "files.example.net"),
    (r"\\files.example.net@SSL@443\DavWWWRoot\a.exe", "files.example.net"),
    ("file://files.example.net/share/a.exe", "files.example.net"),
    ("file:////files.example.net/share/a.exe", "files.example.net"),
    (r"file:\\files.example.net\share\a.exe", "files.example.net"),
    ("file:///C:/Windows/notepad.exe", ""),
    ("file:///home/me/a.txt", ""),
    ("file://localhost/C:/a.exe", ""),
    (r"C:\Windows\System32\shell32.dll", ""),
    (r"\\?\C:\a.exe", ""),
    (r"\\.\pipe\x", ""),
    ("https://example.com/", ""),
])
def test_remote_host(loc, host):
    assert shellfiles.remote_host(loc) == host


def test_url_to_program_on_share_is_high(scanner, tmp_path):
    data = b"[InternetShortcut]\r\nURL=file://files.example.net/share/Invoice.exe\r\nIconIndex=3\r\n"
    rep = scan(scanner, tmp_path, "Invoice.url", data)
    assert shell(rep) == [("Internet shortcut opens a program from another computer", 4)]
    assert rep.verdict != "clean"


def test_url_with_search_ms_is_high(scanner, tmp_path):
    data = b"[InternetShortcut]\nURL=search-ms:query=invoice&crumb=location:\\\\files.example.net@80\\docs\n"
    assert shell(scan(scanner, tmp_path, "docs.url", data)) == [
        ("Internet shortcut starts a Windows handler instead of a web page", 4)]


def test_remote_icon_is_med(scanner, tmp_path):
    data = (b"[InternetShortcut]\nURL=https://example.com/\nIconFile=\\\\files.example.net\\icons\\a.ico\n"
            b"IconIndex=1\n")
    [(title, sev)] = shell(scan(scanner, tmp_path, "site.url", data))
    assert sev == 3 and "icon from another computer" in title


def test_scf_with_remote_icon(scanner, tmp_path):
    data = b"[Shell]\r\nCommand=2\r\nIconFile=\\\\192.0.2.10\\share\\x.ico\r\n[Taskbar]\r\nCommand=ToggleDesktop\r\n"
    [(title, sev)] = shell(scan(scanner, tmp_path, "@readme.scf", data))
    assert sev == 3 and title.startswith("Explorer command file")


def test_desktop_ini_utf16(scanner, tmp_path):
    text = "[.ShellClassInfo]\r\nIconResource=\\\\files.example.net\\x\\y.ico,0\r\n"
    rep = scan(scanner, tmp_path, "desktop.ini", b"\xff\xfe" + text.encode("utf-16-le"))
    assert [s for _, s in shell(rep)] == [3]


LIBRARY = """<?xml version="1.0" encoding="UTF-8"?>
<libraryDescription xmlns="http://schemas.microsoft.com/windows/2009/library">
<name>@windows.storage.dll,-34582</name><version>6</version>
<searchConnectorDescriptionList><searchConnectorDescription><isDefaultSaveLocation>true</isDefaultSaveLocation>
<simpleLocation><url>%s</url></simpleLocation></searchConnectorDescription></searchConnectorDescriptionList>
</libraryDescription>"""


def test_library_on_webdav_is_high(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "Documents.library-ms", (LIBRARY % "https://files.example.net@443/dav").encode())
    assert shell(rep) == [("Windows library file (.library-ms) shows a folder from another computer", 4)]


@pytest.mark.parametrize("place", [
    "<url>\n<!-- https://www.example.com/ -->\\\\files.example.net\\docs</url>",
    "<x:url a='b'><![CDATA[\\\\files.example.net]]>&#92;docs</x:url >", "\\\\files.example.net\\docs"])
def test_library_written_in_other_ways(scanner, tmp_path, place):
    data = (LIBRARY % "").replace("<url></url>", place)
    assert place in data
    assert [s for _, s in shell(scan(scanner, tmp_path, "a.library-ms", data.encode()))] == [4]


def test_library_with_a_remote_icon(scanner, tmp_path):
    data = (LIBRARY % "").replace("<version>", "<iconReference>\n \\\\files.example.net\\a.ico </iconReference><version>")
    [(title, sev)] = shell(scan(scanner, tmp_path, "a.library-ms", data.encode()))
    assert sev == 3 and title.endswith("loads its icon from another computer")


def test_search_connector_on_share_is_high(scanner, tmp_path):
    data = ('<?xml version="1.0" encoding="UTF-8"?><searchConnectorDescription xmlns="x">'
            '<simpleLocation><url>\\\\files.example.net\\docs</url></simpleLocation></searchConnectorDescription>')
    [(title, sev)] = shell(scan(scanner, tmp_path, "docs.searchConnector-ms", data.encode()))
    assert sev == 4 and title.startswith("Search connector file")


@pytest.mark.parametrize("name,data", [
    ("site.url", b"[InternetShortcut]\r\nURL=https://www.example.com/\r\nIconFile=C:\\Windows\\a.ico\r\n"),
    ("local.url", b"[InternetShortcut]\nURL=file:///C:/Users/me/Documents/report.pdf\n"),
    ("desktop.ini", b"[.ShellClassInfo]\r\nIconResource=C:\\Windows\\System32\\imageres.dll,-3\r\n"),
    ("Music.library-ms", (LIBRARY % "knownfolder:{4BD8D571-6D19-48D3-BE97-422220080E43}").encode()),
    ("notes.ini", b"[server]\nurl=\\\\files.example.net\\share\n"),
])
def test_ordinary_files_stay_quiet(scanner, tmp_path, name, data):
    assert shell(scan(scanner, tmp_path, name, data)) == []


def test_inside_a_zip(scanner, tmp_path):
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Invoice.url", "[InternetShortcut]\nURL=file://files.example.net/s/Invoice.js\n")
    rep = scan(scanner, tmp_path, "mail.zip", buf.getvalue())
    [child] = rep.children
    assert child.path.endswith("!Invoice.url")
    assert ("Internet shortcut opens a program from another computer", 4) in shell(child)
    assert rep.verdict != "clean"


THEME = """; Copyright example
[Theme]
DisplayName=Autumn
BrandImage=%s

[Control Panel\\Desktop]
Wallpaper=%s
TileWallpaper=0

[VisualStyles]
Path=%%SystemRoot%%\\resources\\themes\\Aero\\Aero.msstyles
ColorStyle=NormalColor
"""


def test_theme_with_remote_wallpaper_is_med(scanner, tmp_path):
    data = (THEME % ("", "\\\\files.example.net\\share\\autumn.jpg")).encode()
    [(title, sev)] = shell(scan(scanner, tmp_path, "Autumn.theme", data))
    assert sev == 3 and title == "Windows theme file loads a file from another computer"


def test_ordinary_theme_is_quiet(scanner, tmp_path):
    data = (THEME % ("", "%SystemRoot%\\web\\wallpaper\\Windows\\img0.jpg")).encode()
    assert shell(scan(scanner, tmp_path, "aero.theme", data)) == []


def test_themepack_is_unpacked(scanner, tmp_path):
    from samples import build_cab
    theme = (THEME % ("\\\\192.0.2.10\\x\\brand.png", "C:\\x.jpg")).encode()
    rep = scan(scanner, tmp_path, "Autumn.themepack", build_cab({"Autumn.theme": theme}))
    assert any(("Windows theme file loads a file from another computer", 3) in shell(c) for c in rep.iter_tree())


def test_clickonce_shortcut_is_med(scanner, tmp_path):
    text = ("https://files.example.net/app/Viewer.application#Viewer.application, Culture=neutral, "
            "PublicKeyToken=0000000000000000, processorArchitecture=msil")
    rep = scan(scanner, tmp_path, "Viewer.appref-ms", b"\xff\xfe" + text.encode("utf-16-le"))
    assert shell(rep) == [("ClickOnce shortcut installs and runs an app from a web server", 3)]


APPLICATION = """<?xml version="1.0" encoding="utf-8"?>
<asmv1:assembly xsi:schemaLocation="urn:schemas-microsoft-com:asm.v1 assembly.adaptive.xsd" manifestVersion="1.0"
  xmlns:asmv1="urn:schemas-microsoft-com:asm.v1" xmlns="urn:schemas-microsoft-com:asm.v2"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <assemblyIdentity name="Viewer.application" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral"
    processorArchitecture="msil" xmlns="urn:schemas-microsoft-com:asm.v1" />
  <deployment install="true" mapFileExtensions="true">
    <deploymentProvider codebase="%s" />
  </deployment>
  <dependency><dependentAssembly dependencyType="install"
    codebase="Application Files\\Viewer_1_0_0_0\\Viewer.exe.manifest" size="1234">
    <assemblyIdentity name="Viewer.exe" version="1.0.0.0" /></dependentAssembly></dependency>
</asmv1:assembly>
"""


def test_clickonce_manifest_from_a_server(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "Viewer.application",
               (APPLICATION % "https://files.example.net/Viewer.application").encode())
    [(title, sev)] = shell(rep)
    assert sev == 3 and title.startswith("ClickOnce deployment manifest")
    assert "not signed" in [f for f in rep.findings if f.source == "shellfile"][0].detail


def test_clickonce_manifest_written_in_another_way(scanner, tmp_path):
    text = APPLICATION.replace('<deploymentProvider codebase="%s" />', "<a:deploymentProvider\n x='>' codebase = '%s'/>")
    assert "a:deploymentProvider" in text
    for comment in ("", "<!-- <deploymentProvider codebase='file:///C:/Apps/Viewer.application'/> -->"):
        data = (comment + text % "https&#58;//files.example.net/Viewer.application").encode()
        assert [s for _, s in shell(scan(scanner, tmp_path, "Viewer.application", data))] == [3]
    data = (text % "").replace("<a:deploymentProvider", "<!-- <deploymentProvider codebase='https://a.example/'/> --><a:b")
    assert shell(scan(scanner, tmp_path, "Viewer.application", data.encode())) == []


def test_clickonce_manifest_on_this_computer_is_quiet(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "Viewer.application", (APPLICATION % "file:///C:/Apps/Viewer.application").encode())
    assert shell(rep) == []
