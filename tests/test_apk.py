"""Android apps: the abilities an APK's binary manifest asks for, and tricks that break analysis
tools. Every sample is a harmless app skeleton built here (a manifest and a stub classes.dex)."""
import random

import pytest

from zscan import apk
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from odd_zips import ENCRYPTED, WRONG, flag
from samples import bound, build_apk, build_axml, make_zip, manifest

ACCESSIBILITY = bound("service", "BIND_ACCESSIBILITY_SERVICE", "android.accessibilityservice.AccessibilityService")
DEVICE_ADMIN = bound("receiver", "BIND_DEVICE_ADMIN", "android.app.action.DEVICE_ADMIN_ENABLED")
KEYBOARD = bound("service", "BIND_INPUT_METHOD", "android.view.InputMethod")
SMS_FIRST = ("receiver", {"name": ".Sms"}, [("intent-filter", {"priority": 999}, [
    ("action", {"name": "android.provider.Telephony.SMS_RECEIVED"}, [])])])


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def titles(found):
    return {f.title: f.severity for f in found}


def check(m, **kw):
    found, notes = apk.check(build_apk(build_axml(m, **kw)))
    assert notes == []
    return titles(found)


def test_banking_trojan_shape(scanner, tmp_path):
    m = manifest("com.example.reader.update", ["RECEIVE_SMS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"],
                 [ACCESSIBILITY, DEVICE_ADMIN], launcher=False)
    assert check(m)["Hides its icon and has the abilities Android banking trojans use"] == 4
    p = tmp_path / "app.apk"
    p.write_bytes(build_apk(build_axml(m)))
    assert scanner.scan_file(p).verdict == "suspicious"       # a manifest alone is never a malware verdict


def test_trojan_abilities_with_an_icon_are_med():
    m = manifest("com.example.tools", ["READ_SMS", "SYSTEM_ALERT_WINDOW"], [ACCESSIBILITY])
    assert check(m) == {"Android app com.example.tools": 1, "Has the abilities Android banking trojans use": 3}


def test_password_manager_shape_stays_low():
    # Autofill through accessibility plus an overlay: normal for password managers.
    m = manifest("com.example.vault", ["SYSTEM_ALERT_WINDOW", "CAMERA"], [ACCESSIBILITY])
    assert check(m) == {"Android app com.example.vault": 1, "Asks for powerful control of the phone": 2}


def test_ordinary_app_is_only_described():
    found, _ = apk.check(build_apk(build_axml(manifest("com.example.notes", ["INTERNET", "RECEIVE_BOOT_COMPLETED"]))))
    assert [(f.severity, f.title, f.detail) for f in found] == [
        (1, "Android app com.example.notes", "asks for no sensitive abilities")]


def test_split_apk_has_no_icon_of_its_own():
    split = ("manifest", {"package": "com.example.x", "split": "config.arm64_v8a"}, [("application", {}, [])])
    assert check(split) == {"Android app com.example.x (split config.arm64_v8a)": 1}


def test_hidden_icon_with_device_admin():
    m = manifest("com.example.sys", ["RECORD_AUDIO"], [DEVICE_ADMIN], launcher=False)
    assert check(m)["Hides its icon while asking for powerful abilities"] == 3


def test_keyboard_without_icon_is_not_spyware():
    # Keyboards often have no icon of their own, and want the microphone and contacts.
    m = manifest("com.example.keyboard", ["RECORD_AUDIO", "READ_CONTACTS"], [KEYBOARD], launcher=False)
    assert check(m) == {"Android app com.example.keyboard": 1, "Asks for powerful control of the phone": 2}


def test_text_messages_first():
    m = manifest("com.example.sms", ["RECEIVE_SMS"], [SMS_FIRST])
    assert check(m)["Wants to see text messages before the messaging app does"] == 3


@pytest.mark.parametrize("utf8", [False, True])
@pytest.mark.parametrize("hide_attr_names", [False, True])
def test_string_pools_and_hidden_attribute_names(utf8, hide_attr_names):
    # Android goes by the attributes' resource ids; malware blanks their names to confuse tools.
    m = manifest("com.example.x", ["READ_SMS", "SYSTEM_ALERT_WINDOW"], [ACCESSIBILITY], launcher=False)
    root, odd = apk.parse_axml(build_axml(m, utf8=utf8, hide_attr_names=hide_attr_names))
    assert odd == []
    app = apk.read_app(root)
    assert app.package == "com.example.x"
    assert app.abilities == {"accessibility", "sms_read", "overlay", "hidden"}


def test_manifest_with_an_unknown_compression_method():
    # SoumniBot (2024): Android reads it as stored, zipfile refuses it.
    m = manifest("com.example.x", ["READ_SMS", "SYSTEM_ALERT_WINDOW"], [ACCESSIBILITY])
    found, _ = apk.check(build_apk(build_axml(m), manifest_method=0x63))
    t = titles(found)
    assert t["App manifest built to break analysis tools"] == 3
    assert t["Has the abilities Android banking trojans use"] == 3       # still read


def test_manifest_with_a_wrong_header():
    found, _ = apk.check(build_apk(build_axml(manifest("com.example.x"), header_type=0)))
    assert "unusual file header" in {f.title: f.detail for f in found}["App manifest built to break analysis tools"]


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_two_entries_with_the_same_name():
    data = build_apk(build_axml(manifest("com.example.x")), files={"classes.dex": b"dex\n035\0second"})
    assert titles(apk.check(data)[0])["Two zip entries with the same name"] == 3


def test_packer_and_carried_code():
    m = manifest("com.example.x", ["REQUEST_INSTALL_PACKAGES"])
    data = build_apk(build_axml(m), files={"lib/arm64-v8a/libjiagu_a64.so": b"\x7fELF", "assets/core.apk": b"PK"})
    found = {f.title: f for f in apk.check(data)[0]}
    assert found["App protected by a packer that hides its code"].severity == 2
    assert found["App protected by a packer that hides its code"].group == "packing"
    assert found["Carries other Android code inside and may install apps"].severity == 3


def test_carried_app_is_checked_too(scanner, tmp_path):
    inner = build_apk(build_axml(manifest("com.example.payload", ["READ_SMS", "SYSTEM_ALERT_WINDOW"],
                                          [ACCESSIBILITY], launcher=False)))
    p = tmp_path / "dropper.apk"
    p.write_bytes(build_apk(build_axml(manifest("com.example.dropper", ["REQUEST_INSTALL_PACKAGES"])),
                            files={"assets/payload.apk": inner}))
    rep = scanner.scan_file(p)
    assert rep.verdict == "suspicious"
    child = {c.path.rsplit("!", 1)[-1]: c for c in rep.children}["assets/payload.apk"]
    assert "Hides its icon and has the abilities Android banking trojans use" in titles(child.findings)


def test_a_zip_python_will_not_open():
    """zipfile refuses a whole zip when one entry asks for a newer zip version; Android does not care."""
    data = bytearray(build_apk(build_axml(manifest("com.example.x"))))
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 6:cd + 8] = (64).to_bytes(2, "little")      # version needed to extract: 6.4
    assert "Android app com.example.x" in titles(apk.check(bytes(data))[0])
    assert apk.check(b"PK\x03\x04 not an archive") == ([], [])


@pytest.mark.parametrize("where", ["both", "central"])
def test_a_manifest_marked_as_password_protected(where):
    """Android ignores the mark; tools ask for a password."""
    app = flag(ENCRYPTED, where)(build_apk(build_axml(manifest("com.example.x"))))
    found, notes = apk.check(app)
    assert "Android app com.example.x" in titles(found) and notes == []
    assert ("App manifest built to break analysis tools" in titles(found)) == (where == "both")


@pytest.mark.parametrize("name", ["checksum", "size-small", "size-big", "packed-small"])
def test_a_manifest_with_a_wrong_size_or_checksum(name):
    """Android reads it all the same; many tools stop."""
    found, _ = apk.check(WRONG[name](build_apk(build_axml(manifest("com.example.x")))))
    assert "Android app com.example.x" in titles(found)
    assert "App manifest built to break analysis tools" in titles(found)


def test_other_zips_are_not_apps():
    assert apk.check(make_zip({"word/document.xml": b"<w/>", "[Content_Types].xml": b"<Types/>"})) == ([], [])
    # An Android project's sources: a text manifest, not an app.
    project = make_zip({"AndroidManifest.xml": b'<?xml version="1.0"?><manifest package="x"/>',
                        "resources.arsc": b"\0" * 8})
    assert apk.check(project) == ([], [])


@pytest.mark.parametrize("utf8", [False, True])
def test_broken_manifests_never_crash(utf8):
    good = build_axml(manifest("com.example.x", ["READ_SMS"], [ACCESSIBILITY, SMS_FIRST]), utf8=utf8)
    rnd = random.Random(7)
    for i in range(1500):
        data = bytearray(good)
        for _ in range(rnd.randint(1, 12)):
            data[rnd.randrange(len(data))] = rnd.randrange(256)
        cut = bytes(data[:rnd.randint(0, len(data))]) if i % 3 == 0 else bytes(data)
        root, odd = apk.parse_axml(cut)
        apk.app_findings(apk.read_app(root))
    # Not even a manifest: still described as an app, with the gap said out loud.
    found, notes = apk.check(build_apk(b"\x03\x00\x08\x00garbage"))
    assert "Android app" in titles(found) and notes == ["the app's manifest could not be read"]
