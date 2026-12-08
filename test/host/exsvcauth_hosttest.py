#!/usr/bin/env python3
"""
exsvcauth_hosttest.py -- hold the ExW2kSvc LSA package-list editing
(modules/exsvcauth/exsvcauth_client.c) to what the install and the uninstall
must do to lsass's list of authentication packages,
    HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa  "Authentication Packages"
(REG_MULTI_SZ), over an in-memory stand-in for that one registry value
(test/host/exsvcauth_hostdriver.c).

What is checked:
  * ExRegisterServiceAuthPackage appends "ExW2kSvc" after the packages already
    listed, keeps every one of them in its order, writes a properly
    double-NUL-terminated REG_MULTI_SZ, creates the value when there is none,
    and does nothing when the package is already listed (in any letter case);
  * ExUnregisterServiceAuthPackage is its exact inverse: it takes out every
    "ExW2kSvc" entry (any letter case), keeps all other packages in their
    order, leaves a list without ExW2kSvc -- or no list at all -- untouched,
    deletes the value when ExW2kSvc was the whole list (the state the
    registration started from), and accepts a stored list however it was
    terminated;
  * register then unregister gives back the original bytes exactly, for the
    lists real Windows 2000 machines carry;
  * errors are reported, not hidden, and leave the list as it was: a key that
    cannot be opened, a write that fails, a list too large to parse safely;
  * only that key and that value are ever opened, and every opened key is
    closed again.

Usage:  python3 test/host/exsvcauth_hosttest.py      (exit status 0 = all pass)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import (ROOT, LineDriver, build_driver, check, report,  # noqa: E402
                             temporary_path)

DRIVER = temporary_path("exsvcauth_hostdriver")
MODULE_DIR = os.path.join(ROOT, "modules", "exsvcauth")
REG_SZ, REG_MULTI_SZ = 1, 7
ERROR_ACCESS_DENIED, ERROR_MORE_DATA = 5, 234


def build():
    """The driver plus the unchanged client source, 32-bit, under ASan/UBSan.
    -fshort-wchar makes L"..." literals UTF-16, as they are on Windows."""
    build_driver(DRIVER,
                 [os.path.join(ROOT, "test", "host", "exsvcauth_hostdriver.c"),
                  os.path.join(MODULE_DIR, "exsvcauth_client.c")],
                 include_dirs=[MODULE_DIR], target_32bit=True,
                 warning_flags=("-Wall", "-Werror", "-Wno-unused-function"),
                 extra_flags=["-fshort-wchar"])


def multi_sz(names, terminators=2):
    """Encode a list of names as REG_MULTI_SZ bytes: each name NUL-terminated,
    then one more NUL (terminators=2, the proper form) -- or fewer/more NULs at
    the end to imitate lists other tools wrote."""
    data = b"".join(name.encode("utf-16-le") + b"\0\0" for name in names)
    if names:
        data = data[:-2]                     # drop the last name's own NUL ...
    return data + b"\0\0" * terminators      # ... and end with the requested count


def decode(reply):
    """Parse '<rc> absent' / '<rc> <type>:<hex>' into (rc, type, names, raw)."""
    rc_text, _, state = reply.partition(" ")
    rc = int(rc_text)
    if state == "absent":
        return rc, None, None, None
    type_text, _, hex_data = state.partition(":")
    raw = b"" if hex_data == "-" else bytes.fromhex(hex_data)
    # Split on UTF-16 NUL code units (even offsets only: a byte pair 00 00
    # straddling two characters is not a terminator).
    names, current = [], b""
    for i in range(0, len(raw) - 1, 2):
        unit = raw[i:i + 2]
        if unit == b"\0\0":
            if current:
                names.append(current.decode("utf-16-le"))
            current = b""
        else:
            current += unit
    return rc, int(type_text), names, raw


def set_value(driver, names=None, raw=None, value_type=REG_MULTI_SZ):
    data = raw if raw is not None else multi_sz(names)
    reply = driver.call("set", str(value_type), data if data else b"")
    assert reply == "ok", reply


def main():
    build()
    driver = LineDriver(DRIVER)

    # ---- the lists real Windows 2000 machines carry ----
    real_lists = [
        ["msv1_0"],                                        # a stock workstation
        ["msv1_0", "relog_ap"],                            # with a third-party package
        ["kerberos", "msv1_0"],                            # an unusual order, kept as is
    ]
    for listed in real_lists:
        set_value(driver, listed)
        rc, value_type, names, raw = decode(driver.call("register"))
        check(rc == 0, "register succeeds", listed)
        check(value_type == REG_MULTI_SZ, "register writes REG_MULTI_SZ", listed)
        check(names == listed + ["ExW2kSvc"], "register appends after the existing packages", (listed, names))
        check(raw == multi_sz(listed + ["ExW2kSvc"]), "register writes a double-NUL-terminated list", raw.hex())

        rc, value_type, names, raw = decode(driver.call("register"))
        check(rc == 0 and names == listed + ["ExW2kSvc"], "register twice lists the package once", names)

        rc, value_type, names, raw = decode(driver.call("unregister"))
        check(rc == 0, "unregister succeeds", listed)
        check(raw == multi_sz(listed), "unregister gives back the original bytes exactly", (listed, raw))

        rc, value_type, names, raw = decode(driver.call("unregister"))
        check(rc == 0 and raw == multi_sz(listed), "unregister of a list without the package changes nothing", raw)

    # ---- the package anywhere in the list, in any letter case, more than once ----
    for listed, expected in [
        (["EXW2KSVC", "msv1_0"], ["msv1_0"]),
        (["msv1_0", "exw2ksvc", "relog_ap"], ["msv1_0", "relog_ap"]),
        (["ExW2kSvc", "msv1_0", "ExW2kSvc"], ["msv1_0"]),
        (["msv1_0", "ExW2kSvcX", "XExW2kSvc"], ["msv1_0", "ExW2kSvcX", "XExW2kSvc"]),   # only exact names
    ]:
        set_value(driver, listed)
        rc, value_type, names, raw = decode(driver.call("unregister"))
        check(rc == 0 and names == expected and raw == multi_sz(expected),
              "unregister takes out exactly the ExW2kSvc entries", (listed, names))

    set_value(driver, ["msv1_0", "EXW2KSVC"])
    rc, value_type, names, raw = decode(driver.call("register"))
    check(rc == 0 and names == ["msv1_0", "EXW2KSVC"], "register sees the package in any letter case", names)

    # ---- ExW2kSvc was the whole list: the value goes (the registration created it) ----
    driver.call("clear")
    rc, value_type, names, raw = decode(driver.call("register"))
    check(rc == 0 and names == ["ExW2kSvc"], "register creates the value when there is none", names)
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == 0 and value_type is None, "unregister deletes the value it was the whole of", (rc, names))

    # ---- no list at all, an empty list, a value of another type ----
    driver.call("clear")
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == 0 and value_type is None, "unregister with no list succeeds and creates nothing", rc)
    set_value(driver, raw=b"\0\0")
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == 0 and raw == b"\0\0", "unregister leaves an empty list untouched", raw)
    set_value(driver, raw="ExW2kSvc".encode("utf-16-le") + b"\0\0", value_type=REG_SZ)
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == 0 and value_type == REG_SZ, "unregister leaves a value that is not a list alone", value_type)

    # ---- lists other tools terminated differently ----
    for terminators, label in [(1, "single NUL"), (0, "no NUL at all"), (3, "extra NULs")]:
        set_value(driver, raw=multi_sz(["msv1_0", "ExW2kSvc"], terminators))
        rc, value_type, names, raw = decode(driver.call("unregister"))
        check(rc == 0 and raw == multi_sz(["msv1_0"]), "unregister parses a list ending in " + label, raw.hex())
        set_value(driver, raw=multi_sz(["msv1_0"], terminators))
        rc, value_type, names, raw = decode(driver.call("register"))
        check(rc == 0 and names == ["msv1_0", "ExW2kSvc"] and raw == multi_sz(["msv1_0", "ExW2kSvc"]),
              "register parses a list ending in " + label, raw.hex())

    # ---- errors are reported and change nothing ----
    set_value(driver, ["msv1_0", "ExW2kSvc"])
    driver.call("failopen", str(ERROR_ACCESS_DENIED))
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == ERROR_ACCESS_DENIED and names == ["msv1_0", "ExW2kSvc"],
          "unregister reports a key it cannot open", rc)
    rc, value_type, names, raw = decode(driver.call("register"))
    check(rc == ERROR_ACCESS_DENIED, "register reports a key it cannot open", rc)
    driver.call("failopen", "0")

    driver.call("failset", str(ERROR_ACCESS_DENIED))
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == ERROR_ACCESS_DENIED and names == ["msv1_0", "ExW2kSvc"],
          "unregister reports a write that fails, list unchanged", (rc, names))
    set_value(driver, ["ExW2kSvc"])
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == ERROR_ACCESS_DENIED and names == ["ExW2kSvc"],
          "unregister reports a delete that fails, value kept", (rc, names))
    set_value(driver, ["msv1_0"])
    rc, value_type, names, raw = decode(driver.call("register"))
    check(rc == ERROR_ACCESS_DENIED and names == ["msv1_0"], "register reports a write that fails", (rc, names))
    driver.call("failset", "0")

    # A list larger than the fixed parse buffer is refused, never truncated.
    huge = ["package%03d" % i for i in range(60)] + ["ExW2kSvc"]
    set_value(driver, huge)
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == ERROR_MORE_DATA and names == huge, "unregister refuses a list too large to parse", rc)
    rc, value_type, names, raw = decode(driver.call("register"))
    check(rc == ERROR_MORE_DATA and names == huge, "register refuses a list too large to parse", rc)

    # The largest list that fits is still handled whole.
    fitting = ["pk%02d" % i for i in range(80)]           # 80 * 5 WCHARs + terminator < 510
    set_value(driver, fitting + ["ExW2kSvc"])
    rc, value_type, names, raw = decode(driver.call("unregister"))
    check(rc == 0 and names == fitting, "unregister handles a long list that fits", len(names or []))

    return report()


if __name__ == "__main__":
    sys.exit(main())
