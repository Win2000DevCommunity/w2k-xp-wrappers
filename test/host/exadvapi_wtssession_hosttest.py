#!/usr/bin/env python3
"""
exadvapi_wtssession_hosttest.py -- hold ExAdvapi's Terminal Services session
functions (modules/exadvapi/exadvapi_wtssession.c) to Windows XP's answers.

On a machine without a terminal server (Windows 2000 Professional) the
module answers WTSEnumerateSessionsW / A and WTSQuerySessionInformationW / A
for the console session as Windows XP's wtsapi32.dll 5.1.2600.5512 and its
terminal server answer (read with symbols; measured on XP SP3 with
test/wtssessiontest.c). The module is built for the host (32-bit, with
AddressSanitizer and UndefinedBehaviorSanitizer) under a driver that plays
Windows (test/host/exadvapi_wtssession_hostdriver.c), and a model of XP's
answers below is compared with every reply:

  * the enumeration: Reserved and Version refused (ERROR_INVALID_PARAMETER),
    a missing output refused (ERROR_INVALID_USER_BUFFER) with the outputs
    present zeroed; otherwise one LMEM_ZEROINIT block holding the console's
    entry (session 0, "Console", the recorded state) and the name it points
    at, the W form leaving the last error 0 and the A form untouched;
  * every class 0..20 for sessions 0, 1, 77 and WTS_CURRENT_SESSION, with the
    caller in session 0 or 2, the record absent (the logon prompt), a user
    logged on, or the logon prompt after a logoff: the bytes, the byte count,
    the last error (untouched where XP leaves it alone), one LMEM_ZEROINIT
    allocation per answer;
  * the A form's strings in a single-byte and in a double-byte ANSI code page
    (a user named in Japanese arrives whole, its byte count with the NUL);
  * a call about another server, or on a machine running a terminal server,
    goes to Windows 2000's own function (the alias), and to no answer of the
    module's -- refused, not answered, when the alias cannot be reached;
  * out of memory: FALSE with ERROR_NOT_ENOUGH_MEMORY, nothing leaked; no
    answer ever leaves a block allocated once freed as WTSFreeMemory frees it.

Usage:  python3 test/host/exadvapi_wtssession_hosttest.py   (exit status 0 = all pass)
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, HERE, LineDriver, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exadvapi_wtssession_hostdriver")

MARKER_ERROR = 0x0BADF00D
NATIVE_ERROR = 0x4E41
ERROR_SUCCESS = 0
ERROR_NOT_ENOUGH_MEMORY = 8
ERROR_INVALID_PARAMETER = 87
ERROR_INVALID_USER_BUFFER = 1784
ERROR_CTX_WINSTATION_NOT_FOUND = 7022
VER_SUITE_TERMINAL = 0x10
WTS_CURRENT_SESSION = 0xFFFFFFFF
WTS_ACTIVE, WTS_CONNECTED = 0, 1
LMEM_ZEROINIT = 0x40

# WTS_INFO_CLASS
(INITIAL_PROGRAM, APPLICATION_NAME, WORKING_DIRECTORY, OEM_ID, SESSION_ID, USER_NAME, WINSTATION_NAME,
 DOMAIN_NAME, CONNECT_STATE, CLIENT_BUILD_NUMBER, CLIENT_NAME, CLIENT_DIRECTORY, CLIENT_PRODUCT_ID,
 CLIENT_HARDWARE_ID, CLIENT_ADDRESS, CLIENT_DISPLAY, CLIENT_PROTOCOL_TYPE) = range(17)
XP_CLASS_COUNT = 17
TEXT_CLASSES = {INITIAL_PROGRAM, APPLICATION_NAME, WORKING_DIRECTORY, OEM_ID, USER_NAME, WINSTATION_NAME,
                DOMAIN_NAME, CLIENT_NAME, CLIENT_DIRECTORY}

# The records the console session may have.
RECORDS = {
    "none": None,                                                   # nobody logged on since the start
    "active": (WTS_ACTIVE, "Administrator", "W2KDEV"),
    "accented": (WTS_ACTIVE, "Jürgen", "BUERO"),               # a German user
    "japanese": (WTS_ACTIVE, "管理者", "ドメイン"),
    "loggedoff": (WTS_CONNECTED, "", ""),                           # the logon prompt after a logoff
}


def wide_hex(text):
    return text.encode("utf-16-le").hex() if text else "-"


def record_token(record):
    if record is None:
        return "none"
    state, user, domain = record
    return "%x:%s:%s" % (state, wide_hex(user), wide_hex(domain))


def ansi(text, double_byte):
    """The synthetic ANSI code page of the driver (and its NUL)."""
    out = bytearray()
    for character in text:
        code = ord(character)
        if not double_byte:
            out.append(code if code < 0x100 else ord("?"))
        elif code < 0x80:
            out.append(code)
        else:
            out += bytes([0x81, code & 0xFF])
    return bytes(out) + b"\0"


def parse(reply):
    fields = {}
    for part in reply.split():
        key, _, value = part.partition("=")
        fields[key] = value
    return fields


# ---------------------------------------------------------------------------
# Windows XP's answers (the model)
# ---------------------------------------------------------------------------
def console_state(record):
    return WTS_CONNECTED if record is None else record[0]


def console_names(record):
    if record is None or record[0] != WTS_ACTIVE:
        return "", ""
    return record[1], record[2]


def xp_query_wide(session_as_named, caller_session, info_class, record):
    """(ok, data or None, error) of XP's WTSQuerySessionInformationW for the
    console session of a machine whose only session is 0; error None = the
    last error untouched."""
    session = caller_session if session_as_named == WTS_CURRENT_SESSION else session_as_named
    if info_class == SESSION_ID:
        return True, struct.pack("<I", session), None
    if info_class >= XP_CLASS_COUNT:
        return False, None, None
    if session != 0:
        return False, None, ERROR_CTX_WINSTATION_NOT_FOUND
    user, domain = console_names(record)
    text = None
    if info_class in (INITIAL_PROGRAM, APPLICATION_NAME):
        if session_as_named == 0:
            return False, None, None
        text = ""
    elif info_class in (WORKING_DIRECTORY, OEM_ID, CLIENT_NAME, CLIENT_DIRECTORY):
        text = ""
    elif info_class == USER_NAME:
        text = user
    elif info_class == DOMAIN_NAME:
        text = domain
    elif info_class == WINSTATION_NAME:
        text = "Console"
    if text is not None:
        return True, text.encode("utf-16-le") + b"\0\0", None
    if info_class == CONNECT_STATE:
        return True, struct.pack("<I", console_state(record)), None
    if info_class in (CLIENT_BUILD_NUMBER, CLIENT_HARDWARE_ID):
        return True, struct.pack("<I", 0), None
    if info_class in (CLIENT_PRODUCT_ID, CLIENT_PROTOCOL_TYPE):
        return True, struct.pack("<H", 0), None
    if info_class == CLIENT_ADDRESS:
        return True, b"\0" * 24, None
    if info_class == CLIENT_DISPLAY:
        return True, struct.pack("<III", 640, 480, 2), None
    raise AssertionError(info_class)


def xp_query_ansi(session_as_named, caller_session, info_class, record, double_byte):
    ok, data, error = xp_query_wide(session_as_named, caller_session, info_class, record)
    if ok and info_class in TEXT_CLASSES:
        data = ansi(data[:-2].decode("utf-16-le"), double_byte)
    return ok, data, error


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------
def query(driver, form, server, session, info_class, buffer="ok", count="ok", suite=0, caller=0, record=None,
          codepage="sbcs", options="-"):
    return parse(driver.call("query", form, "%x" % server, "%x" % session, "%x" % info_class, buffer, count,
                             "%x" % suite, "%x" % caller, record_token(record), codepage, options))


def enumerate_sessions(driver, form, server=0, reserved=0, version=1, sessions="ok", count="ok", suite=0,
                       record=None, options="-"):
    return parse(driver.call("enum", form, "%x" % server, "%x" % reserved, "%x" % version, sessions, count,
                             "%x" % suite, record_token(record), options))


def enumeration_checks(driver):
    for form in ("W", "A"):
        name = "Console".encode("utf-16-le" if form == "W" else "ascii").hex()
        for record_name, record in RECORDS.items():
            reply = enumerate_sessions(driver, form, record=record)
            expected_entry = "0:%s:%x" % (name, console_state(record))
            expected_error = ERROR_SUCCESS if form == "W" else MARKER_ERROR
            entry_bytes = 12 + (16 if form == "W" else 8)
            check(reply["result"] == "1" and reply["count"] == "1" and reply["entries"] == expected_entry and
                  int(reply["error"], 16) == expected_error and reply["allocations"] == "40:%d" % entry_bytes and
                  reply["live"] == "0" and reply["native"] == "0",
                  "enumerate %s, record %s: the console, \"Console\", state %d, one LMEM_ZEROINIT block of %d bytes, "
                  "the last error %s" % (form, record_name, console_state(record), entry_bytes,
                                         "0" if form == "W" else "untouched"), str(reply))
        # Windows XP's refusals: the outputs present zeroed.
        for reserved, version in ((1, 1), (0, 0), (0, 2), (0xFFFFFFFF, 1)):
            reply = enumerate_sessions(driver, form, reserved=reserved, version=version)
            check(reply["result"] == "0" and int(reply["error"], 16) == ERROR_INVALID_PARAMETER and
                  reply["count"] == "0" and reply["sessions"] == "null" and reply["allocations"] == "-",
                  "enumerate %s, Reserved %#x Version %#x: ERROR_INVALID_PARAMETER, outputs zeroed" % (
                      form, reserved, version), str(reply))
        reply = enumerate_sessions(driver, form, sessions="null")
        check(reply["result"] == "0" and int(reply["error"], 16) == ERROR_INVALID_USER_BUFFER and reply["count"] == "0",
              "enumerate %s without the session pointer: ERROR_INVALID_USER_BUFFER, the count zeroed" % form, str(reply))
        reply = enumerate_sessions(driver, form, count="null")
        check(reply["result"] == "0" and int(reply["error"], 16) == ERROR_INVALID_USER_BUFFER and
              reply["sessions"] == "null",
              "enumerate %s without the count: ERROR_INVALID_USER_BUFFER, the session pointer zeroed" % form, str(reply))
        reply = enumerate_sessions(driver, form, options="failalloc")
        check(reply["result"] == "0" and int(reply["error"], 16) == ERROR_NOT_ENOUGH_MEMORY and reply["count"] == "0"
              and reply["sessions"] == "null" and reply["live"] == "0",
              "enumerate %s out of memory: ERROR_NOT_ENOUGH_MEMORY, outputs zeroed" % form, str(reply))


def query_checks(driver):
    sessions = (0, 1, 77, WTS_CURRENT_SESSION)
    for form in ("W", "A"):
        for record_name, record in RECORDS.items():
            for codepage in (("sbcs", "dbcs") if form == "A" else ("sbcs",)):
                wrong = []
                for caller in (0, 2):
                    for session in sessions:
                        for info_class in range(XP_CLASS_COUNT + 4):
                            if form == "W":
                                ok, data, error = xp_query_wide(session, caller, info_class, record)
                            else:
                                ok, data, error = xp_query_ansi(session, caller, info_class, record,
                                                                codepage == "dbcs")
                            reply = query(driver, form, 0, session, info_class, caller=caller, record=record,
                                          codepage=codepage)
                            expected_error = MARKER_ERROR if error is None else error
                            got_ok = reply["result"] == "1"
                            problem = None
                            if got_ok != ok:
                                problem = "answered %s" % got_ok
                            elif ok and (bytes.fromhex(reply["data"]) if reply["data"] != "-" else b"") != data:
                                problem = "data %s, expected %s" % (reply["data"], data.hex())
                            elif ok and int(reply["bytes"], 16) != len(data):
                                problem = "byte count %s, expected %#x" % (reply["bytes"], len(data))
                            elif not ok and int(reply["error"], 16) != expected_error:
                                problem = "error %s, expected %#x" % (reply["error"], expected_error)
                            elif not ok and (reply["bytes"] != "untouched" or reply["buffer"] != "untouched"):
                                problem = "the outputs written on a refusal"
                            elif reply["live"] != "0" or reply["native"] != "0":
                                problem = "a block leaked or Windows 2000's function called"
                            elif ok and form == "W" and reply["allocations"] != "40:%d" % len(data):
                                problem = "allocations %s" % reply["allocations"]
                            if problem:
                                wrong.append("caller %d session %#x class %d: %s" % (caller, session, info_class,
                                                                                     problem))
                check(not wrong, "query %s, record %s, %s code page: every class 0..20 for sessions 0, 1, 77 and "
                                 "WTS_CURRENT_SESSION, callers in sessions 0 and 2, as Windows XP answers" % (
                                     form, record_name, codepage), "; ".join(wrong[:4]))
        # Windows XP's first refusal: the output pointers.
        for buffer, count in (("null", "ok"), ("ok", "null"), ("null", "null")):
            reply = query(driver, form, 0, 0, USER_NAME, buffer=buffer, count=count, record=RECORDS["active"])
            check(reply["result"] == "0" and int(reply["error"], 16) == ERROR_INVALID_USER_BUFFER and
                  reply["native"] == "0",
                  "query %s, buffer %s, count %s: ERROR_INVALID_USER_BUFFER" % (form, buffer, count), str(reply))
        # Out of memory.
        for info_class in (USER_NAME, CONNECT_STATE, CLIENT_DISPLAY):
            reply = query(driver, form, 0, 0, info_class, record=RECORDS["active"], options="failalloc")
            check(reply["result"] == "0" and int(reply["error"], 16) == ERROR_NOT_ENOUGH_MEMORY and
                  reply["live"] == "0" and reply["bytes"] == "untouched",
                  "query %s class %d out of memory: ERROR_NOT_ENOUGH_MEMORY, nothing written or leaked" % (
                      form, info_class), str(reply))


def japanese_name_checks(driver):
    """The A form sizes the copy by the conversion: a name in a double-byte
    code page arrives whole (Windows XP would cut it at wcslen + 1 bytes)."""
    record = RECORDS["japanese"]
    reply = query(driver, "A", 0, 0, USER_NAME, record=record, codepage="dbcs")
    expected = ansi(record[1], True)
    check(reply["result"] == "1" and bytes.fromhex(reply["data"]) == expected and
          int(reply["bytes"], 16) == len(expected) == 2 * len(record[1]) + 1,
          "a Japanese user name arrives whole in a double-byte code page (%d bytes with the NUL)" % len(expected),
          str(reply))


def pass_through_checks(driver):
    """Another server, or a machine running a terminal server: Windows 2000's
    own function -- never an answer of the module's."""
    cases = (("another server", 0x1234, 0), ("a terminal server", 0, VER_SUITE_TERMINAL),
             ("another server on a terminal server", 0x1234, VER_SUITE_TERMINAL | 0x100))
    for form in ("W", "A"):
        for description, server, suite in cases:
            reply = enumerate_sessions(driver, form, server=server, suite=suite, record=RECORDS["active"])
            check(reply["native"] == "1" and reply["result"] == "0" and int(reply["error"], 16) == NATIVE_ERROR,
                  "enumerate %s, %s: Windows 2000's own function" % (form, description), str(reply))
            reply = query(driver, form, server, 0, USER_NAME, suite=suite, record=RECORDS["active"])
            check(reply["native"] == "1" and reply["result"] == "0" and int(reply["error"], 16) == NATIVE_ERROR,
                  "query %s, %s: Windows 2000's own function" % (form, description), str(reply))
        # The alias missing (a wtsapi32 that forwards without keeping its
        # original), or wtsapi32 not loaded: refused, never a loop back here.
        # The module keeps the routine it found for the life of the process,
        # so each case runs in a process of its own that has found none yet.
        for options in ("noaliases", "nomodule"):
            driver = LineDriver(DRIVER)
            reply = enumerate_sessions(driver, form, server=0x1234, record=RECORDS["active"], options=options)
            check(reply["native"] == "0" and reply["result"] == "0" and
                  int(reply["error"], 16) == ERROR_INVALID_PARAMETER,
                  "enumerate %s, another server, %s: refused (ERROR_INVALID_PARAMETER)" % (form, options), str(reply))
            reply = query(driver, form, 0x1234, 0, USER_NAME, record=RECORDS["active"], options=options)
            check(reply["native"] == "0" and reply["result"] == "0" and
                  int(reply["error"], 16) == ERROR_INVALID_PARAMETER,
                  "query %s, another server, %s: refused (ERROR_INVALID_PARAMETER)" % (form, options), str(reply))
    # Suite bits other than VER_SUITE_TERMINAL do not matter.
    reply = enumerate_sessions(driver, "W", suite=0x100 | 0x200 | 0x4, record=RECORDS["active"])
    check(reply["native"] == "0" and reply["result"] == "1",
          "suite bits other than VER_SUITE_TERMINAL: still answered here", str(reply))


def main():
    shim = os.path.join(HERE, "exadvapi_wtssession_hostshim.h")
    build_driver(DRIVER, [os.path.join(HERE, "exadvapi_wtssession_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exadvapi", "exadvapi_wtssession.c")],
                 target_32bit=True, extra_flags=["-fshort-wchar", "-include", shim])
    driver = LineDriver(DRIVER)
    enumeration_checks(driver)
    query_checks(driver)
    japanese_name_checks(driver)
    pass_through_checks(driver)
    return report()


if __name__ == "__main__":
    sys.exit(main())
