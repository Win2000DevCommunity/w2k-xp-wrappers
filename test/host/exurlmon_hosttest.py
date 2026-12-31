#!/usr/bin/env python3
"""
exurlmon_hosttest.py -- hold ExUrlmon.dll (modules/exurlmon) to Windows XP's
own urlmon.dll, on the build host.

Both DLLs -- the very build/ExUrlmon.dll the installer ships, and Windows XP
SP3's urlmon.dll 6.0.2900.5512 (the user's own file, test lab only, never part
of this repository: EXW_XP_URLMON, default /tmp/claude-0/xpurlmon/urlmon.dll)
-- run in one Unicorn emulator (test/host/pe_emulator.py) over ONE model of
what they read: the registry, the program's file name, the threads'
thread-local slots. Each runs on its own helper library, as on the target:
XP's urlmon.dll on XP's own shlwapi.dll (EXW_XP_SHLWAPI, default
/tmp/claude-0/xpshlwapi/shlwapi.dll -- SHRegGetValueW, PathFindFileNameW,
StrCmpIW and the registry wrappers run as XP's code), ExUrlmon on the shipped
build/ExShlwap.dll. Every scenario runs through both, and every return value
must be the same.

Feature control (CoInternetSetFeatureEnabled, CoInternetIsFeatureEnabled,
CoInternetIsFeatureEnabledForUrl, CoInternetFeatureSettingsChanged):
  * the nineteen features' defaults, in Internet Explorer's own processes
    (iexplore.exe, explorer.exe -- any letter case) and in other programs, as
    the process, the thread, the zone switches and the "other flags" answers;
  * features outside 0..18 (Internet Explorer 7's among them) -> E_FAIL;
  * SET_FEATURE_ON_PROCESS / ON_THREAD / ON_THREAD_<zone>, flags it ignores;
    a thread started afterwards inherits the process settings;
  * the registry: the four FeatureControl keys in their order, the program's
    value before "*", REG_SZ "0"/"1" in the policy keys and REG_DWORD 0/1 in
    the others, every other type, value and length ignored,
    Security_HKLM_only; CoInternetFeatureSettingsChanged reloads -- in
    thousands of random registries and call sequences besides the fixed cases;
  * CoInternetIsFeatureEnabledForUrl over a stand-in security manager: the
    URL action asked for, the flags (PUAF_NOUI), the policy answers, a failing
    manager, no URL, features without a URL action, features switched off.
  * CoInternetIsFeatureZoneElevationEnabled: every policy answer, the question to
    the user (Windows XP's dialog on one side, the message box on the other)
    over the window of the security manager's site -- its window, none, a
    failing one, one that forbids a question --, each answer, missing
    addresses, and what the site is told before and after.
Program names: plain, in folders, with '/' and ':' separators, a trailing
separator, empty.

ExUrlmon alone: the default security manager, made on first need through the
machine's urlmon.dll's CoInternetCreateSecurityManager and reused; the question
in every language, with addresses of any length.

Usage:  python3 test/host/exurlmon_hosttest.py      (exit status 0 = all pass)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, check, report      # noqa: E402
from pe_emulator import PeEmulator                    # noqa: E402

# EXW_EXURLMON may name another build of the module (to see the suite catch a
# deliberately broken one); by default it is the shipped build/ExUrlmon.dll.
EXURLMON = os.environ.get("EXW_EXURLMON", os.path.join(ROOT, "build", "ExUrlmon.dll"))
EXSHLWAP = os.path.join(ROOT, "build", "ExShlwap.dll")
XP_URLMON = os.environ.get("EXW_XP_URLMON", "/tmp/claude-0/xpurlmon/urlmon.dll")
XP_SHLWAPI = os.environ.get("EXW_XP_SHLWAPI", "/tmp/claude-0/xpshlwapi/shlwapi.dll")
XP_SHLWAPI_EXPECTED_SIZE = 474112             # shlwapi.dll 6.0.2900.5512
XP_SHLWAPI_RUNNING_ON_NT_FLAG = 0x77FCD284    # set by XP shlwapi's DllMain from IsOS(OS_NT)

# Windows XP SP3 urlmon.dll 6.0.2900.5512: where its feature-control state and
# helpers are (see modules/exurlmon/exurlmon_feature.c).
XP_EXPECTED_SIZE = 619520
XP_TLS_INDEX_GLOBAL = 0x7E2541C8      # the thread-local slot index urlmon's DllMain allocates
XP_TABLE_INITIALIZER = 0x7E1E6C45     # fills the feature table (names, defaults)
XP_FEATURE_LOADER = 0x7E1E18D0        # the loader; DLL_THREAD_ATTACH calls it with 1
XP_ACTIVATE_CONTEXT = 0x7E1E8D55      # the dialog's visual style,
XP_DIALOG_RESOURCES = 0x7E20E925      # and where its resources are (xpsp2res.dll)
XP_SHLWAPI_DIALOG_BOX = 59            # shlwapi's ordinal for DialogBoxParamW

HKCU, HKLM = 0x80000001, 0x80000002
REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ = 1, 2, 3, 4, 7
ERROR_SUCCESS, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_UNSUPPORTED_TYPE = 0, 2, 234, 1630
S_OK, S_FALSE, E_FAIL, E_INVALIDARG = 0, 1, 0x80004005, 0x80070057

FEATURES = [
    "FEATURE_OBJECT_CACHING", "FEATURE_ZONE_ELEVATION", "FEATURE_MIME_HANDLING", "FEATURE_MIME_SNIFFING",
    "FEATURE_WINDOW_RESTRICTIONS", "FEATURE_WEBOC_POPUPMANAGEMENT", "FEATURE_BEHAVIORS",
    "FEATURE_DISABLE_MK_PROTOCOL", "FEATURE_LOCALMACHINE_LOCKDOWN", "FEATURE_SECURITYBAND",
    "FEATURE_RESTRICT_ACTIVEXINSTALL", "FEATURE_VALIDATE_NAVIGATE_URL", "FEATURE_RESTRICT_FILEDOWNLOAD",
    "FEATURE_ADDON_MANAGEMENT", "FEATURE_PROTOCOL_LOCKDOWN", "FEATURE_HTTP_USERNAME_PASSWORD_DISABLE",
    "FEATURE_SAFE_BINDTOOBJECT", "FEATURE_UNC_SAVEDFILECHECK", "FEATURE_GET_URL_DOM_FILEPATH_UNENCODED",
]
FEATURE_CONTROL_KEYS = [
    (HKLM, r"software\policies\microsoft\internet explorer\main\featurecontrol", "policy"),
    (HKCU, r"software\policies\microsoft\internet explorer\main\featurecontrol", "policy"),
    (HKCU, r"software\microsoft\internet explorer\main\featurecontrol", "settings"),
    (HKLM, r"software\microsoft\internet explorer\main\featurecontrol", "settings"),
]
HKLM_ONLY_KEY = (HKLM, r"software\policies\microsoft\windows\currentversion\internet settings")
URL_ACTIONS = {1: 0x2101, 3: 0x2100, 4: 0x2102, 6: 0x2000}
THREAD_FLAGS = [1]
PROCESS_FLAGS = [2]
ZONE_FLAGS = [8, 0x10, 0x20, 0x40, 0x80]
OTHER_FLAGS = [0, 3, 4, 5, 0x100, 0x18, 0xFFFFFFFF]


def utf16z(text):
    return text.encode("utf-16-le") + b"\0\0"


# ===========================================================================
# The model both DLLs read.
# ===========================================================================
class World:
    def __init__(self):
        self.registry = {}            # (root, lower-case path) -> {lower-case value name: (type, data)}
        self.module_path = r"C:\Program Files\Microsoft Office\Office14\OUTLOOK.EXE"
        self.thread = 1
        self.tls = {}                 # (thread, index) -> value
        self.next_tls_index = 3
        self.handles = {}             # emulated HKEY -> (root, path)
        self.next_handle = 0x00A00000
        self.environment = {"ONE": "1", "ZERO": "0", "LONG": "1111111111"}

    def key_exists(self, root, path):
        path = path.lower()
        return any(r == root and (p == path or p.startswith(path + "\\")) for (r, p) in self.registry)

    def set_value(self, root, path, name, value_type, data):
        self.registry.setdefault((root, path.lower()), {})[name.lower()] = (value_type, data)

    def resolve(self, key, sub):
        if key in (HKCU, HKLM):
            root, path = key, ""
        elif key in self.handles:
            root, path = self.handles[key]
        else:
            return None
        if sub:
            path = (path + "\\" + sub).lstrip("\\") if path else sub
        return root, path.lower()

    def open(self, key, sub):
        target = self.resolve(key, sub)
        if target is None or not self.key_exists(*target):
            return None
        handle = self.next_handle
        self.next_handle += 4
        self.handles[handle] = target
        return handle

    def values(self, handle):
        target = self.handles.get(handle) if handle not in (HKCU, HKLM) else (handle, "")
        if target is None:
            return None
        return self.registry.get(target, {})


def serve_common(em, world, fake_urlmon_names):
    """Serve every import either DLL reaches, from the one World."""
    def wide_at(address):
        return em.read_wide_string(address) if address else ""

    @em.handle("KERNEL32.DLL!TlsAlloc", 0)
    def tls_alloc(em_):
        index = world.next_tls_index
        world.next_tls_index += 1
        return index

    @em.handle("KERNEL32.DLL!TlsFree", 1)
    def tls_free(em_, index):
        return 1

    @em.handle("KERNEL32.DLL!TlsGetValue", 1)
    def tls_get(em_, index):
        return world.tls.get((world.thread, index), 0)

    @em.handle("KERNEL32.DLL!TlsSetValue", 2)
    def tls_set(em_, index, value):
        world.tls[(world.thread, index)] = value
        return 1

    def module_file_name(em_, module, buffer, size):
        path = world.module_path
        if size == 0:
            return 0
        text = path[:size - 1]
        em_.uc.mem_write(buffer, utf16z(text))
        return len(text)

    em.handle("KERNEL32.DLL!GetModuleFileNameW", 3)(module_file_name)

    def compare_no_case(first, second):
        a, b = first.lower(), second.lower()
        return 0 if a == b else (-1 if a < b else 1)

    @em.handle("KERNEL32.DLL!lstrcmpiW", 2)
    def lstrcmpi(em_, first, second):
        return compare_no_case(wide_at(first), wide_at(second)) & 0xFFFFFFFF

    @em.handle("KERNEL32.DLL!GetThreadLocale", 0)
    def get_thread_locale(em_):
        return 0x0409

    @em.handle("KERNEL32.DLL!CompareStringW", 6)
    def compare_string(em_, locale, flags, first, first_length, second, second_length):
        def text_of(address, length):
            text = em_.read_wide_string(address)
            return text if length == 0xFFFFFFFF else text[:length]
        result = compare_no_case(text_of(first, first_length), text_of(second, second_length))
        return 2 + result                    # CSTR_LESS_THAN 1, CSTR_EQUAL 2, CSTR_GREATER_THAN 3

    @em.handle("USER32.DLL!CharNextW", 1)
    def char_next(em_, text):
        return text + 2 if em_.read(text, 2) != b"\0\0" else text

    @em.handle("KERNEL32.DLL!lstrlenW", 1)
    def lstrlen(em_, text):
        return len(wide_at(text))

    def reg_open(em_, key, sub, options, access, result):
        handle = world.open(key, wide_at(sub))
        if handle is None:
            return ERROR_FILE_NOT_FOUND
        em_.write_u32(result, handle)
        return ERROR_SUCCESS

    em.handle("ADVAPI32.DLL!RegOpenKeyExW", 5)(reg_open)

    @em.handle("ADVAPI32.DLL!RegCloseKey", 1)
    def reg_close(em_, key):
        world.handles.pop(key, None)
        return ERROR_SUCCESS

    @em.handle("ADVAPI32.DLL!RegQueryValueExW", 6)
    def reg_query(em_, key, name, reserved, type_pointer, data, size_pointer):
        values = world.values(key)
        if values is None:
            return 6                                       # ERROR_INVALID_HANDLE
        if data and not size_pointer:
            return 87                                      # ERROR_INVALID_PARAMETER
        entry = values.get(wide_at(name).lower())
        if entry is None:
            return ERROR_FILE_NOT_FOUND
        value_type, payload = entry
        if type_pointer:
            em_.write_u32(type_pointer, value_type)
        if size_pointer:
            capacity = em_.read_u32(size_pointer)
            em_.write_u32(size_pointer, len(payload))
            if data:
                if len(payload) > capacity:
                    return ERROR_MORE_DATA
                em_.uc.mem_write(data, payload)
        return ERROR_SUCCESS

    @em.handle("KERNEL32.DLL!ExpandEnvironmentStringsW", 3)
    def expand(em_, source, destination, capacity):
        text = em_.read_wide_string(source)
        for name, value in world.environment.items():
            text = text.replace("%" + name + "%", value)
        encoded = utf16z(text)
        needed = len(encoded) // 2
        if destination and capacity:
            em_.uc.mem_write(destination, encoded[:2 * min(capacity, needed)])
        return needed

    for name in ("InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection",
                 "DeleteCriticalSection"):
        em.handle("KERNEL32.DLL!" + name, 1)(lambda em_, section: 0)

    @em.handle("KERNEL32.DLL!InterlockedCompareExchange", 3)
    def compare_exchange(em_, target, exchange, comparand):
        current = em_.read_u32(target)
        if current == comparand:
            em_.write_u32(target, exchange)
        return current

    fake_urlmon = 0x0B000000

    @em.handle("KERNEL32.DLL!GetModuleHandleW", 1)
    def get_module_handle(em_, name):
        return fake_urlmon if wide_at(name).lower() == "urlmon.dll" else 0

    @em.handle("KERNEL32.DLL!LoadLibraryW", 1)
    def load_library(em_, name):
        return fake_urlmon if wide_at(name).lower() == "urlmon.dll" else 0

    @em.handle("KERNEL32.DLL!GetProcAddress", 2)
    def get_proc_address(em_, module, name):
        text = em_.read_c_string(name).decode()
        return fake_urlmon_names.get(text, 0) if module == fake_urlmon else 0



# ===========================================================================
# The two implementations behind one interface.
# ===========================================================================
class User:
    """Who answers the question, and what was seen of it."""
    def __init__(self):
        self.answer, self.seen = "no", []


class Implementation:
    def __init__(self, em, world, path, label):
        self.em, self.world, self.path, self.label = em, world, path, label
        self.set_ = em.export(path, "CoInternetSetFeatureEnabled")
        self.is_ = em.export(path, "CoInternetIsFeatureEnabled")
        self.is_for_url_ = em.export(path, "CoInternetIsFeatureEnabledForUrl")
        self.changed_ = em.export(path, "CoInternetFeatureSettingsChanged")
        self.elevation_ = em.export(path, "CoInternetIsFeatureZoneElevationEnabled")
        self.user = User()

    def set(self, feature, flags, enable):
        return self.em.call(self.set_, feature, flags, enable)

    def is_enabled(self, feature, flags):
        return self.em.call(self.is_, feature, flags)

    def is_for_url(self, feature, flags, url, manager):
        return self.em.call(self.is_for_url_, feature, flags, url, manager)

    def changed(self):
        return self.em.call(self.changed_)

    def is_elevation_blocked(self, from_url, to_url, manager, flags):
        return self.em.call(self.elevation_, from_url, to_url, manager, flags)


class XpUrlmon(Implementation):
    def __init__(self, em, world):
        em.load(XP_SHLWAPI)
        # XP shlwapi's DllMain records IsOS(OS_NT) here (its functions then take
        # the Windows NT paths); set as DllMain would, rather than running the
        # whole DllMain, which loads shlwapi's resource DLL.
        em.write_u32(XP_SHLWAPI_RUNNING_ON_NT_FLAG, 1)
        em.load(XP_URLMON)
        em.link(XP_URLMON, "shlwapi.dll", XP_SHLWAPI)
        super().__init__(em, world, XP_URLMON, "xp")
        index = world.next_tls_index
        world.next_tls_index += 1
        em.write_u32(XP_TLS_INDEX_GLOBAL, index)
        em.call(XP_TABLE_INITIALIZER)
        self.answer_dialog()

    def answer_dialog(self):
        """Windows XP's dialog, whose result is 0 for "Yes"."""
        em, user = self.em, self.user
        em.intercept(XP_DIALOG_RESOURCES, 0)(lambda em_: 0x0C000000)

        @em.intercept(XP_ACTIVATE_CONTEXT, 1)
        def activate(em_, cookie):
            em_.write_u32(cookie, 0)
            return 1
        base, pe = em.modules[XP_SHLWAPI.lower()]
        dialog_box = next(base + e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.ordinal == XP_SHLWAPI_DIALOG_BOX)

        @em.intercept(dialog_box, 5)
        def dialog(em_, resources, template, owner, procedure, parameters):
            check(template == 0x3714, "Windows XP asks with its dialog 3714h", hex(template))
            user.seen.append((owner, em_.read_wide_string(em_.read_u32(parameters + 12)), em_.read_wide_string(em_.read_u32(parameters + 16))))
            return {"yes": 0, "no": 1, "failed": 0xFFFFFFFF}[user.answer]

    def thread_attach(self):
        self.em.call(XP_FEATURE_LOADER, 1)


class ExUrlmon(Implementation):
    def __init__(self, em, world):
        em.load(EXSHLWAP)
        base = em.load(EXURLMON)
        check(em.link(EXURLMON, "ExShlwap.dll", EXSHLWAP) == 1, "ExUrlmon binds SHRegGetValueW from ExShlwap.dll")
        super().__init__(em, world, EXURLMON, "ex")
        _, pe = em.modules[EXURLMON.lower()]
        self.entry = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        self.base = base
        self.language = 0x0409
        self.answer_message_box()
        check(em.call(self.entry, base, 1, 0) == 1, "ExUrlmon DLL_PROCESS_ATTACH succeeds")

    def answer_message_box(self):
        em, user = self.em, self.user
        em.handle("KERNEL32.DLL!GetUserDefaultUILanguage", 0)(lambda em_: self.language)

        @em.handle("USER32.DLL!MessageBoxW", 4)
        def message_box(em_, owner, text, caption, kind):
            check(kind == 0x134 and em_.read_wide_string(caption) == "Internet Explorer", "a warning with Yes and No, No the default", hex(kind))
            self.text = em_.read_wide_string(text)
            lines = self.text.split("\n")
            user.seen.append((owner, lines[2].split(": ", 1)[1], lines[3].split(": ", 1)[1]))
            return {"yes": 6, "no": 7, "failed": 0}[user.answer]

    def thread_attach(self):
        self.em.call(self.entry, self.base, 2, 0)


class SecurityManager:
    """A stand-in IInternetSecurityManager whose ProcessUrlAction answers from
    a script and records what it was asked."""
    def __init__(self, em):
        self.em = em
        self.calls = []
        self.policy = 0
        self.result = S_OK
        self.site = None                      # or (what GetWindow returns, the window)
        self.site_calls = []
        methods = []
        for index, name in enumerate(["QueryInterface", "AddRef", "Release", "SetSecuritySite",
                                      "GetSecuritySite", "MapUrlToZone", "GetSecurityId",
                                      "ProcessUrlAction"]):
            stub = em._stub_for("FAKESM!%s#%d" % (name, id(self)))
            methods.append(stub)
        em.handle("FAKESM!AddRef#%d" % id(self), 1)(lambda em_, this: 2)
        em.handle("FAKESM!Release#%d" % id(self), 1)(lambda em_, this: 1)

        @em.handle("FAKESM!ProcessUrlAction#%d" % id(self), 9)
        def process_url_action(em_, this, url, action, policy, policy_size, context, context_size,
                               flags, reserved):
            self.calls.append((em_.read_wide_string(url) if url else None, action, policy_size, flags))
            if policy and policy_size >= 4:
                em_.write_u32(policy, self.policy)
            return self.result

        vtable = em.scratch(b"".join(struct.pack("<I", m) for m in methods))
        self.address = em.scratch(struct.pack("<I", vtable))
        self.site_address = self.make_site()

        @em.handle("FAKESM!GetSecuritySite#%d" % id(self), 2)
        def get_security_site(em_, this, site):
            em_.write_u32(site, self.site_address if self.site else 0)
            return S_OK if self.site else E_FAIL

        @em.handle("FAKESM!MapUrlToZone#%d" % id(self), 4)
        def map_url_to_zone(em_, this, url, zone, flags):      # Windows XP shows the zones; not compared
            em_.write_u32(zone, 3)
            return S_OK

    def make_site(self):
        """Its IInternetSecurityMgrSite."""
        em, name = self.em, "FAKESITE!%%s#%d" % id(self)
        vtable = em.scratch(b"".join(struct.pack("<I", em._stub_for(name % method)) for method in
                                     ("QueryInterface", "AddRef", "Release", "GetWindow", "EnableModeless")))

        @em.handle(name % "GetWindow", 2)
        def get_window(em_, this, window):
            self.site_calls.append("window")
            if self.site[1] is not None:
                em_.write_u32(window, self.site[1])
            return self.site[0]

        @em.handle(name % "EnableModeless", 2)
        def enable_modeless(em_, this, enable):
            self.site_calls.append("modeless %d" % enable)
            return S_OK

        @em.handle(name % "Release", 1)
        def release(em_, this):
            self.site_calls.append("release")
            return 1
        return em.scratch(struct.pack("<I", vtable))


def make_worlds():
    world = World()
    em = PeEmulator()
    fake_names = {}
    serve_common(em, world, fake_names)
    return em, world, fake_names


# ===========================================================================
# Scenarios run through both DLLs.
# ===========================================================================
def run_pair(scenario, label):
    """Run `scenario(impl, world, em, manager)` once per DLL, each in a fresh
    emulator, and compare the lists of results it returns."""
    results = {}
    for which in ("xp", "ex"):
        em, world, _ = make_worlds()
        impl = XpUrlmon(em, world) if which == "xp" else ExUrlmon(em, world)
        manager = SecurityManager(em)
        results[which] = scenario(impl, world, em, manager)
    same = results["xp"] == results["ex"]
    if not same:
        for index, (x, e) in enumerate(zip(results["xp"], results["ex"])):
            if x != e:
                check(False, label, "first difference at step %d: xp=%r ex=%r" % (index, x, e))
                return
        check(False, label, "lengths differ: xp=%d ex=%d" % (len(results["xp"]), len(results["ex"])))
        return
    check(True, label)


def every_answer(impl, flags_list=None):
    """Every feature (and some invalid ones) through Is with every flag kind."""
    answers = []
    flags_list = flags_list or (THREAD_FLAGS + PROCESS_FLAGS + ZONE_FLAGS + OTHER_FLAGS)
    for feature in list(range(19)) + [19, 21, 27, 28, 0x7FFFFFFF, 0xFFFFFFFF, 0x80000000]:
        for flags in flags_list:
            answers.append(("is", feature, flags, impl.is_enabled(feature, flags)))
    return answers


def scenario_defaults(program):
    def scenario(impl, world, em, manager):
        world.module_path = program
        return every_answer(impl)
    return scenario


def scenario_set_and_threads(impl, world, em, manager):
    results = []
    world.module_path = r"D:\Apps\OUTLOOK.EXE"
    results += every_answer(impl, THREAD_FLAGS + PROCESS_FLAGS)
    # process settings: change some, read back on this thread and the process
    for feature, enable in [(0, 1), (2, 1), (6, 0), (7, 0), (14, 1), (18, 0), (5, 7), (3, 0xFFFFFFFF)]:
        results.append(("set-process", feature, impl.set(feature, 2, enable)))
    results += every_answer(impl, THREAD_FLAGS + PROCESS_FLAGS)
    # a thread started now inherits the process settings
    world.thread = 2
    impl.thread_attach()
    results += every_answer(impl, THREAD_FLAGS + PROCESS_FLAGS + ZONE_FLAGS)
    # per-thread settings on thread 2 do not touch thread 1 or the process
    for feature, enable in [(1, 1), (0, 0), (9, 1), (14, 0), (18, 1)]:
        results.append(("set-thread", feature, impl.set(feature, 1, enable)))
    for zone_flag, enable in [(8, 1), (0x40, 1), (0x80, 1), (0x40, 0)]:
        results.append(("set-zone", zone_flag, impl.set(3, zone_flag, enable)))
    results += every_answer(impl, THREAD_FLAGS + PROCESS_FLAGS + ZONE_FLAGS)
    world.thread = 1
    results += every_answer(impl, THREAD_FLAGS + PROCESS_FLAGS + ZONE_FLAGS)
    # flags Set does not act on
    for flags in OTHER_FLAGS:
        results.append(("set-other", flags, impl.set(4, flags, 0)))
    results += every_answer(impl, THREAD_FLAGS + PROCESS_FLAGS)
    # invalid features
    for feature in [19, 20, 21, 28, 0x7FFFFFFF, 0xFFFFFFFF]:
        results.append(("set-invalid", feature, impl.set(feature, 2, 1), impl.set(feature, 1, 1)))
    return results


def scenario_url(impl, world, em, manager):
    results = []
    world.module_path = r"C:\Program Files\Microsoft Office\Office14\INFOPATH.EXE"
    url = em.scratch(utf16z("http://www.example.com/form.xsn"))
    for feature in list(range(19)) + [19, 0xFFFFFFFF]:
        for flags in [1, 2, 8, 4, 0]:
            for policy, result in [(0, S_OK), (1, S_OK), (3, S_OK), (0x10003, S_OK), (0x30, S_OK),
                                   (3, E_FAIL), (0, 0x80070005), (3, S_FALSE)]:
                manager.policy, manager.result = policy, result
                before = len(manager.calls)
                answer = impl.is_for_url(feature, flags, url, manager.address)
                results.append(("url", feature, flags, policy, result, answer, manager.calls[before:]))
            results.append(("url-null", feature, flags, impl.is_for_url(feature, flags, 0, manager.address)))
    # switch some features on and off, per thread and per process, then ask again
    for feature in (1, 3, 4, 6):
        impl.set(feature, 2, 0)
        manager.policy, manager.result = 3, S_OK
        results.append(("url-off", feature, impl.is_for_url(feature, 2, url, manager.address),
                        impl.is_for_url(feature, 1, url, manager.address)))
        impl.set(feature, 1, 0)
        results.append(("url-thread-off", feature, impl.is_for_url(feature, 1, url, manager.address)))
    return results


def scenario_elevation(impl, world, em, manager):
    """CoInternetIsFeatureZoneElevationEnabled: the policy, the window, the answer."""
    results = []
    from_url, to_url = "http://example.org/page", "file:///C:/a folder/page.htm"
    addresses = {None: 0, "from": em.scratch(utf16z(from_url)), "to": em.scratch(utf16z(to_url))}
    sites = [None, (S_OK, 0x10234), (S_OK, 0), (S_FALSE, 0xFFFFFFFF), (S_FALSE, None), (S_FALSE, 0x10234), (S_OK, 0xFFFFFFFF), (E_FAIL, 0x10234), (E_FAIL, None)]
    for enabled in (1, 0):
        impl.set(1, 2, enabled)
        for flags in (2, 1, 8, 0):
            for policy in (0, 1, 3, 0x10, 0x11, 0x13, 0x31, 0x10000):
                for manager.result in (S_OK, E_FAIL):
                    for manager.site in sites if policy & 0xF == 1 else sites[:2]:
                        for answer in ("yes", "no", "failed") if policy & 0xF == 1 else ("yes",):
                            for first, second in (("from", "to"), (None, "to"), ("from", None)):
                                manager.policy, impl.user.answer = policy, answer
                                manager.calls, manager.site_calls, impl.user.seen = [], [], []
                                blocked = impl.is_elevation_blocked(addresses[first], addresses[second], manager.address, flags)
                                results.append((enabled, flags, policy, manager.result, manager.site, answer, first, second, blocked,
                                                list(manager.calls), list(manager.site_calls), list(impl.user.seen)))
    return results


def scenario_registry(entries, program, hklm_only=None):
    """A registry holding `entries` [(key index, feature, value name, type,
    data)], then every answer; then a change, SettingsChanged and every answer
    again."""
    def scenario(impl, world, em, manager):
        world.module_path = program
        if hklm_only is not None:
            world.set_value(*HKLM_ONLY_KEY, "Security_HKLM_only", *hklm_only)
        for key_index, feature, name, value_type, data in entries:
            root, path, _ = FEATURE_CONTROL_KEYS[key_index]
            world.set_value(root, path + "\\" + FEATURES[feature], name, value_type, data)
        results = every_answer(impl, THREAD_FLAGS + PROCESS_FLAGS)
        # process-level changes are discarded by a reload
        impl.set(0, 2, 0)
        impl.set(14, 2, 1)
        root, path, _ = FEATURE_CONTROL_KEYS[3]
        world.set_value(root, path + "\\" + FEATURES[2], "*", REG_DWORD, struct.pack("<I", 0))
        results += every_answer(impl, PROCESS_FLAGS)
        results.append(("changed", impl.changed()))
        results += every_answer(impl, THREAD_FLAGS + PROCESS_FLAGS)
        return results
    return scenario


def value_variants(program_name):
    """Registry values of every kind the readers must accept or refuse."""
    names = [program_name, program_name.upper(), "*", "other.exe"]
    # raw byte strings (odd sizes, half characters, unterminated text) and
    # proper UTF-16 strings, environment variables among them
    sz = [b"0\0", b"1\0", b"0", b"1", b"2\0", b"10\0", b"\0", b"", b"1\0\0\0", b"01\0", b" 1\0", b"1x",
          b"1\0x"] + [utf16z(t) for t in ("0", "1", "10", "", "%ONE%", "%LONG%", "%NONE%")] + \
         [t.encode("utf-16-le") for t in ("1", "0", "%ZERO%")]
    dwords = [struct.pack("<I", v) for v in (0, 1, 2, 0xFFFFFFFF)] + [b"\x01\x00", b"\x01\x00\x00\x00\x00"]
    variants = []
    for name in names:
        for data in sz:
            variants.append((name, REG_SZ, data))
            variants.append((name, REG_EXPAND_SZ, data))
        for data in dwords:
            variants.append((name, REG_DWORD, data))
        variants.append((name, REG_BINARY, struct.pack("<I", 1)))
        variants.append((name, REG_MULTI_SZ, b"1\0\0\0"))
    return variants


def main():
    if not os.path.exists(EXURLMON):
        print("build/ExUrlmon.dll missing -- run build/build.sh first")
        return 1
    have_xp = (os.path.exists(XP_URLMON) and os.path.getsize(XP_URLMON) == XP_EXPECTED_SIZE and
               os.path.exists(XP_SHLWAPI) and os.path.getsize(XP_SHLWAPI) == XP_SHLWAPI_EXPECTED_SIZE)
    if not have_xp:
        print("NOTE: Windows XP SP3's urlmon.dll and shlwapi.dll (6.0.2900.5512) not found "
              "(EXW_XP_URLMON, EXW_XP_SHLWAPI); only the ExUrlmon-alone checks run")

    if have_xp:
        # ---- defaults, in Internet Explorer's processes and others ----
        for program in [r"C:\Program Files\Internet Explorer\IEXPLORE.EXE", r"C:\WINNT\explorer.exe",
                        r"C:\x\Explorer.Exe", r"C:\Program Files\Microsoft Office\Office14\OUTLOOK.EXE",
                        "iexplore.exe", r"C:\dir\iexplore.exe.bak", r"C:\dir\notiexplore.exe",
                        r"C:/forward/slashes/IEXPLORE.EXE", r"\\?\C:\long\path\explorer.exe",
                        "C:IEXPLORE.EXE", "C:\\trailing\\", ""]:
            run_pair(scenario_defaults(program), "defaults for %r" % program)

        run_pair(scenario_set_and_threads, "process / thread / zone settings, threads inheriting")
        run_pair(scenario_url, "CoInternetIsFeatureEnabledForUrl over a security manager")
        run_pair(scenario_elevation, "CoInternetIsFeatureZoneElevationEnabled: policies, windows and answers")

        # ---- the registry, value by value, in each of the four keys ----
        program = r"C:\Program Files\Microsoft Office\Office14\WINWORD.EXE"
        for key_index in range(4):
            for name, value_type, data in value_variants("winword.exe"):
                run_pair(scenario_registry([(key_index, 5, name, value_type, data)], program),
                         "registry key %d value %r type %d data %r" % (key_index, name, value_type, data))
        # program value before "*", in one key
        for key_index in range(4):
            for first, second in [(b"0\0", b"1\0"), (b"1\0", b"0\0"), (b"2\0", b"1\0")]:
                kind = REG_SZ if FEATURE_CONTROL_KEYS[key_index][2] == "policy" else REG_DWORD
                encode = (lambda d: d) if kind == REG_SZ else (lambda d: struct.pack("<I", int(d[:1])))
                run_pair(scenario_registry([(key_index, 9, "winword.exe", kind, encode(first)),
                                            (key_index, 9, "*", kind, encode(second))], program),
                         "key %d: program value %r before * %r" % (key_index, first, second))
        # key precedence, and Security_HKLM_only
        for hklm_only in [None, (REG_DWORD, struct.pack("<I", 1)), (REG_DWORD, struct.pack("<I", 0)),
                          (REG_DWORD, struct.pack("<I", 2)), (REG_SZ, b"1\0")]:
            for mask in range(16):
                entries = []
                for key_index in range(4):
                    if mask & (1 << key_index):
                        kind = REG_SZ if FEATURE_CONTROL_KEYS[key_index][2] == "policy" else REG_DWORD
                        enabled = (key_index + mask) % 2
                        data = (b"%d\0" % enabled) if kind == REG_SZ else struct.pack("<I", enabled)
                        entries.append((key_index, 10, "*", kind, data))
                run_pair(scenario_registry(entries, program, hklm_only),
                         "precedence mask %d, Security_HKLM_only %r" % (mask, hklm_only))

        # ---- random registries and call sequences ----
        generator = random.Random(20261208)
        programs = [r"C:\Program Files\Microsoft Office\Office14\OUTLOOK.EXE",
                    r"C:\Program Files\Internet Explorer\iexplore.exe", r"C:\WINNT\EXPLORER.EXE",
                    "plain.exe"]
        for case in range(400):
            program = generator.choice(programs)
            exe = program.replace("/", "\\").split("\\")[-1]
            entries = []
            for _ in range(generator.randint(0, 24)):
                key_index = generator.randrange(4)
                feature = generator.randrange(19)
                name = generator.choice([exe, exe.lower(), "*", "*", "x.exe"])
                if generator.random() < 0.8:
                    kind = REG_SZ if FEATURE_CONTROL_KEYS[key_index][2] == "policy" else REG_DWORD
                else:
                    kind = generator.choice([REG_SZ, REG_DWORD, REG_EXPAND_SZ, REG_BINARY])
                if kind in (REG_SZ, REG_EXPAND_SZ):
                    data = generator.choice([b"0\0", b"1\0", b"2\0", b"11\0", b"1"])
                elif kind == REG_DWORD:
                    data = struct.pack("<I", generator.choice([0, 1, 1, 0, 3]))
                else:
                    data = b"\x01\x00\x00\x00"
                entries.append((key_index, feature, name, kind, data))
            hklm_only = generator.choice([None, None, (REG_DWORD, struct.pack("<I", 1))])

            def random_scenario(impl, world, em, manager, entries=entries, program=program,
                                hklm_only=hklm_only, seed=case):
                steps = random.Random(seed)
                world.module_path = program
                if hklm_only is not None:
                    world.set_value(*HKLM_ONLY_KEY, "Security_HKLM_only", *hklm_only)
                for key_index, feature, name, value_type, data in entries:
                    root, path, _ = FEATURE_CONTROL_KEYS[key_index]
                    world.set_value(root, path + "\\" + FEATURES[feature], name, value_type, data)
                results = []
                attached = {1}
                for _ in range(40):
                    action = steps.random()
                    feature = steps.choice(list(range(19)) + [19, 21])
                    if action < 0.25:
                        flags = steps.choice(THREAD_FLAGS + PROCESS_FLAGS + ZONE_FLAGS + OTHER_FLAGS)
                        results.append(("set", feature, flags, impl.set(feature, flags, steps.randint(0, 2))))
                    elif action < 0.75:
                        flags = steps.choice(THREAD_FLAGS + PROCESS_FLAGS + ZONE_FLAGS + OTHER_FLAGS)
                        results.append(("is", feature, flags, impl.is_enabled(feature, flags)))
                    elif action < 0.85:
                        results.append(("changed", impl.changed()))
                    else:
                        thread = steps.randint(1, 4)
                        world.thread = thread
                        if thread not in attached:
                            impl.thread_attach()
                            attached.add(thread)
                        results.append(("thread", thread))
                return results

            run_pair(random_scenario, "random registry and call sequence %d" % case)

    # ======================================================================
    # ExUrlmon alone.
    # ======================================================================
    em, world, fake_names = make_worlds()
    ex = ExUrlmon(em, world)
    created = []
    manager = SecurityManager(em)

    @em.handle("FAKEURLMON!CoInternetCreateSecurityManager", 3)
    def create_security_manager(em_, provider, result, reserved):
        created.append(provider)
        em_.write_u32(result, manager.address)
        return S_OK

    fake_names["CoInternetCreateSecurityManager"] = em._stub_for("FAKEURLMON!CoInternetCreateSecurityManager")
    url = em.scratch(utf16z("http://intranet/page.htm"))
    manager.policy, manager.result = 3, S_OK
    # FEATURE_ZONE_ELEVATION is off by default outside Internet Explorer; a
    # feature that is off allows everything without asking any security
    # manager -- switch it on for the process first.
    check(ex.is_for_url(1, 2, url, 0) == S_FALSE and not created,
          "a feature that is off is answered without a security manager", created)
    check(ex.set(1, 2, 1) == S_OK, "FEATURE_ZONE_ELEVATION switched on for the process")
    check(ex.is_for_url(1, 2, url, 0) == S_OK and len(created) == 1,
          "no security manager given: one is made through CoInternetCreateSecurityManager", created)
    check(manager.calls[-1] == ("http://intranet/page.htm", 0x2101, 4, 1),
          "ProcessUrlAction asked for URLACTION_FEATURE_ZONE_ELEVATION with PUAF_NOUI", manager.calls[-1:])
    manager.policy = 0
    check(ex.is_for_url(1, 2, url, 0) == S_FALSE and len(created) == 1,
          "the default security manager is made once and reused", created)
    manager.policy, manager.site, ex.user.answer = 1, (S_OK, 0x10234), "yes"
    check(ex.is_elevation_blocked(url, url, 0, 2) == S_FALSE and len(created) == 1 and len(ex.user.seen) == 1,
          "the question over the default security manager's window", (created, ex.user.seen))

    # ---- the question in every language, and long addresses ----
    questions = set()
    longest = 0
    for language in (0x0409, 0x040C, 0x0407, 0x0C0A, 0x0410, 0x0416, 0x0413, 0x0419, 0x0415, 0x041F, 0x0411, 0x0412, 0x0804, 0x0404, 0x0401):
        ex.language = language
        for length in (10, 100, 101, 5000):
            addresses = [scheme + "x" * (length - len(scheme)) for scheme in ("http://a", "file:///")]
            pointers = [em.scratch(utf16z(address)) for address in addresses]
            ex.user.answer = "no"
            check(ex.is_elevation_blocked(pointers[0], pointers[1], 0, 2) == S_OK, "language %04x, addresses of %d characters" % (language, length))
            shown = [address if length <= 100 else address[:100] + "..." for address in addresses]
            check(ex.text.count(shown[0]) == 1 and ex.text.count(shown[1]) == 1 and ex.text.index(shown[0]) < ex.text.index(shown[1]) and
                  "%" not in ex.text and "x" * 101 not in ex.text, "language %04x: both addresses in their places" % language, ex.text)
            longest = max(longest, len(ex.text))
        questions.add(ex.text)
    check(len(questions) == 15 and longest < 700, "fifteen languages, and room for the longest question", (len(questions), longest))
    ex.language = 0x040B
    ex.is_elevation_blocked(url, url, 0, 2)
    check(ex.text.startswith("This page wants"), "another language: English", ex.text)

    return report()


if __name__ == "__main__":
    sys.exit(main())
