#!/usr/bin/env python3
"""
exuxtheme_hosttest.py -- hold ExUxTheme (the uxtheme.dll ExWrapper installs)
to Windows XP SP3's uxtheme.dll in the Windows Classic state.

ExUxTheme is XP's uxtheme as it runs with no visual style loaded -- the
Themes service not running, the state Windows 2000 is always in (see
modules/exuxtheme/exuxtheme.c). This suite runs Windows XP SP3's uxtheme.dll
(6.0.2900.5512; the user's own file, never part of this repository) and the
uxtheme.dll the installer ships side by side in the CPU emulator
(pe_emulator.py), with the system around them played by Python: windows and
their properties, the global atom table, device contexts and clip regions,
the user's registry hive, system metrics and colours, SystemParametersInfo as
Windows 2000's user32 answers it, theme files (resource-only DLLs with
PACKTHEM_VERSION, string tables and a themes_ini text), activation contexts
and Common Controls 5.81, and XP's Themes service, which is not running (its
\\ThemeApiPort does not exist).

Every case runs through both DLLs from the same starting state; compared are
the return value, the thread's last error, every output buffer, and what each
did to the system: the window properties, atoms, messages, clip regions and
viewport changes, the registry writes in order, the libraries loaded and
freed, the activation contexts asked for.

XP's DllMain is not run by the emulator; the suite sets the globals it would
have set (g_pAppInfo, g_pRenderList, g_fUxthemeInitialized) from XP's symbol
file, at the addresses below. g_eThemeHookState keeps the file's value 2: no
theme hooks, the classic state.

Two answers differ by design (exuxtheme.c, "THREE PLACES"), and the suite
checks those differences explicitly rather than skipping them:
  * GetThemeSysBool(NULL, TMT_FLATMENUS) on Windows 2000's user32, which
    refuses SPI_GETFLATMENU: XP's code leaves user32's ERROR_INVALID_PARAMETER
    as the last error, ExUxTheme answers XP's "flat menus off" (last error 0);
  * EnableTheming under the SetVisualStyle policy with a
    DefaultVisualStyleOff key: XP schedules themeui.dll's visual-style
    installer in RunOnce, ExUxTheme schedules nothing.
(The third, DrawThemeIcon without Common Controls 6.0, is the same code on
both: here both run against Common Controls 5.81 and both answer E_FAIL.)

Usage:  python3 test/host/exuxtheme_hosttest.py
Environment:
    EXW_XP_UXTHEME   Windows XP SP3's uxtheme.dll (default /tmp/claude-0/uxre/uxtheme.dll)
    EXW_EXUXTHEME    the uxtheme.dll under test (default build/uxtheme.dll)
"""
import copy
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pefile  # noqa: E402
from pe_emulator import EmulationError, PeEmulator  # noqa: E402
from hosttest_common import ROOT, temporary_path  # noqa: E402

XP_UXTHEME = os.environ.get("EXW_XP_UXTHEME", "/tmp/claude-0/uxre/uxtheme.dll")
EXUXTHEME = os.environ.get("EXW_EXUXTHEME", os.path.join(ROOT, "build", "uxtheme.dll"))

# ExUxTheme's preferred base (0x21000000) lies inside the emulator's heap, so
# the suite runs a copy of the shipped file relocated to this base -- the same
# code, its relocations applied as the Windows loader applies them when it has
# to move a DLL.
EX_TEST_BASE = 0x41000000

# uxtheme.dll 6.0.2900.5512's globals DllMain (GlobalsStartup) sets.
XP_GLOBAL_APP_INFO = 0x5ADA1000             # CAppInfo *g_pAppInfo
XP_GLOBAL_INITIALIZED = 0x5ADA1004          # int g_fUxthemeInitialized
XP_GLOBAL_HOOK_STATE = 0x5ADA1008           # THEMEHOOKSTATE g_eThemeHookState (2 in the file)
XP_GLOBAL_RENDER_LIST = 0x5ADA1014          # CRenderList *g_pRenderList
XP_GLOBAL_TLS_ERROR_INFO = 0x5ADA1094       # DWORD _tls_ErrorInfoIndex
XP_APPINFO_SIZE, XP_RENDERLIST_SIZE = 0x58, 0x30

LAST_ERROR_MARK = 0x5EED
VOID_FUNCTIONS = {"SetThemeAppProperties"}
BAD_POINTER = 0x00000F00                    # never mapped: IsBad*Ptr say "bad"
E_HANDLE, E_POINTER, E_FAIL, E_INVALIDARG = 0x80070006, 0x80004003, 0x80004005, 0x80070057
NOT_FOUND = 0x80070490

# Handles the simulated system hands out.
HWND_PARENT, HWND_CHILD, HWND_TOP, HWND_DEAD = 0x00010010, 0x00010020, 0x00010030, 0x0001DEAD
HDC_CHILD = 0x0DC10001
HIMAGELIST = 0x00170001
HKCU_HIVE = 0x00000A00
COMCTL32_BASE = 0x5D090000
KERNEL32_BASE = 0x7C570000
THEME_LIBRARY_BASE = 0x00600000
FAKE_PROC_BASE = 0x5D0A0000
SYSTEM_ROOT = "D:\\Windows2000"             # deliberately neither C: nor WINNT
WINDOW_PROP_NAMES = {0xA910: "SubIdList", 0xA911: "SubAppName", 0xA912: "Theme", 0xA916: "ParentBkgnd",
                     0xA917: "DlgTexture"}

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 60:
            print("FAIL:", description)


def wide(text):
    return text.encode("utf-16-le") + b"\0\0"


class ThemeFile:
    """A visual-style file as LoadLibraryEx(LOAD_LIBRARY_AS_DATAFILE) sees it:
    resources only. resources: {(TYPE, NAME): bytes}, names upper-case strings
    or integers; strings: {id: text} (the string table)."""

    def __init__(self, resources=None, strings=None):
        self.resources = resources or {}
        self.strings = strings or {}


def theme_with_ini(ini_bytes):
    """A valid visual-style file whose documentation lives only in its themes_ini text."""
    resources = dict(packthem_version())
    resources[("TEXTFILE", "THEMES_INI")] = ini_bytes
    return resources


def packthem_version(value=3, size=2):
    return {("PACKTHEM_VERSION", 1): struct.pack("<H", value)[:size] if size <= 2 else struct.pack("<I", value)}


class World:
    """The system around uxtheme.dll, reset before every run."""

    def __init__(self, em):
        self.em = em
        self.kernel32_stubs = {}
        self.reset()

    def reset(self, **options):
        self.log = []
        self.windows = {HWND_PARENT: {"parent": 0, "origin": (100, 200), "client": (0, 0, 300, 200)},
                        HWND_CHILD: {"parent": HWND_PARENT, "origin": (130, 240), "client": (0, 0, 80, 24)},
                        HWND_TOP: {"parent": 0, "origin": (10, 10), "client": (0, 0, 50, 50)}}
        self.props = {}                      # (hwnd, atom) -> value
        self.atoms = {}                      # atom -> [string, references]
        self.next_atom = 0xC100
        self.setprop_fails_with = None       # None, or the last error SetPropW leaves
        self.parent_paints = False           # the parent answers 2 in property 0xA916
        self.dc = {"viewport": (5, 7), "clip": None}
        self.regions = {}
        self.next_region = 0x0A0
        self.create_region_fails = False
        self.get_clip_fails = False
        self.registry = {}                   # key path (lower) -> {value name (lower): (name, type, data)}
        self.key_names = {}                  # key path (lower) -> as written
        self.open_keys = {}
        self.next_key = 0xB00
        self.hive_opens = True
        self.remote_session = 0
        self.session_id = 3
        self.files = set()
        self.theme_files = {}                # path (lower) -> ThemeFile
        self.loaded = {}                     # module handle -> ThemeFile
        self.next_library = THEME_LIBRARY_BASE
        self.resource_handles = {}
        self.flat_menu_supported = False     # Windows 2000's user32
        self.spi_fails_with = None
        self.common_controls_v6 = False      # a Common Controls 6.0 assembly in WinSxS
        self.loaded_common_controls_v6 = False
        self.active_context = False
        self.current_module = 0
        self.tls = {}
        values = options.pop("values", ())
        for key, value in options.items():
            setattr(self, key, copy.deepcopy(value))
        for key, name, value_type, data in values:
            self.set_value(key, name, value_type, data)

    # -- registry helpers for the cases
    def set_value(self, key, name, value_type, data):
        self.registry.setdefault(key.lower(), {})[name.lower()] = (name, value_type, data)
        self.key_names[key.lower()] = key

    def snapshot_registry(self):
        return sorted((self.key_names.get(k, k), v[0], v[1], v[2]) for k, values in self.registry.items()
                      for v in values.values())


THEME_MANAGER = "Software\\Microsoft\\Windows\\CurrentVersion\\ThemeManager"
POLICIES_SYSTEM = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
APPEARANCE = "Control Panel\\Appearance"
DEFAULT_STYLE_OFF = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\DefaultVisualStyleOff"
RUN_ONCE = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"


def serve(em, world):
    """The Win32 and native functions both DLLs reach, served by Python."""
    rd_wide = em.read_wide_string

    def text_or_atom(pointer):
        return pointer if pointer < 0x10000 else rd_wide(pointer)

    def bad(pointer, size):
        if size == 0:
            return False
        return pointer == 0 or pointer < 0x10000 or (pointer + size - 1) & 0xFFFFFFFF < pointer

    # ---------------------------------------------------------------- kernel32
    @em.handle("KERNEL32.DLL!IsBadReadPtr", 2)
    def is_bad_read(em_, pointer, size):
        return int(bad(pointer, size))

    @em.handle("KERNEL32.DLL!IsBadWritePtr", 2)
    def is_bad_write(em_, pointer, size):
        return int(bad(pointer, size))

    @em.handle("KERNEL32.DLL!IsBadStringPtrW", 2)
    def is_bad_string(em_, pointer, limit):
        return int(limit != 0 and (pointer == 0 or pointer < 0x10000))

    @em.handle("KERNEL32.DLL!AddAtomW", 1)
    def add_atom(em_, text):
        string = text_or_atom(text)
        for atom, entry in world.atoms.items():
            if entry[0] == string:
                entry[1] += 1
                world.log.append(("AddAtom", string, "again"))
                return atom
        atom = world.next_atom
        world.next_atom += 1
        world.atoms[atom] = [string, 1]
        world.log.append(("AddAtom", string))
        return atom

    @em.handle("KERNEL32.DLL!DeleteAtom", 1)
    def delete_atom(em_, atom):
        entry = world.atoms.get(atom)
        world.log.append(("DeleteAtom", entry[0] if entry else atom))
        if entry:
            entry[1] -= 1
            if entry[1] == 0:
                del world.atoms[atom]
        return 0

    @em.handle("KERNEL32.DLL!lstrlenW", 1)
    def lstrlen(em_, pointer):
        return 0 if pointer == 0 else len(rd_wide(pointer))

    @em.handle("KERNEL32.DLL!lstrcpynW", 3)
    def lstrcpyn(em_, destination, source, count):
        if count == 0:
            return destination
        copied = rd_wide(source)[:count - 1]
        em_.uc.mem_write(destination, wide(copied))
        return destination

    @em.handle("KERNEL32.DLL!lstrcmpiW", 2)
    def lstrcmpi(em_, a, b):
        left, right = rd_wide(a).lower(), rd_wide(b).lower()
        return (left > right) - (left < right)

    @em.handle("KERNEL32.DLL!lstrcmpW", 2)
    def lstrcmp(em_, a, b):
        left, right = rd_wide(a), rd_wide(b)
        return (left > right) - (left < right)

    @em.handle("KERNEL32.DLL!GetStringTypeW", 4)
    def get_string_type(em_, info, text, count, types):
        for index in range(count):
            character = chr(struct.unpack("<H", em_.read(text + 2 * index, 2))[0])
            em_.uc.mem_write(types + 2 * index, struct.pack("<H", 0x0008 if character.isspace() else 0))
        return 1

    @em.handle("KERNEL32.DLL!GetFileAttributesW", 1)
    def get_file_attributes(em_, path):
        name = rd_wide(path)
        world.log.append(("GetFileAttributes", name))
        if name.lower() in world.files:
            return 0x20
        em_.last_error = 2
        return 0xFFFFFFFF

    @em.handle("KERNEL32.DLL!GetFullPathNameW", 4)
    def get_full_path_name(em_, path, chars, buffer, file_part):
        name = rd_wide(path)
        full = name if (len(name) > 2 and name[1] == ":") else "E:\\Work\\" + name
        if len(full) + 1 > chars:
            return len(full) + 1
        em_.uc.mem_write(buffer, wide(full))
        return len(full)

    @em.handle("KERNEL32.DLL!ExpandEnvironmentStringsW", 3)
    def expand(em_, source, destination, chars):
        expanded = rd_wide(source).replace("%SystemRoot%", SYSTEM_ROOT).replace("%systemroot%", SYSTEM_ROOT)
        if len(expanded) + 1 <= chars:
            em_.uc.mem_write(destination, wide(expanded))
        return len(expanded) + 1

    for name in ("InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection",
                 "DeleteCriticalSection"):
        em.handle("KERNEL32.DLL!" + name, 1)(lambda em_, section: 0)

    @em.handle("KERNEL32.DLL!GetModuleHandleW", 1)
    def get_module_handle(em_, name):
        module = rd_wide(name).lower()
        if module == "uxtheme.dll":
            return world.current_module
        if module == "kernel32.dll":
            return KERNEL32_BASE
        return 0

    @em.handle("KERNEL32.DLL!GetSystemDirectoryW", 2)
    def get_system_directory(em_, buffer, chars):
        path = SYSTEM_ROOT + "\\System32"
        if len(path) + 1 > chars:
            return len(path) + 1
        em_.uc.mem_write(buffer, wide(path))
        return len(path)

    @em.handle("KERNEL32.DLL!GetModuleFileNameW", 3)
    def get_module_file_name(em_, module, buffer, chars):
        path = SYSTEM_ROOT + "\\System32\\uxtheme.dll"
        em_.uc.mem_write(buffer, wide(path[:chars - 1]))
        return min(len(path), chars - 1)

    def kernel32_stub(name):
        if name not in world.kernel32_stubs:
            world.kernel32_stubs[name] = em._stub_for("KERNEL32.DLL!" + name)
        return world.kernel32_stubs[name]

    @em.handle("KERNEL32.DLL!GetProcAddress", 2)
    def get_proc_address(em_, module, name_pointer):
        name = em_.read_c_string(name_pointer).decode() if name_pointer >= 0x10000 else "#%d" % name_pointer
        if module == KERNEL32_BASE and name in ("CreateActCtxW", "ActivateActCtx", "DeactivateActCtx",
                                                "ReleaseActCtx"):
            return kernel32_stub(name)
        if module == COMCTL32_BASE:
            world.log.append(("GetProcAddress comctl32", name))
            if name == "DrawShadowText" and not world.loaded_common_controls_v6:
                return 0
            return FAKE_PROC_BASE + sum(name.encode())
        return 0

    @em.handle("KERNEL32.DLL!CreateActCtxW", 1)
    def create_act_ctx(em_, request):
        size, flags, source = struct.unpack("<III", em_.read(request, 12))
        resource = em_.read_u32(request + 20)
        world.log.append(("CreateActCtxW", size, flags, rd_wide(source), resource))
        if not world.common_controls_v6:
            em_.last_error = 0x36B7          # ERROR_SXS_CANT_GEN_ACTCTX
            return 0xFFFFFFFF
        return 0x00AC0001

    @em.handle("KERNEL32.DLL!ActivateActCtx", 2)
    def activate_act_ctx(em_, context, cookie):
        world.log.append(("ActivateActCtx", context))
        world.active_context = True
        em_.write_u32(cookie, 0x0000C00C)
        return 1

    @em.handle("KERNEL32.DLL!DeactivateActCtx", 2)
    def deactivate_act_ctx(em_, flags, cookie):
        world.log.append(("DeactivateActCtx", flags, cookie))
        world.active_context = False
        return 1

    @em.handle("KERNEL32.DLL!ReleaseActCtx", 1)
    def release_act_ctx(em_, context):
        world.log.append(("ReleaseActCtx", context))

    @em.handle("KERNEL32.DLL!LoadLibraryW", 1)
    def load_library(em_, name):
        module = rd_wide(name)
        world.log.append(("LoadLibraryW", module, world.active_context))
        if module.lower() == "comctl32.dll":
            world.loaded_common_controls_v6 = world.active_context
            return COMCTL32_BASE
        em_.last_error = 126
        return 0

    @em.handle("KERNEL32.DLL!LoadLibraryExW", 3)
    def load_library_ex(em_, name, file, flags):
        path = rd_wide(name)
        world.log.append(("LoadLibraryExW", path, flags))
        theme = world.theme_files.get(path.lower())
        if theme is None:
            em_.last_error = 2
            return 0
        handle = world.next_library
        world.next_library += 0x10000
        world.loaded[handle] = theme
        return handle

    @em.handle("KERNEL32.DLL!FreeLibrary", 1)
    def free_library(em_, module):
        world.log.append(("FreeLibrary", module - THEME_LIBRARY_BASE if module else 0))
        if module in world.loaded:
            del world.loaded[module]
            return 1
        em_.last_error = 6
        return 0

    def resource_key(pointer):
        return pointer if pointer < 0x10000 else rd_wide(pointer).upper()

    @em.handle("KERNEL32.DLL!FindResourceW", 3)
    def find_resource(em_, module, name, resource_type):
        theme = world.loaded.get(module)
        key = (resource_key(resource_type), resource_key(name))
        if theme is None or key not in theme.resources:
            em_.last_error = 1813 if theme is not None else 6       # ERROR_RESOURCE_TYPE_NOT_FOUND
            return 0
        data = theme.resources[key]
        address = em_.allocate(len(data) + 2)
        em_.uc.mem_write(address, data)
        handle = 0x00E00000 + len(world.resource_handles) * 16
        world.resource_handles[handle] = (address, len(data))
        return handle

    @em.handle("KERNEL32.DLL!SizeofResource", 2)
    def sizeof_resource(em_, module, info):
        return world.resource_handles[info][1]

    @em.handle("KERNEL32.DLL!LoadResource", 2)
    def load_resource(em_, module, info):
        return info

    @em.handle("KERNEL32.DLL!LockResource", 1)
    def lock_resource(em_, handle):
        return world.resource_handles[handle][0]

    @em.handle("KERNEL32.DLL!TlsGetValue", 1)
    def tls_get(em_, index):
        return world.tls.get(index, 0)

    @em.handle("KERNEL32.DLL!TlsSetValue", 2)
    def tls_set(em_, index, value):
        world.tls[index] = value
        return 1

    # ------------------------------------------------------------------- user32
    @em.handle("USER32.DLL!IsWindow", 1)
    def is_window(em_, hwnd):
        return int(hwnd in world.windows)

    @em.handle("USER32.DLL!GetPropW", 2)
    def get_prop(em_, hwnd, name):
        return world.props.get((hwnd, text_or_atom(name)), 0)

    @em.handle("USER32.DLL!SetPropW", 3)
    def set_prop(em_, hwnd, name, value):
        key = text_or_atom(name)
        world.log.append(("SetPropW", hwnd, WINDOW_PROP_NAMES.get(key, key), value))
        if hwnd not in world.windows:
            em_.last_error = 1400
            return 0
        if world.setprop_fails_with is not None:
            em_.last_error = world.setprop_fails_with
            return 0
        world.props[(hwnd, key)] = value
        return 1

    @em.handle("USER32.DLL!RemovePropW", 2)
    def remove_prop(em_, hwnd, name):
        key = text_or_atom(name)
        world.log.append(("RemovePropW", hwnd, WINDOW_PROP_NAMES.get(key, key)))
        return world.props.pop((hwnd, key), 0)

    @em.handle("USER32.DLL!SendMessageW", 4)
    def send_message(em_, hwnd, message, wparam, lparam):
        world.log.append(("SendMessageW", hwnd, message, wparam, lparam,
                          world.dc["viewport"] if wparam == HDC_CHILD else None))
        if message == 0x318 and world.parent_paints and (hwnd, 0xA916) in world.props:
            world.props[(hwnd, 0xA916)] = 2
        return 0

    @em.handle("USER32.DLL!GetParent", 1)
    def get_parent(em_, hwnd):
        return world.windows.get(hwnd, {}).get("parent", 0)

    @em.handle("USER32.DLL!GetClientRect", 2)
    def get_client_rect(em_, hwnd, rect):
        em_.uc.mem_write(rect, struct.pack("<4i", *world.windows[hwnd]["client"]))
        return 1

    @em.handle("USER32.DLL!MapWindowPoints", 4)
    def map_window_points(em_, source, destination, points, count):
        sx, sy = world.windows[source]["origin"] if source else (0, 0)
        dx, dy = world.windows[destination]["origin"] if destination in world.windows else (0, 0)
        for index in range(count):
            x, y = struct.unpack("<2i", em_.read(points + 8 * index, 8))
            em_.uc.mem_write(points + 8 * index, struct.pack("<2i", x + sx - dx, y + sy - dy))
        world.log.append(("MapWindowPoints", source, destination, count))
        return 0

    @em.handle("USER32.DLL!IsRectEmpty", 1)
    def is_rect_empty(em_, rect):
        left, top, right, bottom = struct.unpack("<4i", em_.read(rect, 16))
        return int(left >= right or top >= bottom)

    @em.handle("USER32.DLL!GetSysColor", 1)
    def get_sys_color(em_, index):
        return (index * 0x010203) & 0xFFFFFF if 0 <= index <= 30 else 0

    @em.handle("USER32.DLL!GetSysColorBrush", 1)
    def get_sys_color_brush(em_, index):
        return 0x00B70000 + index if 0 <= index <= 30 else 0

    @em.handle("USER32.DLL!GetSystemMetrics", 1)
    def get_system_metrics(em_, index):
        if index == 0x1000:
            return world.remote_session
        return index * 3 + 1 if 0 <= index < 100 else 0

    def logfont(tag):
        face = ("Face%d" % tag).encode("utf-16-le").ljust(64, b"\0")
        return struct.pack("<5i8B", -11 - tag, tag, 0, 0, 400 + tag, 0, 0, 0, 1, 0, 0, 0, 0) + face

    @em.handle("USER32.DLL!SystemParametersInfoW", 4)
    def spi_w(em_, action, ui_param, pv_param, win_ini):
        world.log.append(("SystemParametersInfoW", action, ui_param, win_ini))
        if world.spi_fails_with is not None:
            em_.last_error = world.spi_fails_with
            return 0
        if action == 0x1022:                                  # SPI_GETFLATMENU
            if not world.flat_menu_supported:
                em_.last_error = 87
                return 0
            em_.write_u32(pv_param, 1)
            return 1
        if action == 0x29:                                    # SPI_GETNONCLIENTMETRICS
            if ui_param != 500 or em_.read_u32(pv_param) != 500:
                em_.last_error = 87
                return 0
            metrics = struct.pack("<I5i", 500, 1, 16, 16, 18, 18) + logfont(1) + struct.pack("<2i", 12, 15) + \
                logfont(2) + struct.pack("<2i", 18, 18) + logfont(3) + logfont(4) + logfont(5)
            em_.uc.mem_write(pv_param, metrics)
            return 1
        if action == 0x1F:                                    # SPI_GETICONTITLELOGFONT
            if ui_param != 92:
                em_.last_error = 87
                return 0
            em_.uc.mem_write(pv_param, logfont(6))
            return 1
        em_.last_error = 87
        return 0

    @em.handle("USER32.DLL!SystemParametersInfoA", 4)
    def spi_a(em_, action, ui_param, pv_param, win_ini):
        world.log.append(("SystemParametersInfoA", action, ui_param, win_ini))
        return 1

    @em.handle("USER32.DLL!AdjustWindowRectEx", 4)
    def adjust_window_rect(em_, rect, style, menu, ex_style):
        left, top, right, bottom = struct.unpack("<4i", em_.read(rect, 16))
        em_.uc.mem_write(rect, struct.pack("<4i", left - 4, top - 23, right + 4, bottom + 4 + 19 * bool(menu)))
        world.log.append(("AdjustWindowRectEx", style, menu, ex_style))
        return 1

    @em.handle("USER32.DLL!LoadStringW", 4)
    def load_string(em_, module, string_id, buffer, chars):
        theme = world.loaded.get(module)
        text = theme.strings.get(string_id) if theme else None
        world.log.append(("LoadStringW", string_id, chars))
        if not text:
            if chars > 0:
                em_.uc.mem_write(buffer, b"\0\0")
            return 0
        copied = text[:max(chars - 1, 0)]
        em_.uc.mem_write(buffer, wide(copied))
        return len(copied)

    @em.handle("USER32.DLL!IsCharAlphaNumericW", 1)
    def is_alnum(em_, character):
        return int(chr(character & 0xFFFF).isalnum())

    # -------------------------------------------------------------------- gdi32
    @em.handle("GDI32.DLL!GetViewportOrgEx", 2)
    def get_viewport(em_, dc, point):
        em_.uc.mem_write(point, struct.pack("<2i", *world.dc["viewport"]))
        return 1

    @em.handle("GDI32.DLL!SetViewportOrgEx", 4)
    def set_viewport(em_, dc, x, y, previous):
        if previous:
            em_.uc.mem_write(previous, struct.pack("<2i", *world.dc["viewport"]))
        x, y = struct.unpack("<2i", struct.pack("<2I", x, y))
        world.dc["viewport"] = (x, y)
        world.log.append(("SetViewportOrgEx", x, y))
        return 1

    @em.handle("GDI32.DLL!CreateRectRgn", 4)
    def create_rect_region(em_, left, top, right, bottom):
        if world.create_region_fails:
            em_.last_error = 8
            return 0
        handle = world.next_region
        world.next_region += 1
        world.regions[handle] = struct.unpack("<4i", struct.pack("<4I", left, top, right, bottom))
        world.log.append(("CreateRectRgn", handle - 0xA0, world.regions[handle]))
        return handle

    @em.handle("GDI32.DLL!GetClipRgn", 2)
    def get_clip_region(em_, dc, region):
        if world.get_clip_fails:
            em_.last_error = 6
            return 0xFFFFFFFF
        if world.dc["clip"] is None:
            return 0
        world.regions[region] = world.dc["clip"]
        return 1

    @em.handle("GDI32.DLL!SelectClipRgn", 2)
    def select_clip_region(em_, dc, region):
        world.dc["clip"] = world.regions.get(region) if region else None
        world.log.append(("SelectClipRgn", region - 0xA0 if region else None, world.dc["clip"]))
        return 2

    @em.handle("GDI32.DLL!IntersectClipRect", 5)
    def intersect_clip_rect(em_, dc, left, top, right, bottom):
        rect = struct.unpack("<4i", struct.pack("<4I", left, top, right, bottom))
        world.dc["clip"] = rect if world.dc["clip"] is None else (
            max(rect[0], world.dc["clip"][0]), max(rect[1], world.dc["clip"][1]),
            min(rect[2], world.dc["clip"][2]), min(rect[3], world.dc["clip"][3]))
        world.log.append(("IntersectClipRect", rect))
        return 2

    @em.handle("GDI32.DLL!DeleteObject", 1)
    def delete_object(em_, handle):
        world.log.append(("DeleteObject", handle - 0xA0))
        world.regions.pop(handle, None)
        return 1

    # ----------------------------------------------------------------- advapi32
    def key_path(handle, sub_key):
        base = HKCU_HIVE_PATH if handle == HKCU_HIVE else world.open_keys.get(handle)
        if base is None:
            return None
        return (base + "\\" + sub_key) if base else sub_key

    HKCU_HIVE_PATH = ""

    @em.handle("ADVAPI32.DLL!RegOpenCurrentUser", 2)
    def reg_open_current_user(em_, access, result):
        if not world.hive_opens:
            return 5
        em_.write_u32(result, HKCU_HIVE)
        return 0

    def open_key(handle, sub_key_pointer, create):
        sub_key = rd_wide(sub_key_pointer) if sub_key_pointer else ""
        path = key_path(handle, sub_key)
        if path is None:
            return 6, 0
        if path.lower() not in world.registry:
            if not create:
                return 2, 0
            world.registry[path.lower()] = {}
            world.key_names[path.lower()] = path
            world.log.append(("RegCreateKey", path))
        new_handle = world.next_key
        world.next_key += 4
        world.open_keys[new_handle] = world.key_names.get(path.lower(), path)
        return 0, new_handle

    @em.handle("ADVAPI32.DLL!RegOpenKeyExW", 5)
    def reg_open_key(em_, handle, sub_key, options, access, result):
        status, new_handle = open_key(handle, sub_key, False)
        if status == 0:
            em_.write_u32(result, new_handle)
        return status

    @em.handle("ADVAPI32.DLL!RegCreateKeyExW", 9)
    def reg_create_key(em_, handle, sub_key, reserved, cls, options, access, security, result, disposition):
        status, new_handle = open_key(handle, sub_key, True)
        if status == 0:
            em_.write_u32(result, new_handle)
        return status

    @em.handle("ADVAPI32.DLL!RegCloseKey", 1)
    def reg_close_key(em_, handle):
        if handle == HKCU_HIVE:
            return 0
        return 0 if world.open_keys.pop(handle, None) is not None else 6

    @em.handle("ADVAPI32.DLL!RegQueryValueExW", 6)
    def reg_query_value(em_, handle, name, reserved, value_type, data, size):
        path = world.open_keys.get(handle)
        if path is None:
            return 6
        value_name = rd_wide(name).lower() if name else ""
        entry = world.registry.get(path.lower(), {}).get(value_name)
        if entry is None:
            return 2
        if value_type:
            em_.write_u32(value_type, entry[1])
        if size:
            available = em_.read_u32(size)
            em_.write_u32(size, len(entry[2]))
            if data:
                if len(entry[2]) > available:
                    return 234
                em_.uc.mem_write(data, entry[2])
        return 0

    @em.handle("ADVAPI32.DLL!RegSetValueExW", 6)
    def reg_set_value(em_, handle, name, reserved, value_type, data, size):
        path = world.open_keys.get(handle)
        if path is None:
            return 6
        value_name = rd_wide(name) if name else ""
        payload = em_.read(data, size)
        world.registry.setdefault(path.lower(), {})[value_name.lower()] = (value_name, value_type, payload)
        world.log.append(("RegSetValueExW", path, value_name, value_type, payload))
        return 0

    @em.handle("ADVAPI32.DLL!RegDeleteValueW", 2)
    def reg_delete_value(em_, handle, name):
        path = world.open_keys.get(handle)
        if path is None:
            return 6
        value_name = rd_wide(name) if name else ""
        world.log.append(("RegDeleteValueW", path, value_name))
        return 0 if world.registry.get(path.lower(), {}).pop(value_name.lower(), None) is not None else 2

    # ------------------------------------------------- XP's own imports (ntdll, msvcrt)
    @em.handle("NTDLL.DLL!RtlInitUnicodeString", 2)
    def rtl_init_unicode_string(em_, target, source):
        length = 2 * len(rd_wide(source)) if source else 0
        em_.uc.mem_write(target, struct.pack("<HHI", length, length + 2 if source else 0, source))

    @em.handle("NTDLL.DLL!NtConnectPort", 8)
    def nt_connect_port(em_, *arguments):
        return 0xC0000034                   # STATUS_OBJECT_NAME_NOT_FOUND: no Themes service

    @em.handle("MSVCRT.DLL!??2@YAPAXI@Z", 1, stdcall=False)
    def operator_new(em_, size):
        return em_.allocate(size, zero=False)

    @em.handle("MSVCRT.DLL!??3@YAXPAX@Z", 1, stdcall=False)
    def operator_delete(em_, block):
        if block:
            em_.release(block)

    @em.handle("MSVCRT.DLL!realloc", 2, stdcall=False)
    def crt_realloc(em_, block, size):
        new_block = em_.allocate(size, zero=False)
        if block:
            old_size = em_.heap_blocks[block]
            em_.uc.mem_write(new_block, em_.read(block, min(old_size, size)))
            em_.release(block)
        return new_block

    @em.handle("MSVCRT.DLL!wcschr", 2, stdcall=False)
    def crt_wcschr(em_, text, character):
        string = rd_wide(text)
        index = string.find(chr(character & 0xFFFF)) if character & 0xFFFF else len(string)
        return 0 if index < 0 else text + 2 * index

    @em.handle("MSVCRT.DLL!_vsnwprintf", 4, stdcall=False)
    def crt_vsnwprintf(em_, buffer, count, format_pointer, arguments):
        pattern, output, position, argument = rd_wide(format_pointer), "", 0, arguments
        while position < len(pattern):
            character = pattern[position]
            if character == "%" and position + 1 < len(pattern):
                code = pattern[position + 1]
                position += 2
                if code == "d":
                    output += str(struct.unpack("<i", em_.read(argument, 4))[0])
                    argument += 4
                elif code == "s":
                    output += rd_wide(em_.read_u32(argument))
                    argument += 4
                elif code == "%":
                    output += "%"
                else:
                    raise EmulationError("_vsnwprintf: unsupported %%%s" % code)
                continue
            output += character
            position += 1
        data = output.encode("utf-16-le")
        if len(output) > count:
            em_.uc.mem_write(buffer, data[:2 * count])
            return 0xFFFFFFFF
        em_.uc.mem_write(buffer, data + (b"\0\0" if len(output) < count else b""))
        return len(output)


def set_up_xp_globals(em):
    """What XP's DllMain leaves behind (GlobalsStartup, CAppInfo's and
    CRenderList's constructors): an application record with flags 3 and no
    theme, an empty render list, the library marked initialised. Their
    critical sections stay zero (CAutoCS enters none whose DebugInfo is 0)."""
    app_info = em.allocate(XP_APPINFO_SIZE)
    em.write_u32(app_info + 0x0C, 0xFFFFFFFF)     # no theme file opened yet
    em.write_u32(app_info + 0x10, 0xFFFFFFFF)
    em.write_u32(app_info + 0x18, 1)              # "Compositing" default
    em.write_u32(app_info + 0x1C, 1)
    em.write_u32(app_info + 0x24, 3)              # STAP_ALLOW_NONCLIENT | STAP_ALLOW_CONTROLS
    render_list = em.allocate(XP_RENDERLIST_SIZE) # count 0, no entries
    em.write_u32(XP_GLOBAL_APP_INFO, app_info)
    em.write_u32(XP_GLOBAL_RENDER_LIST, render_list)
    em.write_u32(XP_GLOBAL_INITIALIZED, 1)
    em.write_u32(XP_GLOBAL_TLS_ERROR_INFO, 7)
    hook_state = em.read_u32(XP_GLOBAL_HOOK_STATE)
    check(hook_state != 0, "XP's g_eThemeHookState starts nonzero (no theme hooks): %d" % hook_state)


def set_up_peb(em):
    """A PEB whose SessionId (+0x1D4) the remote-session check reads."""
    peb = em.allocate(0x200)
    em.write_u32(0x0D000000 + 0x30, peb)
    return peb


def relocated_copy(path, new_base, name):
    """A copy of the DLL at `path` moved to `new_base` as the Windows loader
    moves a DLL: every IMAGE_REL_BASED_HIGHLOW entry of its base relocations
    gets the difference added, and the header names the new base."""
    image = pefile.PE(path)
    data = bytearray(open(path, "rb").read())
    delta = (new_base - image.OPTIONAL_HEADER.ImageBase) & 0xFFFFFFFF
    for block in getattr(image, "DIRECTORY_ENTRY_BASERELOC", []):
        for entry in block.entries:
            if entry.type == 3:                                      # IMAGE_REL_BASED_HIGHLOW
                offset = image.get_offset_from_rva(entry.rva)
                value = struct.unpack_from("<I", data, offset)[0]
                struct.pack_into("<I", data, offset, (value + delta) & 0xFFFFFFFF)
            elif entry.type != 0:                                    # IMAGE_REL_BASED_ABSOLUTE pads a block
                raise EmulationError("relocation type %d not handled" % entry.type)
    struct.pack_into("<I", data, image.OPTIONAL_HEADER.get_file_offset() + 28, new_base)   # ImageBase
    copy_path = temporary_path(name)
    with open(copy_path, "wb") as output:
        output.write(bytes(data))
    return copy_path


class Suite:
    def __init__(self):
        self.em = PeEmulator()
        self.world = World(self.em)
        serve(self.em, self.world)
        ex_path = relocated_copy(EXUXTHEME, EX_TEST_BASE, "exuxtheme-under-test-%d.dll" % os.getpid())
        self.xp_base = self.em.load(XP_UXTHEME)
        self.ex_base = self.em.load(ex_path)
        set_up_xp_globals(self.em)
        self.peb = set_up_peb(self.em)
        self.em.call(self.em.entry_point(ex_path), self.ex_base, 1, 0)         # ExUxTheme's DllEntry
        self.implementations = (("XP", XP_UXTHEME, self.xp_base), ("ExUxTheme", ex_path, self.ex_base))
        self.xp_exports = self.exports(XP_UXTHEME)
        self.ex_exports = self.exports(ex_path)

    def exports(self, path):
        base, pe = self.em.modules[path.lower()]
        by_name = {}
        for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            key = symbol.name.decode() if symbol.name else symbol.ordinal
            by_name[key] = base + symbol.address
            by_name[symbol.ordinal] = base + symbol.address
        return by_name

    def run(self, label, function, arguments_factory, setup=None, outputs=(), compare_log=True,
            expected_difference=None):
        """Run `function` (export name or ordinal) in both DLLs from the same
        state. arguments_factory(em) -> (arguments, {output name: (address,
        size)}). Returns the two records."""
        records = []
        for name, path, base in self.implementations:
            self.world.reset(**(setup or {}))
            self.world.current_module = base
            self.em.write_u32(self.peb + 0x1D4, self.world.session_id)
            exports = self.xp_exports if name == "XP" else self.ex_exports
            arguments, buffers = arguments_factory(self.em)
            try:
                result = self.em.call(exports[function], *arguments, last_error=LAST_ERROR_MARK)
            except EmulationError as error:
                check(False, "%s: %s in %s" % (label, error, name))
                return None
            output_values = {key: self.em.read(address, size) for key, (address, size) in buffers.items()}
            records.append({"result": result, "last_error": self.em.last_error, "outputs": output_values,
                            "log": list(self.world.log) if compare_log else None,
                            "registry": self.world.snapshot_registry(),
                            "props": sorted(self.world.props.items()),
                            "atoms": sorted((v[0], v[1]) for v in self.world.atoms.values()),
                            "dc": dict(self.world.dc)})
        xp, ex = records
        if expected_difference:
            expected_difference(xp, ex, label)
            return records
        fields = ("result", "last_error", "outputs", "log", "registry", "props", "atoms", "dc")
        if function in VOID_FUNCTIONS:
            fields = fields[1:]                    # EAX after a void function is not an answer
        for field in fields:
            check(xp[field] == ex[field], "%s: %s differs\n    XP:        %r\n    ExUxTheme: %r"
                  % (label, field, xp[field], ex[field]))
        return records


def fixed(*arguments):
    return lambda em: (list(arguments), {})


def main():
    for path in (XP_UXTHEME, EXUXTHEME):
        if not os.path.exists(path):
            print("SKIP: %s not found" % path)
            return 0
    suite = Suite()
    em = suite.em

    def text(value):
        return em.scratch(wide(value))

    def out(size, fill=b"\xCC"):
        return em.scratch(size, fill)

    # ---- the application's state ------------------------------------------------
    for function in ("IsThemeActive", "IsAppThemed", "GetThemeAppProperties"):
        suite.run(function, function, fixed())
    for flags in (0, 1, 2, 3, 4, 0xFFFFFFFF, 3):
        suite.run("SetThemeAppProperties(%#x)" % flags, "SetThemeAppProperties", fixed(flags))
        suite.run("GetThemeAppProperties after %#x" % flags, "GetThemeAppProperties", fixed())

    # ---- OpenThemeData / OpenThemeDataEx (#61) / CloseThemeData / GetWindowTheme -------
    windows = (0, HWND_CHILD, HWND_DEAD, 0xFFFFFFFF)
    class_lists = (("Button", "Button"), ("list", "Window;Button"), ("empty", ""), ("NULL", None),
                   ("bad", BAD_POINTER), ("long", "X" * 300))
    for hwnd in windows:
        for label, class_list in class_lists:
            def arguments(em_, hwnd=hwnd, class_list=class_list):
                pointer = class_list if isinstance(class_list, int) else (0 if class_list is None else text(class_list))
                return [hwnd, pointer], {}
            prior_theme = {"props": {(HWND_CHILD, 0xA912): 0x00010001}}
            suite.run("OpenThemeData(%#x, %s)" % (hwnd, label), "OpenThemeData", arguments, setup=prior_theme)
            for flags in (0, 1, 2, 3):
                def arguments_ex(em_, hwnd=hwnd, class_list=class_list, flags=flags):
                    pointer = class_list if isinstance(class_list, int) else (0 if class_list is None else text(class_list))
                    return [hwnd, pointer, flags], {}
                suite.run("OpenThemeDataEx(%#x, %s, %d)" % (hwnd, label, flags), 61, arguments_ex, setup=prior_theme)
    for handle in (0, 1, 0x00010000, 0x00010001, 0x12345678, 0xFFFFFFFF):
        suite.run("CloseThemeData(%#x)" % handle, "CloseThemeData", fixed(handle))
    for hwnd in windows:
        for prior in ({}, {"props": {(HWND_CHILD, 0xA912): 0x00030007}}):
            suite.run("GetWindowTheme(%#x, %s)" % (hwnd, prior), "GetWindowTheme", fixed(hwnd), setup=prior)

    # ---- SetWindowTheme -------------------------------------------------------------
    strings = (("NULL", None), ("empty", ""), ("Explorer", "Explorer"), ("bad", BAD_POINTER), ("256", "A" * 256))
    priors = ({}, {"props": {(HWND_CHILD, 0xA911): 0xC050, (HWND_CHILD, 0xA910): 0xC051},
                   "atoms": {0xC050: ["OldApp", 1], 0xC051: ["OldIds", 1]}})
    for hwnd in (HWND_CHILD, HWND_DEAD, 0):
        for app_label, app in strings:
            for ids_label, ids in strings:
                for prior in priors:
                    def arguments(em_, hwnd=hwnd, app=app, ids=ids):
                        def pointer(value):
                            return value if isinstance(value, int) else (0 if value is None else text(value))
                        return [hwnd, pointer(app), pointer(ids)], {}
                    suite.run("SetWindowTheme(%#x, %s, %s, prior=%d)" % (hwnd, app_label, ids_label, len(prior)),
                              "SetWindowTheme", arguments, setup=prior)

    # ---- EnableThemeDialogTexture / IsThemeDialogTextureEnabled -------------------------
    for hwnd in (HWND_CHILD, HWND_DEAD, 0):
        for flags in range(8):
            for prior in ({}, {"props": {(HWND_CHILD, 0xA917): 2}}, {"props": {(HWND_CHILD, 0xA917): 0x10}}):
                for setprop_error in (None, 0, 5):
                    setup = dict(prior)
                    setup["setprop_fails_with"] = setprop_error
                    suite.run("EnableThemeDialogTexture(%#x, %d, %r, fail=%r)" % (hwnd, flags, prior, setprop_error),
                              "EnableThemeDialogTexture", fixed(hwnd, flags), setup=setup)
            suite.run("IsThemeDialogTextureEnabled(%#x)" % hwnd, "IsThemeDialogTextureEnabled", fixed(hwnd),
                      setup={"props": {(HWND_CHILD, 0xA917): flags}})

    # ---- DrawThemeParentBackground --------------------------------------------------------
    rectangles = (("NULL", None), ("bad", BAD_POINTER), ("rect", (2, 3, 40, 20)), ("empty", (5, 5, 5, 5)))
    for hwnd in (HWND_CHILD, HWND_TOP, HWND_DEAD, 0):
        for hdc in (HDC_CHILD, 0):
            for rect_label, rect in rectangles:
                for options in ({}, {"parent_paints": True}, {"dc": {"viewport": (0, 0), "clip": (1, 1, 60, 30)}},
                                {"get_clip_fails": True}, {"create_region_fails": True}):
                    def arguments(em_, hwnd=hwnd, hdc=hdc, rect=rect):
                        pointer = rect if isinstance(rect, int) else (0 if rect is None else em_.scratch(struct.pack("<4i", *rect)))
                        return [hwnd, hdc, pointer], {}
                    setup = {"dc": {"viewport": (5, 7), "clip": None}}
                    setup.update(options)
                    setup["dc"] = dict(setup["dc"])
                    suite.run("DrawThemeParentBackground(%#x, %#x, %s, %r)" % (hwnd, hdc, rect_label, options),
                              "DrawThemeParentBackground", arguments, setup=setup)

    # ---- drawing and measuring with a theme handle ------------------------------------------
    handles = (0, 0x00010001, 0xFFFFFFFF)
    rect_pointers = (("NULL", lambda: 0), ("bad", lambda: BAD_POINTER), ("ok", lambda: em.scratch(struct.pack("<4i", 0, 0, 10, 10))),
                     ("empty", lambda: em.scratch(struct.pack("<4i", 3, 3, 3, 9))))
    out_pointers = (("NULL", lambda size: 0), ("bad", lambda size: BAD_POINTER), ("ok", lambda size: out(size)))
    for handle in handles:
        for rect_label, rect in rect_pointers:
            for clip_label, clip in rect_pointers:
                suite.run("DrawThemeBackground(%#x, %s, %s)" % (handle, rect_label, clip_label), "DrawThemeBackground",
                          lambda em_, h=handle, r=rect, c=clip: ([h, HDC_CHILD, 1, 1, r(), c()], {}))
            for options_label, options in (("NULL", lambda: 0), ("bad", lambda: BAD_POINTER),
                                           ("size24", lambda: em.scratch(struct.pack("<I4iI", 24, 0, 0, 1, 1, 0))),
                                           ("size8", lambda: em.scratch(struct.pack("<I4iI", 8, 0, 0, 1, 1, 0)))):
                suite.run("DrawThemeBackgroundEx(%#x, %s, %s)" % (handle, rect_label, options_label),
                          "DrawThemeBackgroundEx",
                          lambda em_, h=handle, r=rect, o=options: ([h, HDC_CHILD, 1, 1, r(), o()], {}))
            for hdc in (0, HDC_CHILD):
                for content_label, content in out_pointers:
                    suite.run("DrawThemeEdge(%#x, %#x, %s, %s)" % (handle, hdc, rect_label, content_label),
                              "DrawThemeEdge",
                              lambda em_, h=handle, d=hdc, r=rect, c=content: ([h, d, 1, 1, r(), 2, 3, c(16)], {}))
                for text_label, text_pointer, count in (("-1", lambda: text("Hello"), 0xFFFFFFFF),
                                                        ("5", lambda: text("Hello"), 5), ("0", lambda: 0, 0),
                                                        ("bad-1", lambda: BAD_POINTER, 0xFFFFFFFF),
                                                        ("bad5", lambda: BAD_POINTER, 5),
                                                        ("NULL3", lambda: 0, 3), ("-2", lambda: text("Hi"), 0xFFFFFFFE)):
                    suite.run("DrawThemeText(%#x, %#x, %s, %s)" % (handle, hdc, text_label, rect_label), "DrawThemeText",
                              lambda em_, h=handle, d=hdc, t=text_pointer, n=count, r=rect: ([h, d, 1, 1, t(), n, 0, 0, r()], {}))
                    for extent_label, extent in out_pointers:
                        suite.run("GetThemeTextExtent(%#x, %#x, %s, %s, %s)" % (handle, hdc, text_label, rect_label, extent_label),
                                  "GetThemeTextExtent",
                                  lambda em_, h=handle, d=hdc, t=text_pointer, n=count, r=rect, x=extent:
                                  ([h, d, 1, 1, t(), n, 0, r(), x(16)], {}))
                for metrics_label, metrics in out_pointers:
                    suite.run("GetThemeTextMetrics(%#x, %#x, %s)" % (handle, hdc, metrics_label), "GetThemeTextMetrics",
                              lambda em_, h=handle, d=hdc, m=metrics: ([h, d, 1, 1, m(60)], {}))
                for image_list in (0, HIMAGELIST):
                    suite.run("DrawThemeIcon(%#x, %#x, %s, %#x)" % (handle, hdc, rect_label, image_list),
                              "DrawThemeIcon",
                              lambda em_, h=handle, d=hdc, r=rect, i=image_list: ([h, d, 1, 1, r(), i, 0], {}))
            for extent_label, extent in out_pointers:
                suite.run("GetThemeBackgroundExtent(%#x, %s, %s)" % (handle, rect_label, extent_label),
                          "GetThemeBackgroundExtent", lambda em_, h=handle, r=rect, x=extent: ([h, HDC_CHILD, 1, 1, r(), x(16)], {}))
                suite.run("GetThemeBackgroundContentRect(%#x, %s, %s)" % (handle, rect_label, extent_label),
                          "GetThemeBackgroundContentRect",
                          lambda em_, h=handle, r=rect, x=extent: ([h, HDC_CHILD, 1, 1, r(), x(16)], {}))
                def region_case(em_, h=handle, r=rect, x=extent):
                    pointer = x(4)
                    buffers = {"region": (pointer, 4)} if pointer >= 0x10000 else {}
                    return [h, HDC_CHILD, 1, 1, r(), pointer], buffers
                suite.run("GetThemeBackgroundRegion(%#x, %s, %s)" % (handle, rect_label, extent_label),
                          "GetThemeBackgroundRegion", region_case)
                suite.run("GetThemePartSize(%#x, %s, %s)" % (handle, rect_label, extent_label), "GetThemePartSize",
                          lambda em_, h=handle, r=rect, x=extent: ([h, HDC_CHILD, 1, 1, r(), 1, x(8)], {}))
                suite.run("HitTestThemeBackground(%#x, %s, %s)" % (handle, rect_label, extent_label),
                          "HitTestThemeBackground",
                          lambda em_, h=handle, r=rect, x=extent: ([h, HDC_CHILD, 1, 1, 0, r(), 0, 4, 4, x(2)], {}))
                margins_case = (lambda em_, h=handle, r=rect, x=extent: ([h, HDC_CHILD, 1, 1, 3602, r(), x(16)], {}))
                suite.run("GetThemeMargins(%#x, %s, %s)" % (handle, rect_label, extent_label), "GetThemeMargins", margins_case)
        for function, size in (("GetThemeColor", 4), ("GetThemeEnumValue", 4), ("GetThemeInt", 4), ("GetThemeBool", 4),
                               ("GetThemePosition", 8), ("GetThemeRect", 16), ("GetThemeIntList", 44),
                               ("GetThemePropertyOrigin", 4)):
            for output_label, output in out_pointers:
                suite.run("%s(%#x, %s)" % (function, handle, output_label), function,
                          lambda em_, h=handle, o=output, s=size: ([h, 1, 1, 3801, o(s)], {}))
        for function, size in (("GetThemeMetric", 4), ("GetThemeFont", 92)):
            for output_label, output in out_pointers:
                suite.run("%s(%#x, %s)" % (function, handle, output_label), function,
                          lambda em_, h=handle, o=output, s=size: ([h, HDC_CHILD, 1, 1, 2403, o(s)], {}))
        for function in ("GetThemeFilename", "GetThemeString"):
            for chars in (0, 1, 260, 0xFFFFFFFF):
                for output_label, output in out_pointers:
                    suite.run("%s(%#x, %d, %s)" % (function, handle, chars, output_label), function,
                              lambda em_, h=handle, o=output, n=chars: ([h, 1, 1, 3001, o(max(min(n, 600), 1) * 2), n], {}))
        for function in ("IsThemePartDefined", "IsThemeBackgroundPartiallyTransparent"):
            suite.run("%s(%#x)" % (function, handle), function, fixed(handle, 1, 1))

    # ---- GetThemeSys* -----------------------------------------------------------------------
    for handle in (0, 0x00010001):
        for color in (-1, 0, 5, 30, 31, 0x7FFFFFFF):
            suite.run("GetThemeSysColor(%#x, %d)" % (handle, color), "GetThemeSysColor", fixed(handle, color & 0xFFFFFFFF))
            suite.run("GetThemeSysColorBrush(%#x, %d)" % (handle, color), "GetThemeSysColorBrush",
                      fixed(handle, color & 0xFFFFFFFF))
        for size_id in (0, 1, 32, 99, 5000):
            suite.run("GetThemeSysSize(%#x, %d)" % (handle, size_id), "GetThemeSysSize", fixed(handle, size_id))
        for bool_id in (1000, 1001, 1002, 0):
            for supported in (False, True):
                for spi_error in (None, 5):
                    setup = {"flat_menu_supported": supported, "spi_fails_with": spi_error}
                    if handle == 0 and bool_id == 1001 and not supported and spi_error is None:
                        def windows2000_flat_menu(xp, ex, label):
                            # The deliberate difference: XP's code leaves user32's refusal as the last error.
                            check(xp["result"] == ex["result"] == 0, "%s: FALSE on both" % label)
                            check(xp["last_error"] == 87 and ex["last_error"] == 0,
                                  "%s: XP leaves ERROR_INVALID_PARAMETER, ExUxTheme answers XP's 'off' (0): %r %r"
                                  % (label, xp["last_error"], ex["last_error"]))
                            check(xp["log"] == ex["log"], "%s: same user32 calls" % label)
                        suite.run("GetThemeSysBool(%#x, %d, %r)" % (handle, bool_id, setup), "GetThemeSysBool",
                                  fixed(handle, bool_id), setup=setup, expected_difference=windows2000_flat_menu)
                    else:
                        suite.run("GetThemeSysBool(%#x, %d, %r)" % (handle, bool_id, setup), "GetThemeSysBool",
                                  fixed(handle, bool_id), setup=setup)
        for font_id in (800, 801, 802, 803, 804, 805, 806, 807):
            for output_label, output in out_pointers:
                for spi_error in (None, 5):
                    def font_case(em_, h=handle, f=font_id, o=output):
                        pointer = o(92)
                        return [h, f, pointer], ({"font": (pointer, 92)} if pointer >= 0x10000 else {})
                    suite.run("GetThemeSysFont(%#x, %d, %s, spi=%r)" % (handle, font_id, output_label, spi_error),
                              "GetThemeSysFont", font_case, setup={"spi_fails_with": spi_error})
        for output_label, output in out_pointers:
            suite.run("GetThemeSysInt(%#x, %s)" % (handle, output_label), "GetThemeSysInt",
                      lambda em_, h=handle, o=output: ([h, 1301, o(4)], {}))
            suite.run("GetThemeSysString(%#x, %s)" % (handle, output_label), "GetThemeSysString",
                      lambda em_, h=handle, o=output: ([h, 1401, o(64), 32], {}))

    # ---- the Classic* ordinals -----------------------------------------------------------------
    suite.run("#43 ClassicGetSystemMetrics", 43, fixed(5))
    suite.run("#44 ClassicSystemParametersInfoA", 44, lambda em_: ([0x1F, 60, out(60), 0], {}))
    suite.run("#45 ClassicSystemParametersInfoW", 45, lambda em_: ([0x1F, 92, out(92), 0], {}))
    def adjust_case(em_):
        pointer = em_.scratch(struct.pack("<4i", 10, 20, 110, 220))
        return [pointer, 0x00CF0000, 1, 0], {"rect": (pointer, 16)}
    suite.run("#46 ClassicAdjustWindowRectEx", 46, adjust_case)

    # ---- GetCurrentThemeName ---------------------------------------------------------------------
    buffers = (("NULL", lambda n: 0), ("bad", lambda n: BAD_POINTER), ("ok", lambda n: out(max(n, 1) * 2)))
    for name_label, name_buffer in buffers:
        for color_label, color_buffer in buffers:
            for size_label, size_buffer in buffers:
                for chars in (0, 260):
                    def name_case(em_, nb=name_buffer, cb=color_buffer, sb=size_buffer, n=chars):
                        pointers = [nb(n), cb(n), sb(n)]
                        outputs = {str(i): (p, max(n, 1) * 2) for i, p in enumerate(pointers) if p >= 0x10000}
                        return [pointers[0], n, pointers[1], n, pointers[2], n], outputs
                    suite.run("GetCurrentThemeName(%s, %s, %s, %d)" % (name_label, color_label, size_label, chars),
                              "GetCurrentThemeName", name_case)

    # ---- EnableTheming and the user's theme settings ------------------------------------------------
    luna = SYSTEM_ROOT + "\\Resources\\Themes\\Luna.msstyles"
    states = {
        "empty": {},
        "active-luna": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("1")),
                                   (THEME_MANAGER, "DllName", 2, wide("%SystemRoot%\\Resources\\Themes\\Luna.msstyles")),
                                   (THEME_MANAGER, "ColorName", 1, wide("NormalColor")),
                                   (THEME_MANAGER, "LoadedBefore", 1, wide("1")),
                                   (THEME_MANAGER, "LastUserLangID", 1, wide("1033"))]},
        "inactive-luna": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("0")),
                                     (THEME_MANAGER, "DllName", 1, wide(luna))]},
        "dllname-empty": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("0")), (THEME_MANAGER, "DllName", 1, wide(""))]},
        "hex-active": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("0x1")), (THEME_MANAGER, "DllName", 1, wide(luna))]},
        "policy-classic": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("1")), (THEME_MANAGER, "DllName", 1, wide(luna)),
                                      (THEME_MANAGER, "SizeName", 1, wide("NormalSize")),
                                      (POLICIES_SYSTEM, "SetVisualStyle", 1, wide(""))]},
        "policy-classic-inactive": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("0")),
                                               (POLICIES_SYSTEM, "SetVisualStyle", 1, wide(""))]},
        "policy-style": {"values": [(POLICIES_SYSTEM, "SetVisualStyle", 2, wide("%SystemRoot%\\Resources\\Themes\\Luna.msstyles")),
                                    (THEME_MANAGER, "ColorName", 1, wide("Metallic"))], "files": {luna.lower()}},
        "policy-style-same": {"values": [(POLICIES_SYSTEM, "SetVisualStyle", 1, wide(luna)),
                                         (THEME_MANAGER, "DllName", 1, wide(luna)),
                                         (THEME_MANAGER, "ColorName", 1, wide("Metallic"))], "files": {luna.lower()}},
        "policy-style-missing": {"values": [(POLICIES_SYSTEM, "SetVisualStyle", 1, wide("D:\\Gone\\No.msstyles"))]},
        "policy-relative": {"values": [(POLICIES_SYSTEM, "SetVisualStyle", 1, wide("Rel.msstyles"))],
                            "files": {"rel.msstyles"}},
        "appearance-modified": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("1")), (THEME_MANAGER, "DllName", 1, wide(luna)),
                                           (APPEARANCE, "Current", 1, wide("Windows Standard")),
                                           (APPEARANCE, "NewCurrent", 1, wide("Brick"))]},
        "appearance-same": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("1")),
                                       (APPEARANCE, "Current", 1, wide("Brick")), (APPEARANCE, "NewCurrent", 1, wide("Brick"))]},
        "remote-disabled": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("1")), (POLICIES_SYSTEM, "SetVisualStyle", 1, wide("")),
                                       (THEME_MANAGER + "\\Remote\\3", "Marker", 1, wide("x"))], "remote_session": 1},
        "remote-enabled": {"values": [(THEME_MANAGER, "ThemeActive", 1, wide("1")), (POLICIES_SYSTEM, "SetVisualStyle", 1, wide(""))],
                           "remote_session": 1},
        "no-hive": {"hive_opens": False},
    }
    for state_label, state in states.items():
        setup = dict(state)
        for enable in (0, 1, 2):
            suite.run("EnableTheming(%d) with %s" % (enable, state_label), "EnableTheming", fixed(enable), setup=setup)
    # The deliberate difference: under the policy, XP schedules themeui.dll's visual-style installer.
    install_values = [(THEME_MANAGER, "ThemeActive", 1, wide("1")), (POLICIES_SYSTEM, "SetVisualStyle", 1, wide("")),
                      (DEFAULT_STYLE_OFF, "InstallVisualStyle", 1, wide("%SystemRoot%\\Resources\\Themes\\Luna.msstyles")),
                      (RUN_ONCE, "Existing", 1, wide("x"))]

    def no_visual_style_installer(xp, ex, label):
        check(xp["result"] == ex["result"] == 0, "%s: S_OK on both" % label)
        xp_runonce = [entry for entry in xp["registry"] if entry[0].lower() == RUN_ONCE.lower() and entry[1] != "Existing"]
        ex_runonce = [entry for entry in ex["registry"] if entry[0].lower() == RUN_ONCE.lower() and entry[1] != "Existing"]
        check(len(xp_runonce) == 1 and "themeui.dll" in xp_runonce[0][3].decode("utf-16-le").lower(),
              "%s: XP schedules themeui.dll /InstallVS: %r" % (label, xp_runonce))
        check(ex_runonce == [], "%s: ExUxTheme schedules no visual-style installer: %r" % (label, ex_runonce))
        rest_xp = [e for e in xp["registry"] if e[0].lower() != RUN_ONCE.lower()]
        rest_ex = [e for e in ex["registry"] if e[0].lower() != RUN_ONCE.lower()]
        check(rest_xp == rest_ex, "%s: the theme settings are the same: %r / %r" % (label, rest_xp, rest_ex))
    suite.run("EnableTheming(1) under the policy with DefaultVisualStyleOff", "EnableTheming", fixed(1),
              setup={"values": install_values}, expected_difference=no_visual_style_installer)

    # ---- GetThemeDocumentationProperty -----------------------------------------------------------
    def themes_ini(body, bom=True):
        return (b"\xff\xfe" if bom else b"") + body.encode("utf-16-le")

    documentation_first = ("; ExWrapper test theme\r\n[documentation]\r\nDisplayName = ExWrapper Test\r\n"
                           "Author=Somebody Else  \r\n\r\n; a comment\r\nURL = http://example.invalid/x;y\r\n"
                           "  Version =\t1.0\r\n[ColorScheme.Blue]\r\nDisplayName = Blue\r\n")
    style_sections_first = ("[ColorScheme.NormalColor]\r\nDisplayName = Normal colour\r\nToolTip = Blue\r\n\r\n"
                            "[Size.NormalSize]\r\nDisplayName = Normal size\r\n[Subst.Test]\r\nSomething = Else\r\n"
                            "[documentation]\r\nDisplayName = After styles\r\nCompany = Them\r\n[Size.Other]\r\n")
    documentation_last = "[documentation]\r\nDisplayName = Last section\r\nAuthor = A\r\n"
    duplicate = "[documentation]\r\nAuthor = First\r\nauthor = Second\r\n[Size.X]\r\n"
    class_first = "[Button]\r\nBgType = BorderFill\r\n[documentation]\r\nDisplayName = X\r\n"
    no_section = "DisplayName = X\r\n[documentation]\r\n"
    bad_header = "[ColorScheme Blue]\r\nDisplayName = X\r\n[documentation]\r\nDisplayName = Y\r\n"
    bad_line = "[documentation]\r\nDisplayName X\r\nAuthor = Y\r\n[Size.A]\r\n"
    long_value = "[documentation]\r\nDescription = " + "D" * 300 + "\r\n[Size.A]\r\n"
    longest_line = "[documentation]\r\nDescription = " + "E" * (517 - 14) + "\r\nAuthor = after\r\n[Size.A]\r\n"
    theme_files = {
        "missing": None,
        "no-version": ThemeFile({("THEMES_INI", "THEMES_INI"): themes_ini(documentation_first)}),
        "version-2": ThemeFile(dict(packthem_version(2))),
        "version-size-4": ThemeFile({("PACKTHEM_VERSION", 1): struct.pack("<I", 3)}),
        "strings": ThemeFile(dict(packthem_version()), {5000: "Display from strings", 5003: "Author string",
                                                        5007: "A description that is rather long"}),
        "strings+ini": ThemeFile(theme_with_ini(themes_ini(documentation_first)),
                                 {5000: "Display from strings"}),
        "ini": ThemeFile(theme_with_ini(themes_ini(documentation_first))),
        "ini-nobom": ThemeFile(theme_with_ini(themes_ini(documentation_first, False))),
        "ini-odd": ThemeFile(theme_with_ini(themes_ini(documentation_first) + b"\x41")),
        "styles-first": ThemeFile(theme_with_ini(themes_ini(style_sections_first))),
        "doc-last": ThemeFile(theme_with_ini(themes_ini(documentation_last))),
        "duplicate": ThemeFile(theme_with_ini(themes_ini(duplicate))),
        "class-first": ThemeFile(theme_with_ini(themes_ini(class_first))),
        "no-section": ThemeFile(theme_with_ini(themes_ini(no_section))),
        "bad-header": ThemeFile(theme_with_ini(themes_ini(bad_header))),
        "bad-line": ThemeFile(theme_with_ini(themes_ini(bad_line))),
        "long-value": ThemeFile(theme_with_ini(themes_ini(long_value))),
        "longest-line": ThemeFile(theme_with_ini(themes_ini(longest_line))),
        "empty-ini": ThemeFile(theme_with_ini(b"\xff\xfe")),
        "spaces-ini": ThemeFile(theme_with_ini(themes_ini("  \r\n ; only\r\n"))),
    }
    properties = ("DisplayName", "displayname", "ToolTip", "Company", "Author", "Copyright", "URL", "Version",
                  "Description", "Unknown", "", "author")
    for file_label, theme in theme_files.items():
        path = "D:\\Themes\\%s.msstyles" % file_label
        setup = {"theme_files": {path.lower(): theme} if theme else {}}
        for property_name in properties:
            for chars in (0, 1, 6, 260):
                def doc_case(em_, path=path, property_name=property_name, chars=chars):
                    buffer = out(max(chars, 1) * 2 + 8, b"\xAB")
                    return [text(path), text(property_name), buffer, chars], {"value": (buffer, max(chars, 1) * 2 + 8)}
                suite.run("GetThemeDocumentationProperty(%s, %r, %d)" % (file_label, property_name, chars),
                          "GetThemeDocumentationProperty", doc_case, setup=setup)
    for label, arguments in (("bad name", lambda em_: ([BAD_POINTER, text("Author"), out(20), 10], {})),
                             ("bad property", lambda em_: ([text("D:\\x.msstyles"), BAD_POINTER, out(20), 10], {})),
                             ("bad buffer", lambda em_: ([text("D:\\x.msstyles"), text("Author"), BAD_POINTER, 10], {})),
                             ("NULL buffer 0", lambda em_: ([text("D:\\x.msstyles"), text("Author"), 0, 0], {}))):
        suite.run("GetThemeDocumentationProperty(%s)" % label, "GetThemeDocumentationProperty", arguments)

    # ---- DrawThemeIcon with a Common Controls 6.0 assembly installed ------------------------------
    # Both DLLs load Common Controls once per process and keep it, so this runs
    # in a fresh emulator whose first DrawThemeIcon finds version 6.0 (the
    # activation context from the DLL's manifest, DrawShadowText present).
    suite_v6 = Suite()
    for handle in (0, 0x00010001):
        for hdc in (0, HDC_CHILD):
            for image_list in (0, HIMAGELIST):
                suite_v6.run("DrawThemeIcon with Common Controls 6.0 (%#x, %#x, %#x)" % (handle, hdc, image_list),
                             "DrawThemeIcon",
                             lambda em_, h=handle, d=hdc, i=image_list:
                             ([h, d, 1, 1, em_.scratch(struct.pack("<4i", 0, 0, 16, 16)), i, 0], {}),
                             setup={"common_controls_v6": True})

    print("%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
