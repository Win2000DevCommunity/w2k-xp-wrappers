#!/usr/bin/env python3
"""
extend_pe_exports.py -- add forwarder exports to a PE image without disturbing
                        any of its existing exports or code.

This is the enabling tool for running Office 2010 (and other XP-era software) on
Windows 2000: the Office setup chain imports a handful of XP-only APIs by name
from the *system* kernel32.dll / user32.dll (GetModuleHandleExW, the interlocked
SList family, RtlCaptureStackBackTrace, IsWinEventHookInstalled, ...). Those DLLs
are "KnownDLLs", so they cannot be substituted per-application; the only way to
make the Windows loader resolve those imports is for the system DLL itself to
export the names. We already implement every one of those APIs in the ExWrapper
modules (ExKernel.dll / ExNtdll.dll / ExUser.dll), so here we add *forwarder*
exports to the system DLL -- an export whose body is the string "TargetDll.Func"
-- pointing at our implementation. When a program imports kernel32!GetModuleHandleExW,
the loader follows the forwarder into ExKernel.dll and binds our function. The
original DLL's code and every original export are left byte-for-byte intact.

How it works, and the one subtlety that matters:

  * A PE export is a forwarder (rather than a code entry point) iff its RVA in
    the Export Address Table (EAT) lies *inside* the range the data directory
    declares for the export section. System DLLs such as kernel32 already carry
    forwarder exports (e.g. to ntdll), whose forwarder strings live in the
    original export section. Because we relocate the export directory into a new
    section and repoint the [Export] data directory at it, those original
    forwarder strings would fall *outside* the new export range and be misread
    as code. So the tool detects every original forwarder (EAT RVA inside the
    original export range), copies its string into the new section, and repoints
    its EAT entry -- preserving original forwarders exactly.

  * The AddressOfNames table must stay sorted by name (the loader binary-searches
    it), so new names are merged into the sorted order with their ordinal-table
    entries kept parallel.

Everything new (the export directory struct, the full rebuilt EAT / name-pointer
/ ordinal tables, the copied and new forwarder strings, and the new name strings)
is placed in a single appended section; original name strings are referenced at
their original, still-valid RVAs. The PE checksum is recomputed.

  * A name can also be given to a function the DLL already exports by ORDINAL
    only, when a later Windows named it (Windows XP's comctl32 exports
    SetWindowSubclass by name, Windows 2000's only as ordinal 410): the new
    name-table entry points at the existing slot, whose code and ordinal stay
    the original's -- see extend()'s ordinal_names.

  * An addition can be a ROUTINE instead of a forwarder: machine code from the
    catalogue in tools/sysdll_routines.py (read its notes for why a few
    functions must be code inside the system DLL -- in-place interceptors such
    as Chromium's sandbox patch them). The routine is placed in the same new
    section, after the export directory's data and OUTSIDE the range the
    [Export] directory declares (inside it an export would be a forwarder), at
    a 16-byte boundary; its calls are resolved against this image's own
    exports; the section is then marked executable. Exports sharing a routine
    (ntdll's Nt and Zw names) share one copy, as in Windows XP's ntdll. An
    addition may also enter a routine at an offset inside it (a
    sysdll_routines.RoutineEntry: ntdll's KiFastSystemCallRet is Windows XP's
    fast system call block at +4).

  * An EXISTING export can be rerouted to a routine of the catalogue (ntdll's
    NtWaitForMultipleObjects, answered as Windows XP's kernel answers it): its
    name and ordinal stay, its export address becomes the routine's, and the
    routine's calls reach the export's original code -- see extend()'s
    reroutes.

Usage:
    extend_pe_exports.py <in.dll> <out.dll> name=Target.Func [name=Target.Func ...]
    (a spec "Name=#410" names the existing ordinal-only export 410; a spec
    "Name=routine:OpenProcessTokenEx" exports a routine of the catalogue, and
    "Name=routine:FastSystemCall+4" the entry 4 bytes into one)
e.g.
    extend_pe_exports.py kernel32.dll kernel32_ext.dll \\
        GetModuleHandleExW=ExKernel.GetModuleHandleExW \\
        RtlCaptureStackBackTrace=ExNtdll.RtlCaptureStackBackTrace
    extend_pe_exports.py comctl32.dll comctl32_ext.dll SetWindowSubclass=#410
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sysdll_routines import (CATALOGUE, ROUTINE_ALIGNMENT, SYSTEM_SERVICE_STUB_BYTES,   # noqa: E402
                             Routine, RoutineEntry, system_service_number)

# Section characteristics of the appended section: initialised, readable data
# (export tables and strings only), or -- when it also holds routines --
# code that may be executed as well.
SECTION_DATA = 0x40000040            # CNT_INITIALIZED_DATA | MEM_READ
SECTION_DATA_AND_CODE = 0x60000060   # + CNT_CODE | MEM_EXECUTE

# ---- little-endian field helpers ------------------------------------------
def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def p16(v):    return struct.pack("<H", v & 0xFFFF)
def p32(v):    return struct.pack("<I", v & 0xFFFFFFFF)


class PE:
    """A minimal, surgical PE reader/writer -- only the fields this tool needs."""

    def __init__(self, data):
        self.data = bytearray(data)
        d = self.data
        if d[0:2] != b"MZ":
            raise ValueError("not an MZ/PE image")
        self.e_lfanew = u32(d, 0x3C)
        if d[self.e_lfanew:self.e_lfanew + 4] != b"PE\0\0":
            raise ValueError("missing PE signature")
        self.fh = self.e_lfanew + 4                      # FILE_HEADER
        self.num_sections = u16(d, self.fh + 2)
        self.opt_size = u16(d, self.fh + 16)
        self.oh = self.fh + 20                           # OPTIONAL_HEADER
        magic = u16(d, self.oh)
        if magic != 0x10B:
            raise ValueError("only PE32 (32-bit) images are supported")
        self.section_align = u32(d, self.oh + 32)
        self.file_align = u32(d, self.oh + 36)
        self.size_of_image = u32(d, self.oh + 56)
        self.size_of_headers = u32(d, self.oh + 60)
        self.num_dirs = u32(d, self.oh + 92)
        self.dir_table = self.oh + 96                    # DataDirectory[0]
        self.sect_table = self.oh + self.opt_size        # section headers follow the optional header

    # -- data directory [index] = (rva, size) at bytes [dir+8*i : +8]
    def dir_entry(self, i):
        off = self.dir_table + 8 * i
        return u32(self.data, off), u32(self.data, off + 4)

    def set_dir_entry(self, i, rva, size):
        off = self.dir_table + 8 * i
        self.data[off:off + 8] = p32(rva) + p32(size)

    # -- section headers (40 bytes each): name, vsize, vaddr, rawsize, rawptr, ...
    def sections(self):
        out = []
        for i in range(self.num_sections):
            h = self.sect_table + 40 * i
            out.append({
                "hdr": h,
                "name": bytes(self.data[h:h + 8]),
                "vsize": u32(self.data, h + 8),
                "vaddr": u32(self.data, h + 12),
                "rawsize": u32(self.data, h + 16),
                "rawptr": u32(self.data, h + 20),
                "chars": u32(self.data, h + 36),
            })
        return out

    def export_table_size(self):
        """The number of slots in the export address table (NumberOfFunctions)."""
        exp_rva, _ = self.dir_entry(0)
        if exp_rva == 0:
            return 0
        return u32(self.data, self.rva_to_off(exp_rva) + 20)

    def rva_to_off(self, rva):
        """Map a virtual address to a file offset using the section table."""
        for s in self.sections():
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rawsize"]):
                return s["rawptr"] + (rva - s["vaddr"])
        raise ValueError("RVA 0x%x not in any section" % rva)

    def cstr_at_rva(self, rva):
        o = self.rva_to_off(rva)
        end = self.data.index(b"\0", o)
        return bytes(self.data[o:end])

    @staticmethod
    def align(v, a):
        return (v + a - 1) // a * a


def recompute_checksum(data):
    """Standard PE image checksum (as in CheckSumMappedFile)."""
    e_lfanew = u32(data, 0x3C)
    csum_off = e_lfanew + 4 + 20 + 64      # OptionalHeader.CheckSum
    saved = bytes(data[csum_off:csum_off + 4])
    data[csum_off:csum_off + 4] = b"\0\0\0\0"
    total = 0
    for i in range(0, len(data) & ~1, 2):
        total += u16(data, i)
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total + (total >> 16)) & 0xFFFF
    total = (total + len(data)) & 0xFFFFFFFF
    data[csum_off:csum_off + 4] = p32(total)
    return saved, total


def extend(in_path, out_path, additions, redirects=None, code_aliases=None, ordinal_names=None,
           append_from=None, reroutes=None):
    """additions: list of (export_name, target, ordinal) specs. target is a
        forwarder string "TargetDll.Func", or a sysdll_routines.Routine: the
        export is then that routine's code, placed in the new section (see the
        notes at the top) -- or a sysdll_routines.RoutineEntry: the export
        enters that routine at the entry's offset. ordinal None appends the
        export after the original table; a number pins it there.

    ordinal_names: list of (ordinal, name) -- give an export the DLL already has
        BY ORDINAL ONLY the name a later Windows gave the same function (Windows
        XP's comctl32 names SetWindowSubclass, which Windows 2000's exports only
        as ordinal 410). Nothing else changes: the export address table slot,
        its code and its ordinal stay the original's; only a name-table entry
        pointing at that slot is added, so GetProcAddress by the name and by the
        ordinal return the same address -- the layout of Windows XP's own DLL.
        The ordinal must hold code, must not be named yet, and the name must
        not be exported already.

    redirects: dict {existing_export_name: "TargetDll.Func"} -- repoint an export
        that ALREADY exists in this image at a forwarder into another DLL. Used to
        wrap a system DLL's own function with an Ex* module (e.g. advapi32's
        LsaLookupNames -> ExAdvapi.LsaLookupNames), so every caller of the system
        DLL transparently reaches the wrapper.

    code_aliases: list of (new_name, existing_name) or (new_name, existing_name,
        ordinal) -- publish a NEW export that points at existing_name's ORIGINAL
        code RVA. Pair this with a redirect of the same existing_name so the Ex*
        wrapper can still call the untouched original (via the alias) without
        recursing into itself. The alias RVA is captured before any redirect
        rewrites the export table.

        new_name may be None/'' to publish the alias as an ORDINAL-ONLY export
        (no name-pointer-table entry). This is strongly preferred when augmenting
        a system DLL that other binaries import by name with a compiled-in hint:
        adding a *named* export re-sorts the export name table, shifting the
        positions of existing names and so invalidating those stale import hints,
        which the Windows 2000 boot-time loader trusts -- mis-resolving every
        affected import (observed: services.exe's whole advapi32 Lsa* block). An
        ordinal-only alias leaves the name table byte-for-byte unchanged, so every
        hint stays valid. Pin it to a fixed `ordinal` safely above the DLL's real
        ordinal range so the wrapper can resolve it by number on every language/SP.

    reroutes: dict {existing_export_name: sysdll_routines.Routine} -- repoint an
        export that ALREADY exists in this image, as the image's own code, at a
        routine of the catalogue (placed in the new section like an addition's).
        The export keeps its name and ordinal; only its address changes. The
        routine's calls are resolved to the ORIGINAL code of the exports they
        name -- for the rerouted export itself, the code it had -- so the
        routine wraps the DLL's own function without loading anything. Exports
        sharing a routine (ntdll's Nt and Zw names) share one copy. An export
        whose code already lies in an appended section (an earlier
        augmentation's routine) is refused: rerouting it again would wrap the
        routine in itself."""
    redirects = redirects or {}
    reroutes = reroutes or {}
    code_aliases = code_aliases or []
    ordinal_names = ordinal_names or []
    # append_from: the size of the ORIGINAL DLL's export address table (the
    # pristine file's). Unpinned additions then continue the run the build
    # appends right after it -- the first free slots from there -- instead of
    # going after the highest ordinal in use, which may be a pinned alias far
    # above (kernel32's 1100..1136): an addition must stay in that run, which
    # tools/sysdll_recipe.py records as "any" (any free ordinal will do), not
    # as a pinned ordinal the installer would require free on every machine.
    pe = PE(open(in_path, "rb").read())
    d = pe.data

    exp_rva, exp_size = pe.dir_entry(0)
    if exp_rva == 0:
        raise ValueError("image has no export directory")
    e = pe.rva_to_off(exp_rva)

    # ---- read the existing export directory ----
    ord_base   = u32(d, e + 16)
    num_funcs  = u32(d, e + 20)      # size of the EAT
    num_names  = u32(d, e + 24)
    eat_rva    = u32(d, e + 28)
    names_rva  = u32(d, e + 32)
    ords_rva   = u32(d, e + 36)
    name_dll_rva = u32(d, e + 12)

    eat_off   = pe.rva_to_off(eat_rva)
    names_off = pe.rva_to_off(names_rva)
    ords_off  = pe.rva_to_off(ords_rva)

    orig_eat   = [u32(d, eat_off + 4 * i) for i in range(num_funcs)]
    orig_names = [u32(d, names_off + 4 * i) for i in range(num_names)]   # RVAs of name strings
    orig_ords  = [u16(d, ords_off + 2 * i) for i in range(num_names)]    # EAT indices

    # Fast lookup of existing names (to reject duplicates) and their EAT index.
    existing = set(pe.cstr_at_rva(r).decode("latin1") for r in orig_names)
    name_to_idx = {}
    for nrva, nidx in zip(orig_names, orig_ords):
        name_to_idx[pe.cstr_at_rva(nrva).decode("latin1")] = nidx
    for nm, _, _ in additions:
        if nm and nm in existing:
            raise ValueError("export already present: %s" % nm)

    # The sections earlier augmentations appended (".exfwd"): code there is an
    # ExWrapper routine, never the DLL's own.
    appended_ranges = [(section["vaddr"], section["vaddr"] + max(section["vsize"], section["rawsize"]))
                       for section in pe.sections() if section["name"].startswith(b".exfwd")]

    def in_appended_section(rva):
        return any(start <= rva < end for start, end in appended_ranges)

    def own_code_rva(export_name):
        """The RVA of this image's own code for an export a routine calls: it
        must be an original export holding code (not a forwarder, not empty,
        not an earlier augmentation's routine)."""
        if export_name not in name_to_idx:
            raise ValueError("a routine calls %s, which this image does not export" % export_name)
        rva = orig_eat[name_to_idx[export_name]]
        if rva == 0 or exp_rva <= rva < exp_rva + exp_size or in_appended_section(rva):
            raise ValueError("a routine calls %s, which is not the image's own code" % export_name)
        return rva

    def own_service_number(export_name):
        """The system-service number this image's own stub for an export loads
        (a routine that enters the kernel itself uses it): the export must be
        the image's own code and exactly a Windows 2000 system-service stub."""
        rva = own_code_rva(export_name)
        offset = pe.rva_to_off(rva)
        number = system_service_number(bytes(d[offset:offset + SYSTEM_SERVICE_STUB_BYTES]))
        if number is None:
            raise ValueError("a routine enters the kernel as %s does, which is not a Windows 2000 "
                             "system-service stub in this image" % export_name)
        return number

    def refuse_unresolvable(routine):
        """Every call and service number of a routine must resolve here --
        checked before anything is written."""
        for _, called in routine.calls:
            own_code_rva(called)
        for _, service in routine.services:
            own_service_number(service)

    for nm, target, _ in additions:
        if isinstance(target, Routine):
            refuse_unresolvable(target)
        elif isinstance(target, RoutineEntry):
            refuse_unresolvable(target.routine)
        elif not isinstance(target, str):
            raise ValueError("addition %s: the target is neither a forwarder nor a routine" % nm)
    # Names for ordinal-only exports: the slot must hold the DLL's own code and
    # carry no name yet; the name must be new (and given only once).
    named_slots = set(orig_ords)
    ordinal_names_planned = []             # (name, eat_index)
    for ordinal, nm in ordinal_names:
        idx = ordinal - ord_base
        if not 0 <= idx < num_funcs or orig_eat[idx] == 0:
            raise ValueError("ordinal %d to be named %s is not exported" % (ordinal, nm))
        if exp_rva <= orig_eat[idx] < exp_rva + exp_size:
            raise ValueError("ordinal %d to be named %s is a forwarder, not code" % (ordinal, nm))
        if idx in named_slots:
            raise ValueError("ordinal %d already has a name (wanted %s)" % (ordinal, nm))
        if nm in existing or any(nm == other for other, _, _ in additions):
            raise ValueError("export already present: %s" % nm)
        named_slots.add(idx)
        existing.add(nm)
        ordinal_names_planned.append((nm, idx))
    for nm in redirects:
        if nm not in name_to_idx:
            raise ValueError("redirect target is not an existing export: %s" % nm)
    for nm, routine in reroutes.items():
        if not isinstance(routine, Routine):
            raise ValueError("reroute of %s: the target is not a routine" % nm)
        if nm in redirects:
            raise ValueError("%s is both redirected and rerouted" % nm)
        own_code_rva(nm)                             # the export must be the image's own code
        refuse_unresolvable(routine)
    # Capture each code-alias's ORIGINAL RVA now, before any redirect rewrites the
    # EAT, so the alias keeps pointing at the untouched original function.
    alias_specs = []                       # (new_name_or_None, original_rva, ordinal_or_None)
    for spec in code_aliases:
        new_name, src = spec[0], spec[1]
        alias_ord = spec[2] if len(spec) > 2 else None
        if src not in name_to_idx:
            raise ValueError("code-alias source is not an existing export: %s" % src)
        if new_name and new_name in existing:
            raise ValueError("code-alias name already present: %s" % new_name)
        alias_specs.append((new_name, orig_eat[name_to_idx[src]], alias_ord))

    # ---- plan each addition's EAT slot ----
    # An addition may pin a specific ordinal (e.g. msi.dll ordinal 264, which
    # Office imports by number): its slot is ordinal - Base, and the EAT is grown
    # with empty (0) slots to cover it. An addition with no pinned ordinal is
    # appended after the originals. A *named* addition also gets a name-table
    # entry; an ordinal-only addition (empty name) is reachable solely by ordinal.
    planned = []                       # (name, target, eat_index)
    append_idx = num_funcs if append_from is None else append_from
    max_idx = num_funcs - 1
    # A pinned ordinal must be free: an EAT slot that already holds an export
    # (an earlier augmentation's addition or alias among them) would be
    # overwritten silently, leaving that export's NAME pointing at the new
    # target -- e.g. a Cred* forwarder turned into a CryptoAPI routine. Two
    # pins of this run may not share an ordinal either.
    pinned_indices = set()

    def claim_pinned(ordinal, what):
        idx = ordinal - ord_base
        if idx < 0:
            raise ValueError("%s ordinal %d is below the export Base %d" % (what, ordinal, ord_base))
        if (idx < num_funcs and orig_eat[idx] != 0) or idx in pinned_indices:
            raise ValueError("%s ordinal %d is already used in this image" % (what, ordinal))
        pinned_indices.add(idx)
        return idx

    # Pinned slots first (additions, then aliases), so that the appended ones
    # -- placed after the original EAT -- can step around every pinned slot.
    pinned_addition = {i: claim_pinned(spec[2], "addition")
                       for i, spec in enumerate(additions) if spec[2] is not None}
    pinned_alias = {i: claim_pinned(spec[2], "code-alias")
                    for i, spec in enumerate(alias_specs) if spec[2] is not None}

    def next_appended_slot():
        nonlocal append_idx
        while append_idx in pinned_indices or (append_idx < num_funcs and orig_eat[append_idx] != 0):
            append_idx += 1
        idx = append_idx
        append_idx += 1
        return idx

    for i, (nm, target, ordinal) in enumerate(additions):
        idx = pinned_addition[i] if i in pinned_addition else next_appended_slot()
        planned.append((nm, target, idx))
        if idx > max_idx:
            max_idx = idx

    # Each code alias gets an EAT slot holding the original RVA -- at a pinned
    # ordinal when given (the EAT grows to reach it), otherwise appended.
    alias_planned = []                     # (new_name_or_None, original_rva, eat_index)
    for i, (new_name, orig_rva, alias_ord) in enumerate(alias_specs):
        idx = pinned_alias[i] if i in pinned_alias else next_appended_slot()
        alias_planned.append((new_name, orig_rva, idx))
        if idx > max_idx:
            max_idx = idx

    # ---- plan the new section's contents ----
    # We lay the blob out as: [dir][EAT][name ptrs][ordinals][strings].
    # The strings area holds: copies of original forwarder strings (so they stay
    # inside the new export range), the new forwarder strings, and the new names.
    new_func_count = max_idx + 1
    new_name_count = (num_names + sum(1 for nm, _, _ in additions if nm)
                      + sum(1 for nm, _, _ in alias_planned if nm)   # ordinal-only aliases add no name
                      + len(ordinal_names_planned))

    dir_sz   = 40
    eat_sz   = new_func_count * 4
    nptr_sz  = new_name_count * 4
    ord_sz   = new_name_count * 2
    tables_sz = dir_sz + eat_sz + nptr_sz + ord_sz
    # String area starts after the tables.
    strings = bytearray()
    str_base_off = tables_sz          # offset of strings within the blob

    # Place the new section's RVA/offset now so we can compute absolute RVAs.
    secs = pe.sections()
    last = max(secs, key=lambda s: s["vaddr"] + s["vsize"])
    new_vaddr = PE.align(last["vaddr"] + last["vsize"], pe.section_align)
    end_raw = max(s["rawptr"] + s["rawsize"] for s in secs)
    # Place the new section's raw data strictly after ALL existing file content,
    # not merely after the last section. Some system DLLs (kernel32 among them)
    # carry trailing bytes past the final section's raw data -- notably an
    # IMAGE_DEBUG_MISC record (the "....dbg" symbol-file pointer) that the Debug
    # data directory references by file offset. Aligning only to the last section
    # would overwrite that record; aligning past the whole file preserves it.
    new_raw = PE.align(max(end_raw, len(d)), pe.file_align)

    def add_string(bs):
        """Append a NUL-terminated string to the string area; return its RVA."""
        off = str_base_off + len(strings)
        strings.extend(bs)
        strings.append(0)
        return new_vaddr + off

    # New EAT: new_func_count slots. Originals are relocated (forwarder strings
    # copied into the new section), any slots grown past the originals start empty
    # (0 = no export at that ordinal), and each addition's forwarder string is
    # placed at its planned slot.
    new_eat = [0] * new_func_count
    for i, rva in enumerate(orig_eat):
        if exp_rva <= rva < exp_rva + exp_size:
            # Original forwarder: copy its string into the new section so it
            # stays within the (relocated) export range, then repoint.
            new_eat[i] = add_string(pe.cstr_at_rva(rva))
        else:
            new_eat[i] = rva                       # code RVA (or 0): unchanged

    # New names/ordinals: the originals, plus a name-table entry for each *named*
    # addition, kept sorted so the loader can binary-search by name.
    merged = []
    for rva, idx in zip(orig_names, orig_ords):
        merged.append((pe.cstr_at_rva(rva), rva, idx))   # (name, name_rva, eat_index)
    routine_slots = []                     # (eat_index, Routine, entry offset): set once the code is placed
    for nm, target, idx in planned:
        if isinstance(target, Routine):
            routine_slots.append((idx, target, 0))
        elif isinstance(target, RoutineEntry):
            routine_slots.append((idx, target.routine, target.offset))
        else:
            new_eat[idx] = add_string(target.encode("latin1"))    # forwarder string
        if nm:
            name_rva = add_string(nm.encode("latin1"))
            merged.append((nm.encode("latin1"), name_rva, idx))
    # Code aliases: an export whose EAT slot holds the original code RVA. A named
    # alias also gets a name-table entry; an ordinal-only alias (new_name None/'')
    # gets none, leaving the name table -- and thus every import hint -- untouched.
    for new_name, orig_rva, idx in alias_planned:
        new_eat[idx] = orig_rva                               # untouched original
        if new_name:
            name_rva = add_string(new_name.encode("latin1"))
            merged.append((new_name.encode("latin1"), name_rva, idx))
    # Names for ordinal-only exports: a name-table entry for the existing slot
    # (its EAT entry, copied above, is not touched).
    for nm, idx in ordinal_names_planned:
        name_rva = add_string(nm.encode("latin1"))
        merged.append((nm.encode("latin1"), name_rva, idx))
    # Redirects: repoint an EXISTING export's slot at a forwarder string. Its name
    # entry is unchanged (still points at this slot), so every caller now reaches
    # the forwarder target. Done last so it overrides the original RVA copied above.
    for nm, target in redirects.items():
        new_eat[name_to_idx[nm]] = add_string(target.encode("latin1"))
    # Reroutes: repoint an EXISTING code export's slot at a routine, placed with
    # the additions' routines below (its calls were resolved against orig_eat,
    # the code the export had).
    for nm, routine in reroutes.items():
        routine_slots.append((name_to_idx[nm], routine, 0))
    merged.sort(key=lambda t: t[0])                # loader binary-searches by name

    # ---- place the routines ----
    # The export data ends here; the [Export] directory covers exactly it. The
    # routines follow, each at a 16-byte boundary and outside that range, so
    # their export entries read as code. Exports sharing a routine share one
    # copy (ntdll's Nt and Zw names, as in Windows XP's ntdll).
    export_data_size = tables_sz + len(strings)
    routine_area = bytearray()                     # padding + routines, after the export data
    placed_routines = {}                           # routine name -> RVA
    for idx, routine, entry_offset in routine_slots:
        if routine.name not in placed_routines:
            offset = PE.align(export_data_size + len(routine_area), ROUTINE_ALIGNMENT)
            routine_area += b"\0" * (offset - export_data_size - len(routine_area))
            routine_rva = new_vaddr + offset
            routine_area += routine.resolved(routine_rva, own_code_rva, own_service_number)
            placed_routines[routine.name] = routine_rva
        new_eat[idx] = placed_routines[routine.name] + entry_offset

    # ---- serialize the blob ----
    blob = bytearray(tables_sz) + strings
    # Export directory (characteristics, timestamp, versions copied from original).
    blob[0:4]   = d[e:e + 4]                        # Characteristics
    blob[4:8]   = d[e + 4:e + 8]                    # TimeDateStamp
    blob[8:12]  = d[e + 8:e + 12]                   # Major/Minor version
    blob[12:16] = p32(name_dll_rva)                 # Name (DLL name, original RVA)
    blob[16:20] = p32(ord_base)                     # Base (ordinal base)
    eat_abs   = new_vaddr + dir_sz
    nptr_abs  = eat_abs + eat_sz
    ord_abs   = nptr_abs + nptr_sz
    blob[20:24] = p32(new_func_count)               # NumberOfFunctions
    blob[24:28] = p32(new_name_count)               # NumberOfNames
    blob[28:32] = p32(eat_abs)                      # AddressOfFunctions
    blob[32:36] = p32(nptr_abs)                     # AddressOfNames
    blob[36:40] = p32(ord_abs)                      # AddressOfNameOrdinals
    for i, rva in enumerate(new_eat):
        blob[dir_sz + 4 * i:dir_sz + 4 * i + 4] = p32(rva)
    for i, (_, name_rva, eat_index) in enumerate(merged):
        off_nptr = dir_sz + eat_sz + 4 * i           # name-pointer table slot i
        blob[off_nptr:off_nptr + 4] = p32(name_rva)
        off_ord = dir_sz + eat_sz + nptr_sz + 2 * i  # parallel ordinal table slot i
        blob[off_ord:off_ord + 2] = p16(eat_index)   # index into EAT (NOT incl. base)
    blob += routine_area                             # after the export data (see above)

    blob_vsize = len(blob)
    blob_raw = PE.align(blob_vsize, pe.file_align)

    # ---- append the section header, reusing the header slack ----
    # The PE format requires the section headers to be contiguous, so the new
    # 40-byte header must go immediately after the existing section table and still
    # fit within SizeOfHeaders (i.e. before the first section's raw data).
    first_raw = min(s["rawptr"] for s in secs)
    new_hdr = pe.sect_table + 40 * pe.num_sections
    if new_hdr + 40 > first_raw:
        raise ValueError("no header slack for an extra section header")

    # That slack is not necessarily unused. In several system DLLs (kernel32,
    # user32, ...) the IMAGE_BOUND_IMPORT table lives right here, immediately after
    # the section table -- its data-directory "RVA" is really a file offset into the
    # headers. Our new header would overwrite those descriptors, and because
    # kernel32 is bound to ntdll the boot-time loader would then walk corrupted
    # bound-import records and hang at the "Starting up..." splash. Bound imports
    # are only a load-time optimisation, so when the table overlaps the bytes we are
    # about to claim we drop the directory -- the loader then snaps the imports the
    # ordinary way. Any *other* data directory overlapping the header slack is
    # unexpected, so we fail loudly rather than corrupt it.
    for di in range(pe.num_dirs):
        drva, dsz = pe.dir_entry(di)
        if dsz and drva < new_hdr + 40 and new_hdr < drva + dsz:
            if di == 11:                     # IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT
                pe.set_dir_entry(11, 0, 0)
            else:
                raise ValueError(
                    "new section header would overlap data directory %d "
                    "(rva/off 0x%x size 0x%x)" % (di, drva, dsz))

    d[new_hdr:new_hdr + 40] = (
        b".exfwd\0\0"                               # section name (8 bytes)
        + p32(blob_vsize)                           # VirtualSize
        + p32(new_vaddr)                            # VirtualAddress
        + p32(blob_raw)                             # SizeOfRawData
        + p32(new_raw)                              # PointerToRawData
        + p32(0) + p32(0)                           # relocs / linenums
        + p16(0) + p16(0)                           # counts
        + p32(SECTION_DATA_AND_CODE if routine_area else SECTION_DATA)
    )
    d[pe.fh + 2:pe.fh + 4] = p16(pe.num_sections + 1)
    new_size_of_image = PE.align(new_vaddr + blob_vsize, pe.section_align)
    d[pe.oh + 56:pe.oh + 60] = p32(new_size_of_image)

    # Repoint the [Export] data directory at the relocated directory + tables +
    # strings, so every forwarder RVA (original and new) is inside the range --
    # and no routine is (an export inside the range is read as a forwarder).
    pe.set_dir_entry(0, new_vaddr, export_data_size)

    # Grow the file and lay the blob at new_raw.
    if len(d) < new_raw:
        d.extend(b"\0" * (new_raw - len(d)))
    d[new_raw:new_raw + len(blob)] = blob
    if len(d) < new_raw + blob_raw:
        d.extend(b"\0" * (new_raw + blob_raw - len(d)))

    # Bump IMAGE_FILE_HEADER.TimeDateStamp so this augmented DLL no longer matches
    # the timestamp that dependent binaries recorded when they were *bound* to the
    # pristine DLL. Windows 2000's own system EXEs/DLLs (services.exe among them)
    # ship with a bound-import table: a pre-snapped IAT plus the exporting DLL's
    # build timestamp. At load the loader trusts that pre-snapped IAT verbatim --
    # never consulting the export table -- whenever the DLL's actual TimeDateStamp
    # still matches. A bound caller would therefore keep calling the ORIGINAL
    # function and never see our forwarder (observed: services.exe's bound
    # advapi32!LsaLookupNames reaching the stock routine, not ExAdvapi). Changing
    # the timestamp invalidates every stale binding, so the loader re-snaps those
    # imports by name and the forwarders take effect -- exactly as a real DLL
    # update (hotfix/service pack) invalidates bindings. +1 is sufficient and
    # keeps the value a plausible build date.
    tds_off = pe.fh + 4
    old_tds = u32(d, tds_off)
    d[tds_off:tds_off + 4] = p32((old_tds + 1) & 0xFFFFFFFF)

    recompute_checksum(d)
    open(out_path, "wb").write(d)
    return new_func_count, new_name_count


def main(argv):
    if len(argv) < 4:
        sys.stderr.write(__doc__)
        return 2
    in_path, out_path = argv[1], argv[2]
    # Each spec is "Name=Target.Func" or "Name@Ordinal=Target.Func". The optional
    # @Ordinal pins the export to a specific ordinal (the EAT is grown to reach
    # it); Name may be empty for an ordinal-only export ("@264=Target.Func").
    # "Name=#Ordinal" names an existing ordinal-only export instead, and
    # "Name=routine:RoutineName" exports a routine of tools/sysdll_routines.py.
    additions = []
    ordinal_names = []
    for spec in argv[3:]:
        lhs, target = spec.split("=", 1)
        if target.startswith("#"):
            ordinal_names.append((int(target[1:]), lhs))
            continue
        if target.startswith("routine:"):
            routine_name, _, entry_offset = target[len("routine:"):].partition("+")
            if routine_name not in CATALOGUE:
                raise SystemExit("no routine %s in tools/sysdll_routines.py" % routine_name)
            target = CATALOGUE[routine_name]
            if entry_offset:
                target = RoutineEntry(target, int(entry_offset, 0))
        if "@" in lhs:
            name, ordstr = lhs.split("@", 1)
            ordinal = int(ordstr)
        else:
            name, ordinal = lhs, None
        additions.append((name, target, ordinal))
    nf, nn = extend(in_path, out_path, additions, ordinal_names=ordinal_names)
    routines = sum(1 for _, target, _ in additions if isinstance(target, (Routine, RoutineEntry)))
    print("wrote %s: %d exports (%d named), added %d forwarder(s) and %d routine export(s), "
          "named %d ordinal-only export(s)"
          % (out_path, nf, nn, len(additions) - routines, routines, len(ordinal_names)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
