#!/usr/bin/env python3
"""Which functions of Windows' system DLLs came after Windows XP, and with which Windows.

Writes modules/exspoof/exspoof_newerfunctions.c, the table by which ExSpoof
tells the oldest Windows a program can run on from what the program imports
(modules/exspoof/exspoof_needs.c). A program built with MinGW, for example,
says "Windows NT 4.0" in its file header whatever it calls.

    python3 tools/newer_windows_functions.py METADATA --windows-xp FOLDER ... [--windows-vista FOLDER ...]

METADATA is Microsoft's description of the Windows API for other languages, the
file Windows.Win32.winmd or the NuGet package it comes in
(Microsoft.Windows.SDK.Win32Metadata). It names every documented function with
its DLL and the oldest Windows that has it. Two things are wrong or missing in
it, and are put right here:

  * for some functions the documentation has forgotten the older Windows. What
    the DLLs of Windows XP SP3 export (--windows-xp: its system32 folder, and the
    folder of Common Controls 6.0 in WinSxS) is not newer, whatever the
    documentation says;
  * some functions have no version, are not documented, or are said to be newer
    than they are (inet_pton: "Windows 8.1"). What a DLL of Windows Vista exports
    (--windows-vista: a folder with those of its DLLs that Windows XP has, too)
    and that of Windows XP SP3 does not came with Vista.

Only the names of functions and the numbers of versions get into the table. The
libraries that did not exist before are listed below by hand: the documentation
does not say when a file came, and some of them could be installed on Windows XP.
"""
import argparse
import os
import re
import struct
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from function_inventory import PortableExecutable, REPO_DIR   # noqa: E402

OUTPUT = os.path.join(REPO_DIR, 'modules', 'exspoof', 'exspoof_newerfunctions.c')

# The metadata's names for versions -> (major, minor). A later Windows 10 is Windows 10.
VERSIONS = {
    'windows5.0': (5, 0), 'windowsserver2000': (5, 0), 'windows5.1.2600': (5, 1), 'windowsserver2003': (5, 2),
    'windows6.0.6000': (6, 0), 'windowsserver2008': (6, 0), 'windows6.1': (6, 1), 'windowsserver2008R2': (6, 1),
    'windows8.0': (6, 2), 'windowsserver2012': (6, 2), 'windows8.1': (6, 3), 'windowsserver2012R2': (6, 3),
}
WINDOWS_10 = (10, 0)
WINDOWS_VISTA = (6, 0)

# Libraries for servers' administration, which no program for a desktop imports,
# and those of which a newer version could be installed on Windows XP (Windows
# Installer 4.5, the imaging component).
LIBRARIES_LEFT_OUT = {'msi.dll', 'windowscodecs.dll', 'clusapi.dll', 'resutils.dll', 'dhcpsapi.dll', 'ntdsapi.dll', 'dsparse.dll', 'ntlanman.dll',
                      'davclnt.dll', 'vssapi.dll', 'advpack.dll', 'faultrep.dll', 'schannel.dll', 'eappcfg.dll',
                      'eappprxy.dll', 'p2p.dll', 'sfc.dll'}

# Libraries that came with a Windows newer than XP. Not here: what programs could
# bring to Windows XP themselves (GDI+, the runtime libraries, WinUSB, normaliz.dll
# of Internet Explorer 7, propsys.dll of Windows Search, the .NET Framework's and the
# imaging component's libraries).
NEWER_LIBRARIES = {
    (6, 0): 'avrt.dll bcrypt.dll clfsw32.dll cscapi.dll d3d10.dll d3d10_1.dll d3d10core.dll dhcpcsvc6.dll dwmapi.dll '
            'dxgi.dll dxva2.dll evr.dll firewallapi.dll fwpuclnt.dll fxsutility.dll ktmw32.dll magnification.dll mf.dll '
            'mfplat.dll mmdevapi.dll ncrypt.dll ndfapi.dll nsi.dll qwave.dll rstrtmgr.dll slc.dll slcext.dll slwga.dll '
            'taskschd.dll tbs.dll tdh.dll txfw32.dll wecapi.dll wer.dll wevtapi.dll wlanui.dll wscapi.dll wsdapi.dll',
    (6, 1): 'bcryptprimitives.dll cryptxml.dll d2d1.dll d3d11.dll drt.dll dwrite.dll elscore.dll kernelbase.dll '
            'mfplay.dll mfreadwrite.dll peerdist.dll sas.dll sechost.dll sspicli.dll virtdisk.dll webservices.dll '
            'winbio.dll xpsprint.dll',
    (6, 2): 'bluetoothapis.dll combase.dll dcomp.dll fhsvcctl.dll mi.dll msajapi.dll ninput.dll wcmapi.dll websocket.dll '
            'xaudio2_8.dll xinput1_4.dll',
    (6, 3): 'mdmregistration.dll rtworkq.dll shcore.dll',
    (10, 0): 'amsi.dll cldapi.dll coremessaging.dll d3d12.dll diagnosticdataquery.dll dxcore.dll efswrt.dll '
             'gameinput.dll hrtfapo.dll projectedfslib.dll tokenbinding.dll webauthn.dll winhvplatform.dll wldp.dll',
}

WINDOWS_NAMES = {(5, 2): 'Windows Server 2003', (6, 0): 'Windows Vista', (6, 1): 'Windows 7', (6, 2): 'Windows 8',
                 (6, 3): 'Windows 8.1', (10, 0): 'Windows 10'}


class Metadata:
    """The imported functions of a .NET metadata file (ECMA-335, partition II), with the
    text of the attribute SupportedOSPlatform on each. Only the tables needed for that
    are read."""

    TYPE_REF, TYPE_DEF, FIELD, METHOD, PARAM, MEMBER_REF = 1, 2, 4, 6, 8, 0x0A
    CUSTOM_ATTRIBUTE, MODULE_REF, IMPL_MAP = 0x0C, 0x1A, 0x1C

    def __init__(self, data):
        self.data = data
        pe = self._u32(0x3C)
        optional = pe + 24
        directories = optional + (96 if self._u16(optional) == 0x10B else 112)
        section_table = optional + self._u16(pe + 20)
        self.sections = [struct.unpack_from('<8sIIII', data, section_table + 40 * i) for i in range(self._u16(pe + 6))]
        root = self._offset(self._u32(self._offset(self._u32(directories + 14 * 8)) + 8))
        self._read_streams(root)
        self._read_tables()

    def _u16(self, offset):
        return struct.unpack_from('<H', self.data, offset)[0]

    def _u32(self, offset):
        return struct.unpack_from('<I', self.data, offset)[0]

    def _offset(self, rva):
        for _, virtual_size, address, raw_size, raw_offset in self.sections:
            if address <= rva < address + max(virtual_size, raw_size):
                return rva - address + raw_offset
        raise ValueError('address %#x lies in no section' % rva)

    def _read_streams(self, root):
        position = root + 16 + self._u32(root + 12)
        count = self._u16(position + 2)
        position += 4
        streams = {}
        for _ in range(count):
            offset = self._u32(position)
            end = self.data.index(b'\0', position + 8)
            streams[self.data[position + 8:end]] = root + offset
            position += 8 + ((end - position - 8) // 4 + 1) * 4
        self.tables_at = streams.get(b'#~') or streams[b'#-']
        self.strings_at, self.blobs_at = streams[b'#Strings'], streams[b'#Blob']

    def _read_tables(self):
        heap_sizes = self.data[self.tables_at + 6]
        valid = struct.unpack_from('<Q', self.data, self.tables_at + 8)[0]
        self.rows = {}
        position = self.tables_at + 24
        for table in range(64):
            if valid >> table & 1:
                self.rows[table] = self._u32(position)
                position += 4
        string, guid, blob = (4 if heap_sizes & bit else 2 for bit in (1, 2, 4))

        def index(table):
            return 4 if self.rows.get(table, 0) > 0xFFFF else 2

        def coded(bits, *tables):
            return 4 if max(self.rows.get(table, 0) for table in tables) >= 1 << (16 - bits) else 2

        self.string_size, self.blob_size = string, blob
        self.scope_size = coded(2, 0, 0x1A, 0x23, 1)
        self.type_size = coded(2, 2, 1, 0x1B)
        self.member_parent_size = coded(3, 2, 1, 0x1A, 6, 0x1B)
        self.attribute_parent_size = coded(5, 6, 4, 1, 2, 8, 9, 0x0A, 0, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23,
                                           0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B)
        self.attribute_type_size = coded(3, 6, 0x0A)
        self.forwarded_size = coded(1, 4, 6)
        self.index = index
        constant, marshal, security = coded(2, 4, 8, 0x17), coded(1, 4, 8), coded(2, 2, 6, 0x20)
        self.row_size = {
            0: 2 + string + 3 * guid, 1: self.scope_size + 2 * string,
            2: 4 + 2 * string + self.type_size + index(4) + index(6), 3: index(4), 4: 2 + string + blob, 5: index(6),
            6: 8 + string + blob + index(8), 7: index(8), 8: 4 + string, 9: index(2) + self.type_size,
            0x0A: self.member_parent_size + string + blob, 0x0B: 2 + constant + blob,
            0x0C: self.attribute_parent_size + self.attribute_type_size + blob, 0x0D: marshal + blob,
            0x0E: 2 + security + blob, 0x0F: 6 + index(2), 0x10: 4 + index(4), 0x11: blob, 0x12: index(2) + index(0x14),
            0x13: index(0x14), 0x14: 2 + string + self.type_size, 0x15: index(2) + index(0x17), 0x16: index(0x17),
            0x17: 2 + string + blob, 0x18: 2 + index(6) + coded(1, 0x14, 0x17), 0x19: index(2) + 2 * coded(1, 6, 0x0A),
            0x1A: string, 0x1B: blob, 0x1C: 2 + self.forwarded_size + string + index(0x1A),
        }
        self.table_at = {}
        for table in sorted(self.rows):
            self.table_at[table] = position
            if table not in self.row_size:
                break
            position += self.row_size[table] * self.rows[table]

    def _row(self, table, number):
        return self.table_at[table] + self.row_size[table] * (number - 1)

    def _number(self, offset, size):
        return self._u16(offset) if size == 2 else self._u32(offset)

    def _string(self, offset):
        start = self.strings_at + self._number(offset, self.string_size)
        return self.data[start:self.data.index(b'\0', start)].decode()

    def _blob(self, offset):
        at = self.blobs_at + self._number(offset, self.blob_size)
        first = self.data[at]
        if first < 0x80:
            return self.data[at + 1:at + 1 + first]
        if first < 0xC0:
            return self.data[at + 2:at + 2 + ((first & 0x3F) << 8 | self.data[at + 1])]
        length = (first & 0x1F) << 24 | self.data[at + 1] << 16 | self.data[at + 2] << 8 | self.data[at + 3]
        return self.data[at + 4:at + 4 + length]

    def _version_constructors(self):
        """The rows of MemberRef and of MethodDef that are the attribute's constructor."""
        references, own = set(), set()
        for number in range(1, self.rows.get(self.MEMBER_REF, 0) + 1):
            parent = self._number(self._row(self.MEMBER_REF, number), self.member_parent_size)
            if parent & 7 == 1:
                name = self._string(self._row(self.TYPE_REF, parent >> 3) + self.scope_size)
            elif parent & 7 == 0:
                name = self._string(self._row(self.TYPE_DEF, parent >> 3) + 4)
            else:
                continue
            if 'SupportedOSPlatform' in name:
                references.add(number)
        methods_at = 4 + 2 * self.string_size + self.type_size + self.index(self.FIELD)
        for number in range(1, self.rows[self.TYPE_DEF] + 1):
            row = self._row(self.TYPE_DEF, number)
            if 'SupportedOSPlatform' in self._string(row + 4):
                size = self.index(self.METHOD)
                first = self._number(row + methods_at, size)
                last = (self._number(self._row(self.TYPE_DEF, number + 1) + methods_at, size)
                        if number < self.rows[self.TYPE_DEF] else self.rows[self.METHOD] + 1)
                own.update(range(first, last))
        return references, own

    def functions(self):
        """(DLL in lower case, name, the attribute's text or '') of every imported function."""
        references, own = self._version_constructors()
        version_of = {}
        for number in range(1, self.rows[self.CUSTOM_ATTRIBUTE] + 1):
            row = self._row(self.CUSTOM_ATTRIBUTE, number)
            parent = self._number(row, self.attribute_parent_size)
            kind = self._number(row + self.attribute_parent_size, self.attribute_type_size)
            if parent & 0x1F != 0 or not (kind & 7 == 3 and kind >> 3 in references or kind & 7 == 2 and kind >> 3 in own):
                continue
            value = self._blob(row + self.attribute_parent_size + self.attribute_type_size)
            version_of[parent >> 5] = value[3:3 + value[2]].decode()      # after the prolog, a counted string
        for number in range(1, self.rows[self.IMPL_MAP] + 1):
            row = self._row(self.IMPL_MAP, number) + 2
            method = self._number(row, self.forwarded_size) >> 1
            module = self._number(row + self.forwarded_size + self.string_size, self.index(self.MODULE_REF))
            yield (self._string(self._row(self.MODULE_REF, module)).lower(), self._string(row + self.forwarded_size),
                   version_of.get(method, ''))


def read_metadata(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as package:
            return Metadata(package.read('Windows.Win32.winmd'))
    with open(path, 'rb') as file:
        return Metadata(file.read())


def exports_of(folders):
    """{DLL in lower case: set of its exports' names} for the DLLs in the folders; of a DLL
    that is in more than one of them, what any copy exports."""
    result = {}
    for folder in folders:
        for name in os.listdir(folder):
            if not name.lower().endswith(('.dll', '.drv')):
                continue
            try:
                names = PortableExecutable(os.path.join(folder, name)).exports()[0]
            except (ValueError, struct.error, OSError):
                continue
            result.setdefault(name.lower(), set()).update(names)
    return result


def collect(metadata, windows_xp, windows_vista):
    """{(DLL, version): set of names} of the functions newer than Windows XP SP3's."""
    newer = {}
    for library, name, text in metadata.functions():
        version = VERSIONS.get(text, WINDOWS_10 if text else None)
        if (version is None or version <= (5, 1) or library not in windows_xp or library in LIBRARIES_LEFT_OUT
                or name in windows_xp[library]):
            continue
        newer.setdefault((library, version), set()).add(name)
    for library, names in windows_vista.items():
        for name in names - windows_xp.get(library, names):
            if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', name):    # C++ classes: nobody imports those of Windows
                continue
            for version in WINDOWS_NAMES:                          # the documentation may have a later one for it
                newer.get((library, version), set()).discard(name)
            newer.setdefault((library, WINDOWS_VISTA), set()).add(name)
    return {key: names for key, names in newer.items() if names}


def literal_lines(names, indent):
    """C string literals with the names, a space after each, in lines of a readable width."""
    lines, line = [], ''
    for name in sorted(names):
        if len(indent) + len(line) + len(name) + 3 > 118:
            lines.append('%s"%s"' % (indent, line))
            line = ''
        line += name + ' '
    lines.append('%s"%s"' % (indent, line))
    return '\n'.join(lines)


def entry(library, version, names):
    """One element of the table: the library (none: `names` are libraries), its version, the names."""
    head = '    { "%s", %d, %d,' % ((library,) + version)
    return '%-48s/* %s */\n%s },\n' % (head, WINDOWS_NAMES[version], literal_lines(names, '      '))


def render(newer, libraries):
    text = '''/*===========================================================================
  exspoof_newerfunctions.c -- what of Windows came after Windows XP, and with
                              which Windows (exspoof_needs.c).

  Written by tools/newer_windows_functions.py; change the tool, not this file.
  Names and version numbers only: from Microsoft's documentation of the
  functions, corrected by what the DLLs of Windows XP SP3 and of Windows Vista
  export.
===========================================================================*/
#include "exspoof_needs.h"

/* Libraries that Windows XP does not have. */
const EXS_NEWER_NAMES kExsNewerLibraries[] = {
'''
    for version in sorted(libraries):
        text += entry('', version, libraries[version])
    text += '''    { NULL, 0, 0, NULL }
};

/* Functions that Windows XP's library of that name does not export. */
const EXS_NEWER_NAMES kExsNewerFunctions[] = {
'''
    for library, version in sorted(newer):
        text += entry(library, version, newer[library, version])
    return text + '    { NULL, 0, 0, NULL }\n};\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('metadata', help='Windows.Win32.winmd, or the NuGet package with it')
    parser.add_argument('--windows-xp', action='append', required=True, help='a folder with DLLs of Windows XP SP3')
    parser.add_argument('--windows-vista', action='append', default=[], help='a folder with DLLs of Windows Vista')
    parser.add_argument('--output', default=OUTPUT)
    arguments = parser.parse_args()

    windows_xp = exports_of(arguments.windows_xp)
    newer = collect(read_metadata(arguments.metadata), windows_xp, exports_of(arguments.windows_vista))
    libraries = {version: set(names.split()) for version, names in NEWER_LIBRARIES.items()}
    for name in sorted(set().union(*libraries.values()) & set(windows_xp)):
        sys.exit('NEWER_LIBRARIES names %s, which Windows XP has' % name)
    with open(arguments.output, 'w', encoding='ascii', newline='\n') as file:
        file.write(render(newer, libraries))
    print('%d functions of %d libraries, %d newer libraries -> %s' % (
        sum(len(names) for names in newer.values()), len({library for library, _ in newer}),
        sum(len(names) for names in libraries.values()), arguments.output))


if __name__ == '__main__':
    main()
