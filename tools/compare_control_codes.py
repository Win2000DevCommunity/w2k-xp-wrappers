#!/usr/bin/env python3
"""compare_control_codes.py -- what Windows XP's drivers answer that Windows 2000's do not.

Compares two reports of CTLMAP.EXE (test/controlcodemap.c), which asks every
device and file system of a machine every control code: one report from Windows
XP, one from Windows 2000 (alone or with ExWrapper) on the same hardware.

    compare_control_codes.py WINDOWS-XP.TXT WINDOWS-2000.TXT [--all] [--names]

For each device both machines have -- the names that carry a number or a GUID
of the installation are compared by their kind, see KINDS -- it lists

    +CODE   a code Windows XP answers and Windows 2000 does not know,
    -CODE   (--all) a code only Windows 2000 answers,
    ~CODE   (--all) a code both know and answer differently when they get no
            buffers.

"Know" means: another status than the one most codes of the same device type
get (the UNKNOWN of the report). The name of a code, where Microsoft's
headers have one, comes from CODE_NAMES. Devices only one machine has are
listed at the end. The exit code is the number of codes in the first group, 0
when Windows 2000 answers everything Windows XP answers.
"""
import re
import sys

# The device names that differ from installation to installation, and the kind they are compared by.
KINDS = [
    (re.compile(r'\{[0-9a-f-]{36}\}', re.I), '{GUID}'),
    (re.compile(r'^\\Device\\Harddisk\d+\\DR\d+$', re.I), r'\\Device\\Harddisk#\\DR#'),
    (re.compile(r'^\\Device\\Harddisk\d+\\DP\(.*$', re.I), r'\\Device\\Harddisk#\\DP#'),
    (re.compile(r'^\\Device\\Harddisk(\d+)\\Partition(\d+)$', re.I), r'\\Device\\Harddisk\1\\Partition\2'),
    (re.compile(r'^\\Device\\HarddiskVolume\d+$', re.I), r'\\Device\\HarddiskVolume#'),
    (re.compile(r'^\\Device\\HarddiskDmVolumes\\.*$', re.I), r'\\Device\\HarddiskDmVolumes#'),
    (re.compile(r'^\\Device\\Ide\\IdeDeviceP\d+T(\d+)L\d+-[0-9a-f]+$', re.I), r'\\Device\\Ide\\IdeDevice#T\1'),
    (re.compile(r'^\\Device\\Ide\\(IdePort|PciIde\d+Channel)\d+(-[0-9a-f]+)?$', re.I), r'\\Device\\Ide\\\1#'),
    (re.compile(r'^\\Device\\(NTPNP_PCI|KSENUM#|USBPDO-|USBFDO-|0)[0-9a-f]+$', re.I), r'\\Device\\\1#'),
    (re.compile(r'^\\Device\\[0-9a-f]{8}$', re.I), r'\\Device\\########'),
]

# The control codes with a name in Microsoft's headers (ntdddisk.h, ntddstor.h, ntddvol.h, mountmgr.h, ntddcdrm.h,
# ntddcdvd.h, ntddscsi.h, ntifs.h, winioctl.h, usbioctl.h, tcpioctl.h ...), as far as this comparison met them.
CODE_NAMES = {
    0x00070020: 'IOCTL_DISK_PERFORMANCE', 0x00070024: 'IOCTL_DISK_IS_WRITABLE', 0x00070048: 'IOCTL_DISK_GET_PARTITION_INFO_EX',
    0x00070050: 'IOCTL_DISK_GET_DRIVE_LAYOUT_EX', 0x00070060: 'IOCTL_DISK_PERFORMANCE_OFF',
    0x000700A0: 'IOCTL_DISK_GET_DRIVE_GEOMETRY_EX', 0x00070140: 'IOCTL_DISK_UPDATE_PROPERTIES',
    0x0007405C: 'IOCTL_DISK_GET_LENGTH_INFO', 0x000740DC: 'IOCTL_DISK_GET_WRITE_CACHE_STATE',
    0x0007C04C: 'IOCTL_DISK_SET_PARTITION_INFO_EX', 0x0007C054: 'IOCTL_DISK_SET_DRIVE_LAYOUT_EX',
    0x0007C058: 'IOCTL_DISK_CREATE_DISK', 0x0007C100: 'IOCTL_DISK_DELETE_DRIVE_LAYOUT',
    0x00024058: 'IOCTL_CDROM_GET_CONFIGURATION', 0x0002C05C: 'IOCTL_CDROM_EXCLUSIVE_ACCESS',
    0x00024060: 'IOCTL_CDROM_SET_SPEED', 0x00024064: 'IOCTL_CDROM_GET_INQUIRY_DATA',
    0x002D0C14: 'IOCTL_STORAGE_GET_HOTPLUG_INFO', 0x002DCC18: 'IOCTL_STORAGE_SET_HOTPLUG_INFO',
    0x002D0C10: 'IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER', 0x002D5014: 'IOCTL_STORAGE_BREAK_RESERVATION',
    0x0004D02C: 'IOCTL_ATA_PASS_THROUGH', 0x0004D030: 'IOCTL_ATA_PASS_THROUGH_DIRECT',
    0x004D0018: 'IOCTL_MOUNTDEV_QUERY_STABLE_GUID', 0x00560028: 'IOCTL_VOLUME_IS_PARTITION',
    0x0056002E: 'IOCTL_VOLUME_READ_PLEX', 0x00560030: 'IOCTL_VOLUME_IS_CLUSTERED',
    0x00560034: 'IOCTL_VOLUME_SET_GPT_ATTRIBUTES', 0x00560038: 'IOCTL_VOLUME_GET_GPT_ATTRIBUTES',
    0x006D0030: 'IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH', 0x006D0034: 'IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS',
}


def kind_of(name):
    for pattern, replacement in KINDS:
        name = pattern.sub(replacement, name)
    return name


def read_report(path):
    """{object kind: {code: status}, ...} and {(object kind, device type): the unknown status}."""
    objects, unknown, order = {}, {}, []
    current, kind, usual = None, None, None
    for line in open(path, errors='replace'):
        words = line.rstrip('\r\n').split(' ')
        if words[0] in ('DEVICE', 'FILESYSTEM'):
            # The name may hold spaces: it ends before NOTOPENED or TYPE.
            end = next((i for i, word in enumerate(words) if word in ('NOTOPENED', 'TYPE') and i > 1), len(words))
            current = words[0] + ' ' + kind_of(' '.join(words[1:end]))
            if words[0] == 'FILESYSTEM':
                current = 'FILESYSTEM ' + file_system_kind(' '.join(words[1:end]))
            opened = end < len(words) and words[end] == 'TYPE'
            if current not in objects:
                objects[current] = {} if opened else None
                order.append(current)
            elif opened and objects[current] is None:
                objects[current] = {}
        elif words[0] == 'KIND' and current is not None:
            kind, usual = words[1], words[5]
            unknown[(current, int(words[3], 16))] = usual
        elif words[0] == 'CODE' and current is not None and objects[current] is not None:
            objects[current].setdefault((kind, int(words[1], 16)), words[2])
    return objects, unknown, order


def file_system_kind(name):
    """The file systems are compared by what was opened: the volume, a folder, a file, a CD."""
    if name.startswith('\\??\\'):
        path = name[4:]
        if len(path) == 2:
            return 'volume'
        return 'file' if path.lower().endswith('.exe') else 'folder'
    return kind_of(name)


def main():
    options = [argument for argument in sys.argv[1:] if argument.startswith('--')]
    files = [argument for argument in sys.argv[1:] if not argument.startswith('--')]
    if len(files) != 2:
        sys.exit(__doc__)
    xp, xp_unknown, xp_order = read_report(files[0])
    w2k, w2k_unknown, w2k_order = read_report(files[1])
    missing_total = 0
    for name in xp_order:
        if name not in w2k:
            continue
        xp_codes, w2k_codes = xp[name], w2k[name]
        if xp_codes is None or w2k_codes is None:
            if (xp_codes is None) != (w2k_codes is None):
                print('%s: opened only on %s' % (name, 'Windows 2000' if xp_codes is None else 'Windows XP'))
            continue
        new = sorted(set(xp_codes) - set(w2k_codes))
        gone = sorted(set(w2k_codes) - set(xp_codes))
        other = sorted(code for code in set(xp_codes) & set(w2k_codes) if xp_codes[code] != w2k_codes[code])
        missing_total += len(new)
        if not new and not ('--all' in options and (gone or other)):
            continue
        print('%s: Windows XP answers %d codes, Windows 2000 %d' % (name, len(xp_codes), len(w2k_codes)))
        for kind, code in new:
            print('   +%s %08X %s %s' % (kind, code, xp_codes[(kind, code)], CODE_NAMES.get(code, '')))
        if '--all' in options:
            for kind, code in gone:
                print('   -%s %08X %s %s' % (kind, code, w2k_codes[(kind, code)], CODE_NAMES.get(code, '')))
            for kind, code in other:
                print('   ~%s %08X XP %s, 2000 %s %s' % (kind, code, xp_codes[(kind, code)], w2k_codes[(kind, code)],
                                                         CODE_NAMES.get(code, '')))
    print('only on Windows XP: %s' % ', '.join(name for name in xp_order if name not in w2k and xp[name] is not None))
    print('only on Windows 2000: %s' % ', '.join(name for name in w2k_order if name not in xp and w2k[name] is not None))
    print('codes Windows XP answers and Windows 2000 does not: %d' % missing_total)
    sys.exit(min(missing_total, 255))


if __name__ == '__main__':
    main()
