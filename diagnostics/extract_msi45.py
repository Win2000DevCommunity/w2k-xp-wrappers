#!/usr/bin/env python3
# extract_msi45.py -- carve the embedded cabinet out of the KB942288 self-
# extractor and extract the Windows Installer 4.5 payload (msi.dll, msihnd.dll,
# msiexec.exe, msimsg.dll + localized .mui, msisip.dll) via libarchive (which
# handles the cab's LZX compression). Output to /tmp/claude-0/msi45/.
import ctypes, struct, os

SRC = "/mnt/user-data/attachments/0920733e-0311-526b-b156-2ff3a8fc0a2a/af0347b1-WindowsXP-KB942288-v3-x86.exe"
CABOFF = 0xb200
OUT = "/tmp/claude-0/msi45"
CABFILE = "/tmp/claude-0/msi45.cab"

data = open(SRC, "rb").read()
cbCabinet = struct.unpack_from("<I", data, CABOFF + 8)[0]
open(CABFILE, "wb").write(data[CABOFF:CABOFF + cbCabinet])
print("carved cab: %d bytes -> %s" % (cbCabinet, CABFILE))

la = ctypes.CDLL("libarchive.so.13")
la.archive_read_new.restype = ctypes.c_void_p
la.archive_read_support_filter_all.argtypes = [ctypes.c_void_p]
la.archive_read_support_format_all.argtypes = [ctypes.c_void_p]
la.archive_read_open_filename.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
la.archive_read_next_header.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
la.archive_entry_pathname.argtypes = [ctypes.c_void_p]; la.archive_entry_pathname.restype = ctypes.c_char_p
la.archive_entry_size.argtypes = [ctypes.c_void_p]; la.archive_entry_size.restype = ctypes.c_longlong
la.archive_read_data.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]; la.archive_read_data.restype = ctypes.c_longlong
la.archive_error_string.argtypes = [ctypes.c_void_p]; la.archive_error_string.restype = ctypes.c_char_p

os.makedirs(OUT, exist_ok=True)
a = la.archive_read_new()
la.archive_read_support_filter_all(a)
la.archive_read_support_format_all(a)
if la.archive_read_open_filename(a, CABFILE.encode(), 65536) != 0:
    raise SystemExit("open failed: %s" % la.archive_error_string(a))

WANT = ("msi.dll", "msihnd.dll", "msiexec.exe", "msimsg.dll", "msisip.dll")
entry = ctypes.c_void_p()
got = []
while la.archive_read_next_header(a, ctypes.byref(entry)) == 0:
    name = la.archive_entry_pathname(entry).decode("latin1", "replace")
    base = name.split("\\")[-1].split("/")[-1]
    keep = base.lower() in WANT or ".mui" in base.lower()
    size = la.archive_entry_size(entry)
    if not keep:
        continue
    buf = bytearray()
    chunk = ctypes.create_string_buffer(1 << 16)
    while True:
        n = la.archive_read_data(a, chunk, len(chunk))
        if n <= 0:
            break
        buf += chunk.raw[:n]
    # flatten .mui into a subdir to keep names, strip the sp3qfe\ prefix
    dest = os.path.join(OUT, base)
    open(dest, "wb").write(buf)
    got.append((base, len(buf)))

print("extracted %d files:" % len(got))
for n, s in got:
    if ".mui" not in n:
        print("  %-16s %d bytes" % (n, s))
print("  + %d msimsg .mui language files" % sum(1 for n, _ in got if ".mui" in n))
