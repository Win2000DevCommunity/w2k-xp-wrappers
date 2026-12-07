#!/usr/bin/env python3
"""Parse a self-relative SECURITY_DESCRIPTOR given as a hex string (as dumped by
ExRpcrt4's RpcServerUseProtseqEpW trace). Prints owner/group/DACL ACEs with SIDs."""
import sys, struct

WELL_KNOWN = {
    "S-1-1-0": "Everyone",
    "S-1-2-0": "LOCAL",
    "S-1-3-0": "CREATOR OWNER",
    "S-1-5-2": "NT AUTHORITY\\NETWORK",
    "S-1-5-4": "NT AUTHORITY\\INTERACTIVE",
    "S-1-5-6": "NT AUTHORITY\\SERVICE",
    "S-1-5-7": "NT AUTHORITY\\ANONYMOUS",
    "S-1-5-11": "NT AUTHORITY\\Authenticated Users",
    "S-1-5-18": "NT AUTHORITY\\SYSTEM (LocalSystem)",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
}
ACE_TYPE = {0: "ACCESS_ALLOWED", 1: "ACCESS_DENIED", 2: "SYSTEM_AUDIT"}

def sid_str(b, o):
    rev = b[o]; cnt = b[o+1]
    auth = int.from_bytes(b[o+2:o+8], "big")
    subs = [struct.unpack_from("<I", b, o+8+4*i)[0] for i in range(cnt)]
    s = "S-%d-%d" % (rev, auth) + "".join("-%d" % x for x in subs)
    return s, 8 + 4*cnt

def main():
    hexstr = sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read()
    hexstr = "".join(c for c in hexstr if c in "0123456789abcdefABCDEF")
    b = bytes.fromhex(hexstr)
    print("SD %d bytes" % len(b))
    rev = b[0]; control = struct.unpack_from("<H", b, 2)[0]
    owner_off = struct.unpack_from("<I", b, 4)[0]
    group_off = struct.unpack_from("<I", b, 8)[0]
    sacl_off  = struct.unpack_from("<I", b, 12)[0]
    dacl_off  = struct.unpack_from("<I", b, 16)[0]
    print("  revision=%d control=0x%04x (SE_SELF_RELATIVE=%s DACL_PRESENT=%s DACL_DEFAULTED=%s)" % (
        rev, control, bool(control&0x8000), bool(control&0x0004), bool(control&0x0008)))
    print("  owner_off=%d group_off=%d sacl_off=%d dacl_off=%d" % (owner_off, group_off, sacl_off, dacl_off))
    def show_sid(label, off):
        if off and off+8 <= len(b):
            s,_ = sid_str(b, off); print("  %s = %s  %s" % (label, s, WELL_KNOWN.get(s,"")))
    show_sid("owner", owner_off); show_sid("group", group_off)
    if not (control & 0x0004):
        print("  *** DACL_PRESENT not set -> NULL DACL (everyone allowed) or no DACL"); return
    if dacl_off == 0:
        print("  *** DACL offset 0 with PRESENT set -> NULL DACL = everyone allowed"); return
    if dacl_off+8 > len(b):
        print("  *** DACL offset beyond dumped bytes (dump more)"); return
    acl_rev = b[dacl_off]; acl_size = struct.unpack_from("<H", b, dacl_off+2)[0]
    ace_count = struct.unpack_from("<H", b, dacl_off+4)[0]
    print("  DACL: rev=%d size=%d aceCount=%d" % (acl_rev, acl_size, ace_count))
    p = dacl_off + 8
    for i in range(ace_count):
        if p+8 > len(b): print("    ACE %d: beyond dumped bytes" % i); break
        atype = b[p]; aflags = b[p+1]; asize = struct.unpack_from("<H", b, p+2)[0]
        mask = struct.unpack_from("<I", b, p+4)[0]
        sid, _ = sid_str(b, p+8) if p+8 <= len(b) else ("?",0)
        print("    ACE %d: %-14s flags=0x%02x mask=0x%08x sid=%s %s" % (
            i, ACE_TYPE.get(atype, "type%d"%atype), aflags, mask, sid, WELL_KNOWN.get(sid,"")))
        p += asize if asize else 8

if __name__ == "__main__":
    main()
