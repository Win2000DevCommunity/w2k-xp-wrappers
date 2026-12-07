# capture_gti.py -- gdb Python against the VM2 gdbstub. Breaks on
# advapi32!GetTokenInformation, reads the TOKEN_INFORMATION_CLASS argument, then
# (finish-breakpoint) the BOOL return, and logs any FAILED call or any XP-era
# class (>10). The failing class on W2K is the XP-era TOKEN_INFORMATION_CLASS
# MSI 4.5's Software Restriction Policy check queries, which W2K's
# GetTokenInformation rejects with ERROR_INVALID_PARAMETER (87) -> SRP aborts ->
# package "not trusted" -> 1625 (client) / 1603 (server).
import gdb, struct

def w(s):
    gdb.write(s); gdb.flush()

GTI = 0x7c2d1bd3   # advapi32!GetTokenInformation (base 0x7c2d0000)
MODS = [("MSI", 0x3fde0000, 0x40300000), ("MSIEXEC", 0x00400000, 0x00460000),
        ("ADVAPI", 0x7c2d0000, 0x7c334000), ("KERNEL32", 0x7c4e0000, 0x7c59c000),
        ("OLE32", 0x77a50000, 0x77b47000)]
def modname(v):
    for n, lo, hi in MODS:
        if lo <= v < hi:
            return "%s+0x%x" % (n, v - lo)
    return "0x%x" % v
CLS = {1:"TokenUser",2:"TokenGroups",3:"TokenPrivileges",4:"TokenOwner",5:"TokenPrimaryGroup",
       6:"TokenDefaultDacl",7:"TokenSource",8:"TokenType",9:"TokenImpersonationLevel",
       10:"TokenStatistics",11:"TokenRestrictedSids",12:"TokenSessionId",
       13:"TokenGroupsAndPrivileges",14:"TokenSessionReference",15:"TokenSandBoxInert",
       16:"TokenAuditPolicy",17:"TokenOrigin",18:"TokenElevationType",19:"TokenLinkedToken",
       20:"TokenElevation",21:"TokenHasRestrictions",22:"TokenAccessInformation",
       23:"TokenVirtualizationAllowed",24:"TokenVirtualizationEnabled",25:"TokenIntegrityLevel",
       26:"TokenUIAccess",27:"TokenMandatoryPolicy",28:"TokenLogonSid"}

try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class Fin(gdb.FinishBreakpoint):
        def __init__(self, cls):
            super().__init__(internal=True); self.cls = cls
        def stop(self):
            try:
                eax = int(gdb.parse_and_eval("$eax")) & 0xffffffff
                pc = int(gdb.parse_and_eval("$pc")) & 0xffffffff
                if eax == 0 or self.cls > 10:   # all failures + every XP-era class
                    w("GTI class=%d(%s) result=%s caller=%s\n" %
                      (self.cls, CLS.get(self.cls, "?"), "ok  " if eax else "FAIL", modname(pc)))
            except Exception as e:
                w("fin-err %s\n" % e)
            return False
        def out_of_scope(self):
            pass

    class GB(gdb.Breakpoint):
        def __init__(self):
            super().__init__("*0x%x" % GTI, internal=True)
        def stop(self):
            try:
                sp = int(gdb.parse_and_eval("$sp")) & 0xffffffff
                cls = struct.unpack("<I", bytes(gdb.selected_inferior().read_memory(sp + 8, 4)))[0]
                Fin(cls)
            except Exception as e:
                w("gb-err %s\n" % e)
            return False

    GB(); w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
