import struct, glob, os
BUG={0xC000021A:"STATUS_SYSTEM_PROCESS_TERMINATED (critical user process died)",
     0x0000001E:"KMODE_EXCEPTION_NOT_HANDLED",0x00000050:"PAGE_FAULT_IN_NONPAGED_AREA",
     0x0000008E:"KERNEL_MODE_EXCEPTION_NOT_HANDLED",0x0000000A:"IRQL_NOT_LESS_OR_EQUAL",
     0x0000007E:"SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",0x000000F4:"CRITICAL_OBJECT_TERMINATION",
     0x00000001:"APC_INDEX_MISMATCH"}
for f in sorted(glob.glob("/tmp/claude-0/dmp/*.DMP")):
    d=open(f,'rb').read()
    sig=d[0:4]; valid=d[4:8]
    major,minor=struct.unpack_from("<II",d,8)
    bug=struct.unpack_from("<I",d,0x28)[0]
    p=struct.unpack_from("<IIII",d,0x2c)
    vuser=d[0x3c:0x3c+32].split(b'\x00')[0].decode('latin1','replace')
    # Comment field in triage dumps often at 0x40.. ; also scan for .exe strings near end (triage proc)
    # find process image name: triage dump stores it; scan ascii
    exes=set()
    for m in range(len(d)-4):
        pass
    # quick ascii scan for *.exe
    import re
    for mm in re.finditer(rb'[ -~]{4,}', d):
        s=mm.group()
        if s.lower().endswith(b'.exe') or b'.exe' in s.lower():
            exes.add(s.decode('latin1'))
    print("==",os.path.basename(f),"sig=%r valid=%r v=%d.%d"%(sig,valid,major,minor))
    print("   BugCheck=0x%08X %s"%(bug,BUG.get(bug,"?")))
    print("   params = %08X %08X %08X %08X"%p)
    print("   VersionUser=%r"%vuser)
    ex=[e for e in exes if any(k in e.lower() for k in ('lsass','services','svcprobe','svchost','csrss','winlogon','osppsvc','expro'))]
    if ex: print("   proc-ish strings:", sorted(ex)[:12])
