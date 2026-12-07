import subprocess,re,bisect
out=subprocess.run(['objdump','-d','wpdmtpdr.dll','-M','intel'],capture_output=True,text=True).stdout
addr_re=re.compile(r'^\s*([0-9a-f]{6,8}):\s+(?:[0-9a-f]{2} )+\s*(.*)$')
insns=[]
for ln in out.splitlines():
    m=addr_re.match(ln)
    if not m: continue
    addr=int(m.group(1),16);text=m.group(2)
    tgt=None
    cm=re.search(r'\bcall\s+0x([0-9a-f]+)',text)
    if cm: tgt=int(cm.group(1),16)
    jm=re.search(r'\bj\w+\s+0x([0-9a-f]+)',text)
    insns.append((addr,text,tgt))
TLO,THI=0x401000,0x44c60d
# entries = all call targets in .text  + hotpatch prologues
entries=set()
for a,t,g in insns:
    if g and TLO<=g<THI: entries.add(g)
for a,t,g in insns:
    if t.startswith('mov') and 'edi,edi' in t: entries.add(a)
entries=sorted(entries)
def fn_of(a):
    i=bisect.bisect_right(entries,a)-1
    return entries[i] if i>=0 else None
calls={}
for a,t,g in insns:
    if g and TLO<=g<THI:
        f=fn_of(a); calls.setdefault(f,set()).add(g)
def reaches(start,goals,maxd=60):
    seen=set();st=[(start,0)]
    while st:
        f,d=st.pop()
        if f in seen or d>maxd: continue
        seen.add(f)
        for t in calls.get(f,()):
            if t in goals: return True
            st.append((fn_of(t),d+1))
    return False
# connect chain goals (correct boundaries): EnumerateStorages-inner 0x419983, LoadDeviceParameters 0x417d2e,
# EnsureStorages 0x41a81c, bring-up 0x41b641
GOALS={0x419983,0x417d2e,0x41a81c,0x41b641}
handlers={0xf0002400:0x440112,0xf0002404:0x440630,0xf0002408:0x4406c7,0xf000240c:0x44075e,
          0xf0002410:0x440900,0xf0002414:0x440e82,0xf0002418:0x4413a3,0xf000241c:0x441775,
          0xf0002420:0x441641,0xf0002424:0x440bc1,0xf000242c:0x44190a,0xf0002430:0x4419a1,
          0xf0002434:0x441ae0,0xf0002438:0x441ba9}
print("IOCTL      handler   reaches-connect")
for ioc,h in sorted(handlers.items()):
    print("0x%08x 0x%06x %s"%(ioc,h,reaches(fn_of(h),GOALS)))
print("--- who calls bring-up 0x41b641? ---")
for a,t,g in insns:
    if g==0x41b641: print("  called from 0x%x (fn 0x%x)"%(a,fn_of(a)))
print("--- callers of EnsureStorages 0x41a81c ---")
for a,t,g in insns:
    if g==0x41a81c: print("  from 0x%x (fn 0x%x)"%(a,fn_of(a)))
