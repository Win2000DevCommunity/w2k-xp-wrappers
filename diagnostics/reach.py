import subprocess,re,struct
# Build a map: function_entry -> set of call targets, by scanning full disasm once.
out=subprocess.run(['objdump','-d','wpdmtpdr.dll','-M','intel'],capture_output=True,text=True).stdout
lines=out.splitlines()
# collect function entries (lines like '0041b616 <.text+..>:') and all call targets per current fn
calls={}   # entry -> set(targets)
cur=None
entry_re=re.compile(r'^([0-9a-f]{6,8}) <')
call_re=re.compile(r':\s+.*\bcall\s+0x([0-9a-f]+)')
# also treat each 'mov edi,edi;push ebp' prologue after int3 as entry: objdump prints a new '<...>:' only at symbols;
# this binary is stripped, so objdump prints ONE big block. Instead, detect entries by prologue.
addr_re=re.compile(r'^\s*([0-9a-f]{6,8}):\s+((?:[0-9a-f]{2} )+)\s*(.*)$')
prev_bytes=''
insns=[]  # (addr, mnem, target_or_None)
for ln in lines:
    m=addr_re.match(ln)
    if not m: continue
    addr=int(m.group(1),16); text=m.group(3)
    tgt=None
    cm=re.search(r'\bcall\s+0x([0-9a-f]+)',text)
    if cm: tgt=int(cm.group(1),16)
    insns.append((addr,text,tgt))
# detect function entries: 'mov edi,edi' (8b ff) that begins a hotpatch prologue
entries=set()
for i,(addr,text,tgt) in enumerate(insns):
    if text.startswith('mov') and 'edi,edi' in text:
        entries.add(addr)
entries=sorted(entries)
import bisect
def fn_of(addr):
    i=bisect.bisect_right(entries,addr)-1
    return entries[i] if i>=0 else None
calls={}
for addr,text,tgt in insns:
    if tgt is not None:
        f=fn_of(addr)
        calls.setdefault(f,set()).add(tgt)
# reachability from a handler
def reaches(start,goals,maxdepth=40):
    seen=set();stack=[(start,0)]
    while stack:
        f,dep=stack.pop()
        if f in seen or dep>maxdepth: continue
        seen.add(f)
        for t in calls.get(f,()):
            if t in goals: return True,f,t
            tf=fn_of(t)
            if tf is not None: stack.append((tf,dep+1))
    return False,None,None
GOALS={0x419983,0x41a81c,0x41aaf9,0x41b616,0x417d2e}  # connect/enumerate chain
# IOCTL handlers from the dispatch
handlers={0xf0002400:0x440112,0xf0002404:0x440630,0xf0002408:0x4406c7,0xf000240c:0x44075e,
          0xf0002414:0x440e82,0xf0002418:0x4413a3,0xf000241c:0x441775,0xf0002420:0x441641,
          0xf000242c:0x44190a,0xf0002430:0x4419a1,0xf0002434:0x441ae0,0xf0002438:0x441ba9,
          0xf0002410:0x440900,0xf0002424:0x440bc1}
print("IOCTL      handler    reaches-connect?")
for ioc,h in sorted(handlers.items()):
    hf=fn_of(h) or h
    r,via,goal=reaches(hf,GOALS)
    print("0x%08x 0x%06x  %s %s"%(ioc,h,r, ('via fn 0x%x -> 0x%x'%(via,goal) if r else '')))
