import sys
raw=open(sys.argv[1],'rb').read()
nul=raw.count(b'\x00')
if raw[:2] in (b'\xff\xfe',b'\xfe\xff') or nul>len(raw)//4:
    txt=raw.decode('utf-16',errors='replace')
else:
    txt=raw.decode('latin1',errors='replace')
L=[l.rstrip('\n').rstrip('\r') for l in txt.split('\n')]
# identity
for l in L:
    if any(k in l for k in ('ProductName =','ProductName:','Installing:','Command Line:')):
        print("ID:",l[:200])
# find first 'Return value 3'
idx=[i for i,l in enumerate(L) if 'Return value 3' in l]
print("=== %d lines, Return value 3 at: %s ==="%(len(L), idx[:5]))
if idx:
    i=idx[0]
    for j in range(max(0,i-45), min(len(L),i+6)):
        mark='>>' if j==i else '  '
        print("%s %d: %s"%(mark,j,L[j][:240]))
