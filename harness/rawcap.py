import struct, json
RAM='/home/claude/vm/ram.bin'
MAGIC=bytes.fromhex('0dd0fecadec0adde')
data=open(RAM,'rb').read()
i=data.find(MAGIC)
st=data[i+8:i+8+0x300]
dw=lambda o: struct.unpack_from('<I',st,o)[0]
# find stack base VA V: maximize count of values in [V, V+0x300) that are 4-aligned
vals=[dw(o) for o in range(0,0x300,4)]
stackish=[v for v in vals if 0xf2430000<=v<0xf2450000]
# V candidate: each stackish value points to some offset; V = value - target_offset.
# Use the most common (value - its own slot's implied)... instead brute force V over observed low range.
from collections import Counter
cand=Counter()
for base_guess in range(0xf243f000,0xf2440000,4):
    c=0
    for v in stackish:
        if base_guess<=v<base_guess+0x300: c+=1
    cand[base_guess]=c
V=max(cand, key=lambda k:cand[k])
# refine: V should make as many stackish values land on 4-aligned slots inside
print('stack base VA V ~= %08x  (stackish vals=%d, in-range=%d)'%(V,len(stackish),cand[V]))
print('raw capture (VA : +off : value):')
for o in range(0,0x300,4):
    v=dw(o)
    mark=''
    if 0xf2430000<=v<0xf2450000: mark=' stk->+%x'%(v-V) if V<=v<V+0x300 else ' stk'
    print('  %08x +%03x: %08x%s'%(V+o,o,v,mark))
