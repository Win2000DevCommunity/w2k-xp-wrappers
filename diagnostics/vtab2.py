import struct,re,sys
exec(open('/tmp/claude-0/vtab.py').read().split('if __name__')[0])
def fname2(va):
    o=va2off(va)
    if o is None: return ''
    chunk=d[o:o+0xE0]
    cands=[]
    # push imm32 (0x68 imm) ; mov e?x,imm32 (0xB8..0xBF imm)
    for m in re.finditer(rb'[\x68\xb8\xb9\xba\xbb\xbe\xbf](....)',chunk):
        s=struct.unpack('<I',m.group(1))[0]
        if 0x401000<=s<=0x40c000:
            t=rdstr(s)
            if '::' in t: return t
    return ''
# scan .data for runs of >=3 code pointers
for name,sva,vsz,rptr,rsz in secs:
    if name=='.text': continue
    i=rptr; end=rptr+rsz
    while i+4<=end:
        run=[];j=i
        while j+4<=end:
            v=struct.unpack_from('<I',d,j)[0]
            if is_code(v): run.append(v);j+=4
            else: break
        if len(run)>=3:
            vtva=off2va(i)
            print("VT @ %08x (%d):"%(vtva,len(run)))
            for k,v in enumerate(run):
                print("   [%2d] %08x %s"%(k,v,fname2(v)))
            i=j
        else: i+=4
