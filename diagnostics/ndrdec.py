import struct
TF=open('/tmp/claude-0/typefmt.bin','rb').read()   # type format, base = pFormatTypes
def u16(b,o): return struct.unpack_from('<H',b,o)[0]
def s16(b,o): return struct.unpack_from('<h',b,o)[0]
def u32(b,o): return struct.unpack_from('<I',b,o)[0]

FCN={0x11:'FC_RP',0x12:'FC_UP',0x13:'FC_OP',0x14:'FC_FP',0x15:'FC_STRUCT',0x1a:'FC_BOGUS_STRUCT',
 0x1b:'FC_CARRAY',0x1c:'FC_CVARRAY',0x25:'FC_C_WSTRING',0x22:'FC_C_CSTRING',0x30:'FC_BIND_CONTEXT',
 0x08:'FC_LONG',0x09:'FC_ULONG',0x06:'FC_SHORT',0x0d:'FC_ENUM16',0x4b:'FC_EMBEDDED_COMPLEX',
 0x2b:'FC_NON_ENCAPSULATED_UNION',0x5b:'FC_END',0x5c:'FC_PAD',0x36:'FC_POINTER'}

class Dec:
    def __init__(self,buf):
        self.buf=buf; self.pos=0; self.deferred=[]; self.log=[]
    def align(self,a):
        r=self.pos%a
        if r: self.pos+=a-r
    def rd(self,n):
        v=self.buf[self.pos:self.pos+n]; self.pos+=n; return v
    def conf_string(self,tag):
        self.align(4)
        mx=u32(self.buf,self.pos); of=u32(self.buf,self.pos+4); ac=u32(self.buf,self.pos+8)
        self.pos+=12
        chars=self.buf[self.pos:self.pos+ac*2]; self.pos+=ac*2
        s=chars.decode('utf-16le','replace')
        self.log.append("%s C_WSTRING max=%d off=%d actual=%d str=%r"%(tag,mx,of,ac,s))
        if mx>0x100000: self.log.append("   !!! max_count %d (0x%x) EXCEEDS BOUND -> INVALID_BOUND"%(mx,mx))
        return s
    def ptr(self,tag,pointee_toff):
        self.align(4)
        ref=u32(self.buf,self.pos); self.pos+=4
        self.log.append("%s PTR referent=0x%x pointee_type@0x%x"%(tag,ref,pointee_toff))
        if ref!=0:
            self.deferred.append((tag+".pointee",pointee_toff))
        return ref
    def bogus_struct(self,toff,tag):
        fc=TF[toff]; align=TF[toff+1]; msize=u16(TF,toff+2)
        conf_off=u16(TF,toff+4); ptr_off=u16(TF,toff+6)
        self.log.append("%s BOGUS_STRUCT@0x%x align=%d memsize=%d conf_off=%d ptr_off=%d"%(tag,toff,align,msize,conf_off,ptr_off))
        self.align(align+1 if align<8 else 8)
        start=self.pos
        # member layout starts at toff+8
        ml=toff+8
        # We walk members; embedded pointers (FC_POINTER/FC_EMBEDDED_COMPLEX with ptr) handled via ptr_off block.
        # Simplified: read msize bytes as the flat part, but detect pointers via the pointer layout block.
        flat=self.buf[start:start+msize]
        self.log.append("   flat(%d)=%s"%(msize,flat.hex()))
        self.pos=start+msize
        # pointer layout: FC_PP ... describes embedded pointers at given offsets
        if ptr_off:
            pp=toff+4+conf_off if False else (toff+6+ptr_off)  # ptr_off relative to field@toff+6
            self.parse_pp(pp, start, tag)
        return flat
    def parse_pp(self, pp, struct_start, tag):
        # FC_PP (0x4b? no, FC_PP=0x16? ) block: sequence of pointer descriptions
        self.log.append("   PP@0x%x bytes=%s"%(pp, TF[pp:pp+16].hex()))
    def carray(self,toff,tag,corr_base):
        fc=TF[toff]; align=TF[toff+1]; esize=u16(TF,toff+2)
        cd=TF[toff+4:toff+8]
        self.log.append("%s CARRAY@0x%x align=%d esize=%d corr=%s"%(tag,toff,align,esize,cd.hex()))
        self.align(4)
        mx=u32(self.buf,self.pos); self.pos+=4
        self.log.append("   array max_count=%d (0x%x)"%(mx,mx))
        if mx>0x100000: self.log.append("   !!! array max %d EXCEEDS BOUND"%mx)
        self.pos+=mx*esize
        return mx
    def run_params(self, params):
        # params: list of (name, attr, stack, type_off)
        for name,attr,stk,toff in params:
            if not (attr & 0x08):  # not IsIn
                self.log.append("[%s] (out-only, skip in request)"%name); continue
            fc=TF[toff]
            self.log.append("--- param %s attr=0x%x type@0x%x fc=0x%02x(%s) pos=%d ---"%(name,attr,toff,fc,FCN.get(fc,'?'),self.pos))
            if fc==0x25: self.conf_string(name)
            elif fc==0x1a: self.bogus_struct(toff,name)
            elif fc==0x1b: self.carray(toff,name,stk)
            elif fc in (0x08,0x09): self.align(4); v=u32(self.buf,self.pos); self.pos+=4; self.log.append("   %s=%d"%(name,v))
            elif fc in (0x11,0x12,0x13,0x14):
                pt=toff+2+s16(TF,toff+2); self.ptr(name,pt)
            else: self.log.append("   (unhandled fc 0x%02x)"%fc)
        # deferred
        while self.deferred:
            tag,toff=self.deferred.pop(0)
            fc=TF[toff]
            self.log.append("=== deferred %s type@0x%x fc=0x%02x(%s) pos=%d ==="%(tag,toff,fc,FCN.get(fc,'?'),self.pos))
            if fc==0x25: self.conf_string(tag)
            elif fc==0x1a: self.bogus_struct(toff,tag)
            else: self.log.append("   (deferred unhandled fc 0x%02x)"%fc)

params=[("ctx",0x0110,0x04,0x06),("name",0x010b,0x08,0x0e),("struct",0x008b,0x0c,0x30),
        ("count",0x0088,0x14,0x3e),("array",0x000b,0x18,0x64),("ret",0x0070,0x1c,0x08)]

import sys
blen316=bytes.fromhex(sys.argv[1]) if len(sys.argv)>1 else b''
print("### param fc check ###")
for n,a,s,t in params:
    print("  %-7s type@0x%02x -> fc=0x%02x %s"%(n,t,TF[t],FCN.get(TF[t],'?')))
