import struct,sys
def ver(path):
    d=open(path,'rb').read()
    i=d.find(b'\xbd\x04\xef\xfe')  # VS_FIXEDFILEINFO signature
    if i<0: return "no-verinfo"
    ms=struct.unpack_from('<I',d,i+8)[0]; ls=struct.unpack_from('<I',d,i+12)[0]  # FILEVERSION ms,ls
    return "%d.%d.%d.%d"%(ms>>16, ms&0xffff, ls>>16, ls&0xffff)
for p in sys.argv[1:]:
    import os
    print("%-40s %s  (%d bytes)"%(p, ver(p), os.path.getsize(p)))
