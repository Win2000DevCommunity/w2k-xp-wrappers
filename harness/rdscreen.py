import socket,json,sys
sock='/home/claude/vm/mon.sock'
s=socket.socket(socket.AF_UNIX); s.connect(sock); f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def c(ex,**a):
    o={"execute":ex}
    if a: o["arguments"]=a
    f.write((json.dumps(o)+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: return m
st=c("query-status").get("return",{}).get("status")
r=c("pmemsave",val=0xB8000,size=4000,filename="/home/claude/vm/v.bin")
print("status=%s pmemsave=%s"%(st, 'ok' if 'return' in r else r))
d=open('/home/claude/vm/v.bin','rb').read()
printable=0; lines=[]
for y in range(25):
    row=''.join(chr(d[(y*80+x)*2]) if 32<=d[(y*80+x)*2]<127 else ' ' for x in range(80)).rstrip()
    printable+=sum(1 for ch in row if ch!=' ')
    if row: lines.append(row)
print("text_printable=%d (low => graphics mode / GUI phase)"%printable)
print('\n'.join(lines))
