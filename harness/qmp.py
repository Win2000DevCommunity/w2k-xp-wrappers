import socket,json,sys,time
def mon():
    s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); s.settimeout(10)
    f=s.makefile('rw'); f.readline()
    f.write(json.dumps({"execute":"qmp_capabilities"})+"\r\n"); f.flush(); f.readline()
    return s,f
def cmd(f,c,a=None):
    o={"execute":c}
    if a: o["arguments"]=a
    f.write(json.dumps(o)+"\r\n"); f.flush(); return f.readline().strip()
def ax(x): return int(x*32767/640)
def ay(y): return int(y*32767/480)
def click(f,x,y):
    cmd(f,"input-send-event",{"events":[{"type":"abs","data":{"axis":"x","value":ax(x)}},{"type":"abs","data":{"axis":"y","value":ay(y)}}]})
    cmd(f,"input-send-event",{"events":[{"type":"btn","data":{"button":"left","down":True}}]})
    cmd(f,"input-send-event",{"events":[{"type":"btn","data":{"button":"left","down":False}}]})
def dbl(f,x,y):
    click(f,x,y); time.sleep(0.1); click(f,x,y)
KMAP={'.':'dot','\\':'backslash',':':'shift-semicolon',' ':'spc','-':'minus','_':'shift-minus'}
def typek(f,s):
    for ch in s:
        if ch in KMAP:
            k=KMAP[ch]
            if k.startswith('shift-'): cmd(f,"send-key",{"keys":[{"type":"qcode","data":"shift"},{"type":"qcode","data":k[6:]}]})
            else: cmd(f,"send-key",{"keys":[{"type":"qcode","data":k}]})
        elif ch.isalpha(): cmd(f,"send-key",{"keys":[{"type":"qcode","data":ch.lower()}]})
        elif ch.isdigit(): cmd(f,"send-key",{"keys":[{"type":"qcode","data":ch}]})
        time.sleep(0.03)
def key(f,k): cmd(f,"send-key",{"keys":[{"type":"qcode","data":k}]})
def shot(f,name): cmd(f,"screendump",{"filename":"/home/claude/vm/"+name+".ppm"}); 
if __name__=="__main__":
    s,f=mon(); a=sys.argv[1]
    if a=="shot": shot(f,sys.argv[2])
    elif a=="click": click(f,int(sys.argv[2]),int(sys.argv[3]))
    elif a=="dbl": dbl(f,int(sys.argv[2]),int(sys.argv[3]))
    elif a=="type": typek(f,sys.argv[2])
    elif a=="key": key(f,sys.argv[2])
    s.close()
