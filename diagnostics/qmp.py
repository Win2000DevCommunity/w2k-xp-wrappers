import socket,json,sys,time
def connect():
    s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon-mtp.sock'); s.settimeout(12)
    f=s.makefile('rw'); f.readline()
    f.write(json.dumps({"execute":"qmp_capabilities"})+"\r\n"); f.flush(); f.readline()
    return s,f
def run(cmds):
    s,f=connect(); out=[]
    for c in cmds:
        f.write(json.dumps(c)+"\r\n"); f.flush(); out.append(f.readline().strip())
    s.close(); return out
def shot(p): return run([{"execute":"screendump","arguments":{"filename":p}}])
def keys(qcodes):
    arr=[{"type":"qcode","data":k} for k in qcodes]
    return run([{"execute":"send-key","arguments":{"keys":arr}}])
def click(px,py,W=640,H=480):
    ax=int(px*32767/W); ay=int(py*32767/H)
    return run([{"execute":"input-send-event","arguments":{"events":[
        {"type":"abs","data":{"axis":"x","value":ax}},
        {"type":"abs","data":{"axis":"y","value":ay}}]}},
        {"execute":"input-send-event","arguments":{"events":[
        {"type":"btn","data":{"down":True,"button":"left"}}]}},
        {"execute":"input-send-event","arguments":{"events":[
        {"type":"btn","data":{"down":False,"button":"left"}}]}}])
def typ(s,delay=0.08):
    import time as _t
    sh={'!':'1','@':'2','#':'3','$':'4','%':'5','^':'6','&':'7','*':'8','(':'9',')':'0',
        '_':'minus','+':'equal',':':'semicolon','"':'apostrophe','<':'comma','>':'dot','?':'slash','|':'backslash','~':'grave'}
    base={' ':'spc','\\':'backslash','.':'dot','-':'minus','/':'slash',':':'shift+semicolon',';':'semicolon',
          '=':'equal',',':'comma','_':'shift+minus'}
    for ch in s:
        if ch.isalpha(): keys((['shift',ch.lower()] if ch.isupper() else [ch.lower()]))
        elif ch.isdigit(): keys([ch])
        elif ch in base: keys(base[ch].split('+'))
        elif ch in sh: keys(['shift',sh[ch]])
        else: keys(['spc'])
        _t.sleep(delay)
if __name__=="__main__":
    a=sys.argv[1]
    if a=="shot": print(shot(sys.argv[2]))
    elif a=="key": print(keys(sys.argv[2:]))
    elif a=="click": print(click(int(sys.argv[2]),int(sys.argv[3])))
    elif a=="type": typ(sys.argv[2])
    elif a=="usb": print(run([{"execute":"query-usb"} ]))
