import socket,json,sys,time
def mon():
    s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); s.settimeout(15)
    f=s.makefile('rw'); f.readline()
    f.write(json.dumps({"execute":"qmp_capabilities"})+"\r\n"); f.flush(); f.readline()
    return s,f
def cmd(f,c,a=None):
    o={"execute":c}
    if a: o["arguments"]=a
    f.write(json.dumps(o)+"\r\n"); f.flush(); return f.readline().strip()
s,f=mon()
act=sys.argv[1]
if act=="add":
    # QEMU usb-mtp: default VID 0x46f4 PID 0x0004; expose /home/claude/vm/mtproot read-only
    print(cmd(f,"device_add",{"driver":"usb-mtp","id":"mtp0",
        "rootdir":"/home/claude/vm/mtproot","readonly":True}))
elif act=="del":
    print(cmd(f,"device_del",{"id":"mtp0"}))
elif act=="info":
    print(cmd(f,"human-monitor-command",{"command-line":"info usb"}))
elif act=="qtree":
    print(cmd(f,"human-monitor-command",{"command-line":"info qtree"}))
s.close()
