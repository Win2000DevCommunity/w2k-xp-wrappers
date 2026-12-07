#!/bin/bash
cd /home/claude/vm
sleep 80
python3 click.py click 319 241; sleep 0.5; python3 key.py ret   # login
sleep 32
python3 click.py click 529 377; sleep 1                          # Exit Getting Started
python3 key.py 'ctrl+esc'; sleep 1.2; python3 key.py 'r'; sleep 1.2
python3 typecmd.py 'cmd'; sleep 0.4; python3 key.py 'ret'; sleep 2.5
python3 typecmd.py 'd:\copy.bat'; sleep 0.4; python3 key.py 'ret'; sleep 3
python3 typecmd.py 'drvload wk'; sleep 0.4; python3 key.py 'ret'; sleep 4
python3 typecmd.py 'drvload pf'; sleep 0.4; python3 key.py 'ret'; sleep 12
python3 -c "
import socket,json
s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock')
f=s.makefile('rw'); f.readline(); f.write(json.dumps({'execute':'qmp_capabilities'})+'\n'); f.flush(); f.readline()
f.write(json.dumps({'execute':'query-status'})+'\n'); f.flush()
for _ in range(6):
    m=json.loads(f.readline())
    if 'return' in m: print('STATUS:',m['return']); break
f.write(json.dumps({'execute':'screendump','arguments':{'filename':'/home/claude/vm/o1.ppm'}})+'\n'); f.flush()
for _ in range(6):
    m=json.loads(f.readline())
    if 'return' in m: break
"
python3 -c "from PIL import Image; Image.open('/home/claude/vm/o1.ppm').save('/home/claude/vm/o1.png')"
echo "TEST SEQUENCE DONE"
