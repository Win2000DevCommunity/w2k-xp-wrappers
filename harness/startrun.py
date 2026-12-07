#!/usr/bin/env python3
# Reliable Start>Run>clear>type for the W2K VM. Does NOT press Enter (caller
# screenshots to verify, then sends ret). Usage: python3 startrun.py "<command>"
import sys, subprocess, time
CMD = sys.argv[1]
D='/home/claude/vm'
def click(x,y): subprocess.run(['python3','click.py','click',str(x),str(y)], cwd=D, capture_output=True)
def key(k): subprocess.run(['python3','qmp.py','mon.sock','sendkey:'+k], cwd=D, capture_output=True)
# 1) defocus any selected desktop icons by clicking an empty area
click(450, 250); time.sleep(0.6)
# 2) Start menu
click(16, 459); time.sleep(1.2)
# 3) Run... menu item
click(83, 398); time.sleep(1.2)
# 4) click into the Open field
click(190, 361); time.sleep(0.4)
# 5) clear whatever MRU text is there
key('end'); key('shift,home'); key('delete'); time.sleep(0.5)
# 6) type the command
subprocess.run(['python3','type_cmd.py',CMD], cwd=D, capture_output=True)
time.sleep(0.4)
print("startrun typed:", CMD)
