#!/usr/bin/env python3
# goff4_drive_freeze.py -- on the already-booted VM, launch E:\GOFF4.BAT (full
# Office setup, which is the only path that reliably starts osppsvc on this image),
# then poll COM1 for osppsvc activity (GPA trace lines) and FREEZE the VM (QMP stop)
# the moment osppsvc is clearly alive -- so its PEB can be read before it idle-exits.
import time
src = open("/home/claude/vm/drive.py").read().split('if __name__')[0]
exec(src)
SER = "/home/claude/vm/w2krun-serial.log"

def gpa_count():
    try: return sum(1 for l in open(SER, "rb") if l.startswith(b"GPA "))
    except Exception: return 0

base = gpa_count()
f = conn()
# Start > Run > E:\GOFF4.BAT
click(f, 24, 591); time.sleep(2)
click(f, 83, 518); time.sleep(2)
typestr(f, "E:\\GOFF4.BAT"); time.sleep(0.5)
sendkey(f, "ret")
print("launched E:\\GOFF4.BAT; base_gpa=%d; waiting for osppsvc (PIDKEY)..." % base, flush=True)

frozen = False
for i in range(600):              # up to ~50 min
    time.sleep(5)
    g = gpa_count()
    if g > base + 5:              # osppsvc clearly alive and resolving APIs
        q(f, "stop")             # freeze the VM in place
        print("osppsvc ACTIVE (gpa %d) -> VM FROZEN at iter %d (t+%ds)" % (g, i, i*5), flush=True)
        frozen = True
        break
    if i % 12 == 0:
        print("  ...waiting iter=%d gpa=%d" % (i, g), flush=True)
print("FROZEN" if frozen else "NOT-FROZEN (no osppsvc activity within window)", flush=True)
