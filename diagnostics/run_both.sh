#!/bin/bash
# Full comparative validation: deploy the freshly-built suite to both images,
# run comptest on W2K then on XP, capturing each COM1 log.
set +e
echo "########## DEPLOY + RUN W2K ##########"
cd /home/claude/vm
W2KIMG=/home/claude/vm/w2ktest.img bash deploy_ct.sh 2>&1 | tail -2
timeout 360 bash run_ct.sh > /tmp/claude-0/w2k_safer.txt 2>&1
pkill -f qemu-system-i386 2>/dev/null; sleep 3

echo "########## DEPLOY + RUN XP ##########"
W2KIMG=/home/claude/vm-xp/xp.img bash /home/claude/vm/deploy_ct.sh 2>&1 | tail -2
cd /home/claude/vm-xp
timeout 360 bash run_ct_xp.sh > /tmp/claude-0/xp_safer.txt 2>&1
pkill -f qemu-system-i386 2>/dev/null; sleep 2
echo "BOTHDONE"
