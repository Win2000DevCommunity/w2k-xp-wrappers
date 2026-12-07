#!/bin/bash
cd /home/claude/retools
XP=/home/claude/work/ref/xp/advapi32.dll
W2K=/home/claude/work/ref/w2k/advapi32.dll
run() {
  local name="$1" bin="$2" snap="$3" tgt="$4"
  timeout 300 ./rea decompile "$bin" "$tgt" --snapshot "$snap" --format json \
    > /tmp/claude-0/re_$name.json 2>/tmp/claude-0/re_$name.err
  python3 -c "import json;d=json.load(open('/tmp/claude-0/re_$name.json'));print(d.get('normalized_result') or '(none)')" \
    > /tmp/claude-0/re_$name.c 2>/dev/null
  echo "done $name ($(stat -c%s /tmp/claude-0/re_$name.c 2>/dev/null) b)"
}
run XpCreateWellKnownSid "$XP"  xpadvapi.snap  CreateWellKnownSid
run W2kCreateWellKnownSid "$W2K" w2kadvapi.snap CreateWellKnownSid
run XpIsWellKnownSid     "$XP"  xpadvapi.snap  IsWellKnownSid
echo "SID BATCH DONE"
