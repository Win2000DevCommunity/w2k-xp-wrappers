#!/bin/bash
cd /home/claude/retools
SU=/home/claude/work/ref/xp/setupapi.dll
run() {
  local name="$1" tgt="$2"
  timeout 1200 ./rea decompile "$SU" "$tgt" --snapshot xpsetupapi.snap --format json \
      > /tmp/claude-0/re_$name.json 2>/tmp/claude-0/re_$name.err
  python3 -c "import json;d=json.load(open('/tmp/claude-0/re_$name.json'));print(d.get('normalized_result') or d.get('result') or '(none)')" \
      > /tmp/claude-0/re_$name.c 2>/dev/null || echo "PARSEFAIL $name"
  echo "done $name ($(stat -c%s /tmp/claude-0/re_$name.c 2>/dev/null) b)"
}
run SetGetNonInteractive SetupGetNonInteractiveMode
run SetSetNonInteractive SetupSetNonInteractiveMode
run CmIsVersionAvail     CM_Is_Version_Available
run SetupQueueCount      SetupGetFileQueueCount
run pSetupMultiSzAppend  pSetupAppendStringToMultiSz
run pSetupMultiSzToArray pSetupQueryMultiSzValueToArray
echo "RESETUPDONE"
