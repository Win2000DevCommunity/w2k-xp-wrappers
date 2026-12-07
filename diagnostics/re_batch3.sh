#!/bin/bash
cd /home/claude/retools
NT=/home/claude/work/ref/xp/ntdll.dll
AD=/home/claude/work/ref/xp/advapi32.dll
OL=/home/claude/work/ref/xp/ole32.dll
run() {
  local name="$1" bin="$2" snap="$3" tgt="$4"
  timeout 200 ./rea decompile "$bin" "$tgt" --snapshot "$snap" --format json \
      > /tmp/claude-0/re_$name.json 2>/tmp/claude-0/re_$name.err
  python3 -c "import json;d=json.load(open('/tmp/claude-0/re_$name.json'));print(d.get('normalized_result') or d.get('result') or '(none)')" \
      > /tmp/claude-0/re_$name.c 2>/dev/null || echo "PARSEFAIL $name"
  echo "done $name ($(stat -c%s /tmp/claude-0/re_$name.c 2>/dev/null) b)"
}
run IsExecInner     "$AD" xpadvapi.snap 0x77df98c6
run CoProcId        "$OL" xpole32.snap  CoGetProcessIdentifier
run CredSessTypes   "$AD" xpadvapi.snap CredGetSessionTypes
run SaferSearchHash "$AD" xpadvapi.snap SaferiSearchMatchingHashRules
echo "RE3DONE"
