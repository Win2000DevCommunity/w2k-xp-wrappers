#!/bin/bash
cd /home/claude/retools
AD=/home/claude/work/ref/xp/advapi32.dll
run() { local name="$1" tgt="$2"
  timeout 220 ./rea decompile "$AD" "$tgt" --snapshot xpadvapi.snap --format json \
     > /tmp/claude-0/re_$name.json 2>/tmp/claude-0/re_$name.err
  python3 -c "import json;d=json.load(open('/tmp/claude-0/re_$name.json'));print(d.get('normalized_result') or '(none)')" > /tmp/claude-0/re_$name.c 2>/dev/null
  echo "done $name ($(stat -c%s /tmp/claude-0/re_$name.c 2>/dev/null) b)"
}
run CredReadDom  CredReadDomainCredentialsW
run CredGetTInfo CredGetTargetInfoW
run CredpConvert CredpConvertCredential
echo DONECREDDOM
