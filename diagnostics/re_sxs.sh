#!/bin/bash
cd /home/claude/retools
NT=/home/claude/work/ref/xp/ntdll.dll
run() { local name="$1" tgt="$2"
  timeout 240 ./rea decompile "$NT" "$tgt" --snapshot xpntdll.snap --format json \
     > /tmp/claude-0/re_$name.json 2>/tmp/claude-0/re_$name.err
  python3 -c "import json;d=json.load(open('/tmp/claude-0/re_$name.json'));print(d.get('normalized_result') or '(none)')" > /tmp/claude-0/re_$name.c 2>/dev/null
  echo "done $name ($(stat -c%s /tmp/claude-0/re_$name.c 2>/dev/null) b)"
}
run SxsCreate      RtlCreateActivationContext
run SxsAddRef      RtlAddRefActivationContext
run SxsRelease     RtlReleaseActivationContext
run SxsActivate    RtlActivateActivationContext
run SxsDeactivate  RtlDeactivateActivationContext
run SxsGetActive   RtlGetActiveActivationContext
run SxsQueryInfo   RtlQueryInformationActivationContext
run SxsFindString  RtlFindActivationContextSectionString
run SxsFindGuid    RtlFindActivationContextSectionGuid
run SxsZombify     RtlZombifyActivationContext
run SxsIsActive    RtlIsActivationContextActive
echo RESXSDONE
