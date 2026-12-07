#!/bin/bash
cd /home/claude/retools
NT=/home/claude/work/ref/xp/ntdll.dll
AD=/home/claude/work/ref/xp/advapi32.dll
run() { # name binary snap target
  local name="$1" bin="$2" snap="$3" tgt="$4"
  timeout 180 ./rea decompile "$bin" "$tgt" --snapshot "$snap" --format json \
      > /tmp/claude-0/re_$name.json 2>/tmp/claude-0/re_$name.err
  python3 -c "import json;d=json.load(open('/tmp/claude-0/re_$name.json'));print(d.get('normalized_result') or d.get('result') or '(none)')" \
      > /tmp/claude-0/re_$name.c 2>/dev/null || echo "PARSEFAIL $name"
  echo "done $name ($(stat -c%s /tmp/claude-0/re_$name.c 2>/dev/null) b)"
}
run NtPathToDos      "$NT" xpntdll.snap  RtlNtPathNameToDosPathName
run ImportHash       "$NT" xpntdll.snap  RtlComputeImportTableHash
run FindClearRuns    "$NT" xpntdll.snap  RtlFindClearRuns
run EnsureBuf        "$NT" xpntdll.snap  RtlpEnsureBufferSize
run MultiAppend      "$NT" xpntdll.snap  RtlMultiAppendUnicodeStringBuffer
run AppendPathElem   "$NT" xpntdll.snap  RtlAppendPathElement
run PrivDllName      "$NT" xpntdll.snap  RtlComputePrivatizedDllName_U
run GetLenHelper     "$NT" xpntdll.snap  0x7c920777
run IsExecFileType   "$AD" xpadvapi.snap SaferiIsExecutableFileType
run IsTokenUntrusted "$AD" xpadvapi.snap IsTokenUntrusted
run SaferCreate      "$AD" xpadvapi.snap CreateCodeAuthzLevel
run GetLevelInfo     "$AD" xpadvapi.snap SaferGetLevelInformation
echo "REBATCHDONE"
