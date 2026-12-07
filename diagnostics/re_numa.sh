#!/bin/bash
cd /home/claude/retools
K=/home/claude/work/ref/xp/kernel32.dll
run() { local name="$1" tgt="$2"
  timeout 220 ./rea decompile "$K" "$tgt" --snapshot xpkernel.snap --format json \
     > /tmp/claude-0/re_$name.json 2>/tmp/claude-0/re_$name.err
  python3 -c "import json;d=json.load(open('/tmp/claude-0/re_$name.json'));print(d.get('normalized_result') or '(none)')" > /tmp/claude-0/re_$name.c 2>/dev/null
  echo "done $name ($(stat -c%s /tmp/claude-0/re_$name.c 2>/dev/null) b)"
}
run NumaHighestNode  GetNumaHighestNodeNumber
run NumaNodeProcMask GetNumaNodeProcessorMask
run NumaProcNode     GetNumaProcessorNode
run NumaAvailMemNode GetNumaAvailableMemoryNode
run NumaProcMap      GetNumaProcessorMap
run NumaAvailMem     GetNumaAvailableMemory
run NumaVirtQuery    NumaVirtualQueryNode
run LogicalProcInfo  GetLogicalProcessorInformation
echo RENUMADONE
