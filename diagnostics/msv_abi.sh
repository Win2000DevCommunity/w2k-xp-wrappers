#!/bin/bash
cd /home/claude
echo "[1/2] analyze msv1_0.dll -> snapshot"
retools/rea analyze work/ref/w2k/msv1_0.dll --snapshot retools/w2kmsv.snap --format json > /tmp/claude-0/msv_analyze.json 2>/dev/null
python3 -c "import json;r=json.load(open('/tmp/claude-0/msv_analyze.json'))['normalized_result'];print('  procs',r.get('procedure_count'),'strings',r.get('string_count'))"
echo "[2/2] decompile LsaApInitializePackage @0xc023"
retools/rea decompile work/ref/w2k/msv1_0.dll 0xc023 --snapshot retools/w2kmsv.snap --format json > /tmp/claude-0/msv_init.json 2>/dev/null
python3 -c "import json;c=json.load(open('/tmp/claude-0/msv_init.json'))['normalized_result'];open('/tmp/claude-0/msv_init.c','w').write(c if isinstance(c,str) else __import__('json').dumps(c,indent=1));print('  init lines:',(c if isinstance(c,str) else '').count(chr(10)))"
echo "DONE"
