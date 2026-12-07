#!/bin/bash
cd /home/claude
# 1. locate CreateProcessAsUserW import symbol
retools/rea search work/ref/w2k/services.exe "CreateProcessAsUserW" --snapshot retools/w2ksvc.snap --format json 2>/dev/null > /tmp/claude-0/w2k_cpau_sym.json
ADDR=$(python3 -c "import json;nr=json.load(open('/tmp/claude-0/w2k_cpau_sym.json'))['normalized_result'];print(nr[0]['address'] if nr else '')")
echo "CreateProcessAsUserW sym addr: $ADDR"
# 2. xref it
retools/rea xrefs work/ref/w2k/services.exe "$ADDR" --snapshot retools/w2ksvc.snap --format json 2>/dev/null > /tmp/claude-0/w2k_cpau_xref.json
python3 -c "import json;nr=json.load(open('/tmp/claude-0/w2k_cpau_xref.json'))['normalized_result'];print('xrefs:',nr)"
