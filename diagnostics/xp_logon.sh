#!/bin/bash
cd /home/claude
echo "[1] locate LogonUserExW"
retools/rea search work/ref/xp/services.exe "LogonUserExW" --snapshot retools/xpsvc.snap --format json 2>/dev/null > /tmp/claude-0/xp_lue_sym.json
python3 -c "import json;nr=json.load(open('/tmp/claude-0/xp_lue_sym.json'))['normalized_result'];print(' sym:',nr)"
ADDR=$(python3 -c "import json;nr=json.load(open('/tmp/claude-0/xp_lue_sym.json'))['normalized_result'];print(nr[0]['address'] if nr else '')")
echo "[2] xref $ADDR"
retools/rea xrefs work/ref/xp/services.exe "$ADDR" --snapshot retools/xpsvc.snap --format json 2>/dev/null > /tmp/claude-0/xp_lue_xref.json
python3 -c "import json;nr=json.load(open('/tmp/claude-0/xp_lue_xref.json'))['normalized_result'];print(' xrefs:',nr)"
CALLER=$(python3 -c "import json;nr=json.load(open('/tmp/claude-0/xp_lue_xref.json'))['normalized_result'];print(nr[0] if nr else '')")
echo "[3] decompile caller $CALLER"
retools/rea decompile work/ref/xp/services.exe "$CALLER" --snapshot retools/xpsvc.snap --format json 2>/dev/null > /tmp/claude-0/xp_lue_caller.json
python3 -c "import json;c=json.load(open('/tmp/claude-0/xp_lue_caller.json')).get('normalized_result');open('/tmp/claude-0/xp_lue_caller.c','w').write(c if isinstance(c,str) else 'ERR');print(' caller lines:',(c if isinstance(c,str) else '').count(chr(10)))"
echo DONE
