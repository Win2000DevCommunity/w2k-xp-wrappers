raw=open('/tmp/claude-0/TOKENS.DAT','rb').read()
import re
# Extract UTF-16LE text runs (>=24 wide chars) that look like XML
def wide_runs(minlen=24):
    out=[]; i=0; n=len(raw)
    cur=[]
    start=None
    j=0
    while j+1 < n:
        lo=raw[j]; hi=raw[j+1]
        if hi==0 and 0x09<=lo<0x7f:
            if start is None: start=j
            cur.append(chr(lo)); j+=2
        else:
            if start is not None and len(cur)>=minlen:
                out.append((start,''.join(cur)))
            cur=[]; start=None; j+=2 if hi==0 else 1
    return out
runs=wide_runs(20)
# find runs mentioning pkey config / GroupId
key=[r for r in runs if ('GroupId' in r[1] or 'PartNumber' in r[1] or 'ProductKeyConfiguration' in r[1] or 'KeyRange' in r[1] or 'ActConfigId' in r[1] or 'Pid' in r[1] or 'pkey' in r[1].lower())]
print("total wide runs:",len(runs)," pkeyconfig-related:",len(key))
# print the longest few related runs
key.sort(key=lambda r:-len(r[1]))
for off,txt in key[:6]:
    print("\n==== off=0x%x len=%d ===="%(off,len(txt)))
    print(txt[:1500])
