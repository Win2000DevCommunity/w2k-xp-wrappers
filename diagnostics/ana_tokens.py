raw=open('/tmp/claude-0/TOKENS.DAT','rb').read()
print("size",len(raw))
# header
print("hdr:",raw[:32].hex())
import re
def hits(needle, wide=False):
    pat=needle.encode('utf-16-le') if wide else needle.encode('latin1')
    return [m.start() for m in re.finditer(re.escape(pat), raw)]
for s in ['pkeyconfig','PKeyConfig','PKEYCONFIG','pkey','PKey','SppPkeyHintSkuId','HintSkuId','ProductKeyConfiguration','ProofOfPurchase','ProductKey','msft:rm','PidKey','PIDKEY','GroupId','EditionId','ActConfigId','ACID']:
    a=len(hits(s,False)); w=len(hits(s,True))
    if a or w: print(f"  {s:28s} ascii={a:4d}  wide={w:4d}")
print("--- ACIDs ---")
for s in ['6F327760','FDF3ECB9','191301D3','6f327760','fdf3ecb9','191301d3']:
    a=len(hits(s,False)); w=len(hits(s,True))
    if a or w: print(f"  {s:12s} ascii={a} wide={w}")
