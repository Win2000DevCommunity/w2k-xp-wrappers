import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
cands=[(e[5],e) for e in root if (e[0] or e[1]).upper().startswith('OSETUP') and not(e[2]&0x10)]
cands.sort(reverse=True)
e=cands[0][1]
data=fl.readfile(e).decode('latin1','replace'); lines=data.splitlines()
print("newest log:",cands[0][1][0] or cands[0][1][1])
# Did the DEFERRED license work run? look for these substrings
for kw in ['Populating the Token Store','Installing PIDKEY','proof of purchase','InstallProofOfPurchase','OSPPInstall','Installing license','Token Store','CAInstallLicenses:  ']:
    n=sum(kw.lower() in l.lower() for l in lines)
    print("  %-30s occurrences=%d"%(kw,n))
# Show every line mentioning CAInstallLicenses or CAInstallSppPlugin (full action trace)
print("\n--- CAInstallLicenses / CAInstallSppPlugin action lines ---")
for l in lines:
    if 'CAInstallLicenses' in l or 'CAInstallSppPlugin' in l:
        print("  ",l.strip()[:150])
