import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
# root listing: find OIC.XML and any *.XML at root
root=fl.readdir(fl.rootclus)
for e in root:
    if e[1].endswith('.XML') or 'OIC' in e[1].upper() or e[1].endswith('.REG') or e[1].endswith('.BAT'):
        print("ROOT:", e[1], e[0], e[4], e[5])
# try read OIC.XML
oic=fl.find(root,'OIC.XML')
if oic:
    data=fl.readfile(oic).decode('latin1','replace')
    print("\n--- OIC.XML ---"); print(data)
else:
    print("OIC.XML not at root")
