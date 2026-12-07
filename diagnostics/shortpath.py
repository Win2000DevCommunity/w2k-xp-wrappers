import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
lfnpath=['Program Files','Common Files','Microsoft Shared','OFFICE14','Office Setup Controller','PROPLUS']
cur=fl.rootclus; shorts=[]
for comp in lfnpath:
    e=fl.find(fl.readdir(cur),comp)
    if not e: print("MISSING:",comp); break
    shorts.append(e[1])  # short name
    if not(e[2]&0x10): 
        print("final file:",comp,"short=",e[1],"attr=0x%02x size=%d"%(e[2],e[4]))
        break
    cur=e[3]
print("SHORT PATH COMPONENTS:")
for s in shorts: print("   ",s)
print("\nfatdel args:", ' '.join('"%s"'%s for s in shorts))
