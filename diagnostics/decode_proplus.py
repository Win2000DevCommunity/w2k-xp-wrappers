import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
def walk(parts):
    cur=fl.rootclus
    for p in parts: cur=fl.find(fl.readdir(cur),p)[3]
    return fl.readdir(cur)
ents=walk(['Program Files','Common Files','Microsoft Shared','OFFICE14','Office Setup Controller'])
pp=fl.find(ents,'PROPLUS')
data=fl.readfile(pp)
txt=data.decode('utf-16-le','replace')
print("=== PROPLUS head (first 1500 chars) ===")
print(txt[:1500])
print("\n=== PROPLUS tail (last 800 chars) ===")
print(txt[-800:])
