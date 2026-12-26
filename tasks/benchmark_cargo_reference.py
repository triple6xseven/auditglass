#!/usr/bin/env python3
"""Independent read-only standard-library metadata reference. No network,
installation, code execution from inputs, names or advisory IDs in output."""
import collections, hashlib, json, os, re, sys, tomllib, zipfile

if len(sys.argv)!=3: raise SystemExit('usage: script Cargo.lock local_osv.zip')
lock,archive=sys.argv[1:]
if os.path.getsize(lock)>16*1024*1024 or os.path.getsize(archive)>256*1024*1024:
 raise SystemExit('reference fixture too large')
from pathlib import Path
if hashlib.sha256(Path(lock).read_bytes()).hexdigest() not in {
 '88ed7154ae68b1d6eb3d6363d34fd889282c90a578491abff87e32c9da8dd5ae',
 'dd97728b1106aded2723752bb6fe10297b5e596418619c55c8627794d1bbb1d3'}:
 raise SystemExit('unexpected historical lockfile')
if hashlib.sha256(Path(archive).read_bytes()).hexdigest()!='29c7227de3a137f46ff7c30c778e337ee50fa648abc3b7a6952ee7f1b9f7d831':
 raise SystemExit('unexpected OSV snapshot')
canon=lambda s:s.lower().replace('_','-')
raw=tomllib.load(open(lock,'rb'))['package']
reg=[r for r in raw if r.get('source') in ('registry+https://github.com/rust-lang/crates.io-index','registry+https://index.crates.io/','sparse+https://index.crates.io/')]
packages=collections.defaultdict(set)
for r in reg: packages[canon(r['name'])].add(r['version'])
semver=re.compile(r'^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$')
def precedence(value):
 m=semver.fullmatch(value)
 if not m: raise ValueError('invalid SemVer')
 a,b,c,pre,_=m.groups(); p=[]
 for token in pre.split('.') if pre else []:
  if token.isascii() and token.isdigit():
   if len(token)>1 and token[0]=='0':raise ValueError('invalid numeric prerelease')
   p.append((0,int(token)))
  else:p.append((1,token))
 return (int(a),int(b),int(c),int(pre is None),tuple(p))
low=(-1,-1,-1,0,())
def event_key(kind,val):
 return low if kind=='introduced' and val=='0' else precedence(val)
def interval_match(v,r):
 if r.get('type')!='SEMVER':raise ValueError('unsupported range')
 events=[]; limits=[]; kinds=[]
 for e in r['events']:
  if not isinstance(e,dict) or len(e)!=1:raise ValueError('event shape')
  kind,val=next(iter(e.items())); kinds.append(kind)
  if kind=='limit':limits.append(None if val=='*' else precedence(val));continue
  if kind not in ('introduced','fixed','last_affected'):raise ValueError('event type')
  events.append((event_key(kind,val),kind))
 if 'introduced' not in kinds or ('fixed' in kinds and 'last_affected' in kinds):raise ValueError('invalid events')
 if limits and not any(lim is None or v<lim for lim in limits):return False
 matched=False
 for at,kind in sorted(events):
  if kind=='introduced' and v>=at:matched=True
  elif kind=='fixed' and v>=at:matched=False
  elif kind=='last_affected' and v>at:matched=False
 return matched

def strict_pairs(pairs):
 d={}
 for k,v in pairs:
  if k in d: raise ValueError('duplicate key')
  d[k]=v
 return d

def sha256(path):
 h=hashlib.sha256()
 with open(path,'rb') as f:
  for chunk in iter(lambda: f.read(1024*1024),b''): h.update(chunk)
 return h.hexdigest()
assert interval_match(precedence('0.9.9-alpha'),{'type':'SEMVER','events':[{'introduced':'0'},{'fixed':'0.9.9'}]})
assert not interval_match(precedence('0.9.9+meta'),{'type':'SEMVER','events':[{'introduced':'0'},{'fixed':'0.9.9'}]})
assert interval_match(precedence('1.0.0'),{'type':'SEMVER','events':[{'introduced':'0'},{'last_affected':'1.0.0'}]})
assert not interval_match(precedence('2.0.0'),{'type':'SEMVER','events':[{'introduced':'0'},{'limit':'2.0.0'}]})
exact=set(); ranged=set(); unknown=set(); kinds=collections.Counter(); counts=collections.Counter(); relevant=set(); relevant_packages=set(); aliases={}; all_ids=set(); wildcard=0; relevant_types=collections.Counter(); active_types=collections.Counter(); coverage=collections.Counter(); unknown_entries=0; unknown_checks=0
with zipfile.ZipFile(archive) as z:
 members=z.infolist(); assert len(members)<=400000 and len({m.filename for m in members})==len(members)
 expanded=sum(m.file_size for m in members); maximum=max((m.file_size for m in members),default=0)
 assert expanded<=512*1024*1024 and maximum<=16*1024*1024
 for member in members:
  if member.is_dir() or not member.filename.endswith('.json'):continue
  a=json.loads(z.read(member),object_pairs_hook=strict_pairs); aid=a['id']; counts['records']+=1; counts['duplicate_ids']+=int(aid in all_ids); all_ids.add(aid); aliases[aid]=a.get('aliases',[])
  if a.get('withdrawn'):counts['withdrawn']+=1;continue
  counts['active']+=1
  for x in a.get('affected',[]):
   pkg=x.get('package') or {}
   if pkg.get('ecosystem')!='crates.io' or not isinstance(pkg.get('name'),str):continue
   counts['active_crates_affected_entries']+=1
   active_types.update(r.get('type','missing') for r in x.get('ranges',[]))
   name=canon(pkg['name']); wildcard+=int(name=='*')
   if name not in packages:continue
   relevant.add(aid); relevant_packages.update((name,v) for v in packages[name]); counts['relevant_affected_entries']+=1
   counts['relevant_spelling_normalized']+=int(pkg['name']!=name)
   counts['relevant_entries_with_versions']+=int('versions' in x)
   counts['relevant_entries_nonempty_versions']+=int(bool(x.get('versions')))
   coverage[('range' if x.get('ranges') else 'no_range')+'_'+('versions' if x.get('versions') else 'no_versions')]+=1
   unknown_entries+=int(any(r.get('type')!='SEMVER' for r in x.get('ranges',[])))
   for r in x.get('ranges',[]):
    relevant_types[r.get('type','missing')]+=1
    kinds.update(next(iter(e)) for e in r.get('events',[]) if isinstance(e,dict) and e)
    counts['relevant_ranges']+=1
    if r.get('type')=='SEMVER':
     raw_keys=[]
     try:
      for e in r['events']:
       k,val=next(iter(e.items()));raw_keys.append(event_key(k,val) if k!='limit' else (precedence(val) if val!='*' else (10**100,0,0,0,())))
      counts['unsorted_ranges']+=int(raw_keys!=sorted(raw_keys))
     except ValueError:counts['invalid_range_events']+=1
   for v in packages[name]:
    counts['relevant_package_version_checks']+=1;t=(name,v,aid);unknown_here=False
    if v in x.get('versions',[]):exact.add(t)
    for r in x.get('ranges',[]):
     try:
      if interval_match(precedence(v),r):ranged.add(t)
     except (ValueError,TypeError,KeyError):unknown.add(t);unknown_here=True
    unknown_checks+=int(unknown_here)
union=exact|ranged
matched={x[2] for x in union}; parent={i:i for i in matched}; alias_to_match={}
def root(i):
 while parent[i]!=i:i=parent[i]
 return i
for aid in sorted(matched):
 for alias in aliases.get(aid,[])+[aid]:
  if alias in alias_to_match:
   x,y=root(aid),root(alias_to_match[alias]);parent[x]=y
  else:alias_to_match[alias]=aid
print(json.dumps({'lock_sha256':sha256(lock),'archive_sha256':sha256(archive),'archive_bytes':os.path.getsize(archive),'archive_members':len(members),'expanded_bytes':expanded,'max_entry':maximum,'lock_rows':len(raw),'registry_rows':len(reg),'unique_canonical_lock_tuples':sum(map(len,packages.values())),'canonical_names':len(packages),'other_local':len(raw)-len(reg),'counts':dict(counts),'active_range_types':dict(active_types),'relevant_range_types':dict(relevant_types),'relevant_event_kinds':dict(kinds),'relevant_advisory_ids':len(relevant),'relevant_locked_tuples':len(relevant_packages),'relevant_coverage':dict(coverage),'crates_wildcard_entries':wildcard,'literal_matches':len(exact),'semver_matches':len(ranged),'overlap':len(exact&ranged),'union_triples':len(union),'matched_locked_tuples':len({x[:2] for x in union}),'matched_advisory_ids':len(matched),'matched_alias_groups':len({root(i) for i in matched}),'unknown_relevant_unique_triples':len(unknown),'unknown_affected_entries':unknown_entries,'unknown_affected_locked_checks':unknown_checks,'matched_triples_sha256':hashlib.sha256(json.dumps(sorted(union),ensure_ascii=True,separators=(',',':')).encode()).hexdigest()},sort_keys=True,indent=2))
