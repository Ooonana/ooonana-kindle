// SPDX-License-Identifier: Apache-2.0
// Offline audit of GitHub JSON snapshots; does not download or verify binary bytes.
// Run: node audit-baseline.cjs snapshots.json
function audit(s){
  const need=(ok,msg)=>{if(!ok)throw Error(msg)};
  const pin={
    "Readom.sh":[7828380,"20a7f7e86860ccdb35d05cadf9d7e15e8c3204e952bebff94c828e28401c8ac1"],
    "readom-system-v0.1.0.img.zst":[190831781,"497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f"],
    "SHA256SUMS":[171,"655448f492bbebeb1b36c2e97447b6f91011a05373cdd2ab39dd27f62f65c666"],
    "linux-3.0.35-amazon-5.16.2.1.1.tar.gz":[119420718,"fa89453deb9947700cbebde2e840230e69969549be2116a0a72331ac5d2fe6c9"],
    "Readom-aosp-sources.tar.xz":[28506024,"ec2c3d3e9a09b19dd0d8481d9c4727bd5c5133e1e3722a5027bbfbcafc14ca12"],
    "einkbro-16.7.1-source.tar.gz":[14534339,"255d8064c529f853308147d795495f099ef5624327b3eedc7e5e129ada8eb54e"],
    "rime-ice-da1fbe6-source.tar.gz":[16782935,"6e6c0e8c00b969690dbc8b394b0a8f8cb0ed3ad348297ad631de1790c693eebb"],
    "sources.json":[13742,"2535bef791abbae5e7f469dd3a50d4d2a5161ff703043e5372b95d6e32f9f874"],
    "SOURCES.md":[5517,"29942510a9170356262806301f83d96eb6dc4ec8f39bcae5aa14412ad97acb13"]
  };
  need(s.tag.ref==="refs/tags/v0.1.0"&&s.tag.object.type==="commit"&&s.tag.object.sha==="3d22a5f2f200cfe7c35f076b2438802a4f86f727","tag mismatch");
  need(s.release.tag_name==="v0.1.0"&&s.release.draft===false&&s.release.prerelease===false,"release state mismatch");
  need(Array.isArray(s.release.assets)&&s.release.assets.length===Object.keys(pin).length,"asset count");
  const seen=new Set();
  for(const a of s.release.assets){
    need(Object.hasOwn(pin,a.name)&&!seen.has(a.name),"unexpected/duplicate asset");
    seen.add(a.name);const [size,hash]=pin[a.name];
    need(a.size===size&&a.digest==="sha256:"+hash&&a.state==="uploaded","asset metadata mismatch: "+a.name);
    need(a.browser_download_url==="https://github.com/hbyxabc/readom/releases/download/v0.1.0/"+a.name,"asset URL mismatch");
  }
  need(s.lock.kernel.member_sha256===pin["linux-3.0.35-amazon-5.16.2.1.1.tar.gz"][1],"kernel lock mismatch");
  need(s.lock.cross_compiler.revision==="0390252b6bcc6217966ade31d07f8b12f6f78f89"&&s.lock.cross_compiler.archive_sha256==="c6e5c7a8eb4ce4e7c13a2051f314fac57d1afc76b0d9179ddd244ea2560fe55d","compiler lock mismatch");
  const maps=(t,sha,count)=>{need(t.sha===sha&&t.truncated===false,"tree identity/truncation");const m=new Map();for(const e of t.tree){if(e.type==="tree")continue;need(e.type==="blob"&&!m.has(e.path)&&/^[0-9a-f]{40}$/.test(e.sha),"unexpected tree entry");m.set(e.path,e.mode+":"+e.sha)}need(m.size===count,"blob count");return m};
  const a=maps(s.up,"82e7c1dda5c6595c92699926170ea61f8784e355",952),b=maps(s.baseline,"417d1cedac22dff647fc049f6453f0749b2341c2",955);
  const changes=[...a].filter(([k,v])=>b.has(k)&&b.get(k)!==v).map(([k])=>k).sort();
  const added=[...b.keys()].filter(k=>!a.has(k)).sort(),removed=[...a.keys()].filter(k=>!b.has(k));
  const expected=[".github/ISSUE_TEMPLATE/port.yml",".github/pull_request_template.md",".github/workflows/tests.yml","CHANGELOG.en.md","CHANGELOG.md","CONTRIBUTING.en.md","CONTRIBUTING.md","README.en.md","README.md","docs/img/hero.jpg","docs/install.en.md","docs/install.md","docs/open-items.en.md","docs/open-items.md","tools/run-tests.py"].sort();
  need(JSON.stringify(changes)===JSON.stringify(expected)&&JSON.stringify(added)===JSON.stringify([".github/workflows/cloud-diagnostics.yml","tools/check-pr-scope.py","tools/tests/test_pr_scope.py"].sort())&&removed.length===0,"unexpected source tree delta");
  return {metadata_only:true,asset_count:seen.size,tag_blobs:a.size,baseline_blobs:b.size,unchanged:a.size-changes.length,changed:changes.length,added:added.length,removed:removed.length,changed_paths:changes,added_paths:added};
}
function negativeTests(input){
  const cases=[
    ["tag movement",s=>s.tag.object.sha="0".repeat(40)],
    ["asset digest",s=>s.release.assets.find(a=>a.name==="Readom.sh").digest="sha256:"+"0".repeat(64)],
    ["asset size",s=>s.release.assets.find(a=>a.name==="Readom.sh").size++],
    ["duplicate asset",s=>s.release.assets[0]=s.release.assets[1]],
    ["draft release",s=>s.release.draft=true],
    ["truncated tree",s=>s.up.truncated=true],
    ["functional delta",s=>s.baseline.tree.find(e=>e.path==="installer/install/install.c").sha="0".repeat(40)],
    ["kernel pin",s=>s.lock.kernel.member_sha256="0".repeat(64)],
    ["compiler pin",s=>s.lock.cross_compiler.archive_sha256="0".repeat(64)]
  ];
  return cases.map(([name,mutate])=>{const s=JSON.parse(JSON.stringify(input));mutate(s);try{audit(s)}catch(e){return {name,rejected:true,reason:e.message}}throw Error("negative accepted: "+name)});
}
const fs = require('node:fs');
if(process.argv.length!==3) throw Error('usage: node audit-baseline.cjs snapshots.json');
const input=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
console.log(JSON.stringify({result:audit(input),negative_tests:negativeTests(input)},null,2));
