const {readFileSync}=require("node:fs");
const {webcrypto}=require("node:crypto");
const {TextEncoder}=require("node:util");
const vm=require("node:vm");
const assert=require("node:assert/strict");
const test=require("node:test");
const html=readFileSync("docs/playground.html","utf8");
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1];
const context=vm.createContext({TextEncoder,crypto:webcrypto});
vm.runInContext(script,context);
const outcomes={normal:1,injection:0,replay:1,abuse:0,tenant:0,tamper:0,expired:0};
for(const [name,effects] of Object.entries(outcomes)){
  test(name,async()=>{const r=await context.runCase(name,webcrypto);assert.equal(r.effects,effects);assert.equal(r.pass,true);if(name==="replay")assert.match(r.results[1],/replay/);});
}
test("unknown case rejected",async()=>assert.rejects(context.runCase("unknown",webcrypto),/Unknown/));
