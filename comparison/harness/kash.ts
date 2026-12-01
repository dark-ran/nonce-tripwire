import { decodeProgramAccount, decodeProgramDataHeader } from "../repos/Overwatch/packages/core/src/decoders/loader";
const rpc=async(m:string,p:any[])=>{await new Promise(r=>setTimeout(r,700));return (await (await fetch("https://api.mainnet-beta.solana.com",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:m,params:p})})).json() as any).result};
for(const a of ["6xNqPRTd9V71N8KBp1X3x87rEA2sLiLsDqU7gQ4MuwBe","J3tSyyhaeokZc9VnogXR9anQMeA9FjKn8fnnjrLTkuN5","Jr8Bd8efPfNYHW65vZrVzeLbYkzy1oo3QB3i8cYdDcy"]){
 const r=await rpc("getAccountInfo",[a,{encoding:"base64"}]); const o=r.value?.owner; let s=`${a} owner=${o}`;
 if(o==="BPFLoaderUpgradeab1e11111111111111111111111"){const pd=decodeProgramAccount(new Uint8Array(Buffer.from(r.value.data[0],"base64"))).programDataAddress; const q=await rpc("getAccountInfo",[pd,{encoding:"base64",dataSlice:{offset:0,length:45}}]); const h=decodeProgramDataHeader(new Uint8Array(Buffer.from(q.value.data[0],"base64"))); s+=` upgradeAuthority=${h.upgradeAuthority}`;}
 console.log(s);}
