import { findVaultIndex } from "../repos/Overwatch/packages/core/src/decoders/squads";
import bs58 from "bs58";
const rpc=async(m:string,p:any[])=>{await new Promise(r=>setTimeout(r,700));return (await (await fetch("https://api.mainnet-beta.solana.com",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:m,params:p})})).json() as any)};
const UA="CrMb7wU8uDcoHtwvPYXtLkpsM3AtEuLXGAoXGqLnRBqg";
for(const m of ["6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw","AZTvQJTWmH9Yn88hR8CQFfeF8xYkr1xa71rHnP4DMdC6"]) console.log("upgradeAuth is vault of",m,"->",findVaultIndex(m,UA));
const r=await rpc("getProgramAccounts",["Jr8Bd8efPfNYHW65vZrVzeLbYkzy1oo3QB3i8cYdDcy",{encoding:"base64",dataSlice:{offset:0,length:400},filters:[{dataSize:undefined}].slice(1)}]);
const list=r.result??r; console.log("kash program accounts:",Array.isArray(list)?list.length:JSON.stringify(r).slice(0,200));
const want:Record<string,string>={DNJG:"DNJGLJqV6kd43S2gepkbGFHi4mumdHeaiUb8AA6memqS",vault6mEY:"4ALvpVPs28UvVDXsNamng248U2vNXFgrciWBjVpgSsNT",vaultAZTv:"6Az6KtiDt5ZNMzgxvzE7K2nwrEum9Ry7Kmdjnzv3PsMw",UA};
if(Array.isArray(list)){const hit:string[]=[];for(const a of list){const d=Buffer.from(a.account.data[0],"base64");for(const[k,v]of Object.entries(want)){if(d.includes(Buffer.from(bs58.decode(v))))hit.push(`${k} in ${a.pubkey}`)}}console.log("refs:",hit.slice(0,20).join("; ")||"none");}
