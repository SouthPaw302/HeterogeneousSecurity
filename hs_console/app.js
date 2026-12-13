'use strict';
const el=id=>document.getElementById(id);
let generation=0;
function clear(){generation++;el('token').value='';el('view').hidden=true;el('metrics').replaceChildren();el('gates').replaceChildren();el('tenant').textContent='';el('status').textContent='No tenant selected.';}
el('clear').addEventListener('click',clear);
el('load').addEventListener('click',async()=>{
 const token=el('token').value;clear();const attempt=generation;
 if(!/^[a-f0-9]{64}$/.test(token)){el('status').textContent='Enter a valid local access token.';return;}
 el('status').textContent='Loading…';
 try{
  const r=await fetch('/api/snapshot',{headers:{Authorization:'Bearer '+token},cache:'no-store',redirect:'error'});
  if(!r.ok)throw Error('denied');const data=await r.json();
  const readiness=await fetch('/api/readiness',{headers:{Authorization:'Bearer '+token},cache:'no-store',redirect:'error'});
  if(!readiness.ok)throw Error('denied');const review=await readiness.json();
  if(attempt!==generation)return;
  if(review.tenant!==data.tenant || review.commercial_ready!==false || review.deployment_authorized!==false)throw Error('scope');
  for(const gate of review.gates){const li=document.createElement('li');li.textContent=gate.requirement+' — '+gate.status;el('gates').append(li);}
  el('tenant').textContent='Tenant '+data.tenant;
  for(const [k,label] of Object.entries({attempts:'Requests tested',expected_denials:'Expected denials',observed_denials:'Observed denials',committed:'Synthetic commits',unexpected:'Unexpected outcomes',elapsed_ms:'Elapsed milliseconds'})){
   const card=document.createElement('article');const name=document.createElement('p');const val=document.createElement('strong');name.textContent=label;val.textContent=String(data.metrics[k]);card.append(name,val);el('metrics').append(card);
  }
  el('view').hidden=false;el('status').textContent='Synthetic tenant report loaded.';
 }catch{if(attempt===generation)el('status').textContent='Access denied or console unavailable.';}
});
