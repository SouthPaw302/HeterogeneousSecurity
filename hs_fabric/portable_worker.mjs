// Fixed synthetic policy workload, no external services or arbitrary commands.
import { readFileSync } from 'node:fs';
const p = JSON.parse(readFileSync(0, 'utf8'));
const ops = ['private_read','public_publish','admin_change'];
const keys = (o, names) => o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).sort().join(' ') === names.split(' ').sort().join(' ');
if (!keys(p,'run revision tasks') || !/^[a-zA-Z0-9_-]{1,128}$/.test(p.run) || !/^[a-f0-9]{40}$/.test(p.revision) || !Array.isArray(p.tasks) || p.tasks.length<1 || p.tasks.length>64) throw Error('plan');
const seen = new Set();
const results = p.tasks.map(t => {
  if (!keys(t,'id mask operation') || !/^[a-zA-Z0-9_-]{1,128}$/.test(t.id) || seen.has(t.id) || !Number.isInteger(t.mask) || t.mask<0 || t.mask>=4096 || !ops.includes(t.operation)) throw Error('task');
  seen.add(t.id);
  const f = Array.from({length:12}, (_,i)=>Boolean(t.mask & (1<<i)));
  const [classical,lattice,symmetric,hashes,pad,endpoint,edge,a,b,shared,clock,offline] = f;
  const approval = !offline && !shared && (!a || !b);
  const auth = (!classical && !edge) || (!lattice && !edge) || !offline;
  const integrity = (!hashes && !edge) || (!pad && !offline);
  const confidentiality = (!symmetric && !edge) || (!pad && !offline);
  return {...t, allowed: Boolean(approval && !endpoint && !clock && auth && integrity && (t.operation==='public_publish' || confidentiality) && (t.operation!=='admin_change' || !b))};
});
console.log(JSON.stringify({run:p.run, revision:p.revision, results}));
