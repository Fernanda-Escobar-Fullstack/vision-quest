import {writeFile} from 'node:fs/promises';
import {DEFAULT_VERIFIER_CONTRACTS} from '../src/security/contracts/defaultVerifierContracts.ts';
const folders={secrets:'a-secrets',authentication:'b-authentication',api:'c-api',code:'d-code',dependencies:'e-dependencies',web:'f-web',monitoring:'g-monitoring',production:'h-production'};
const types={int:'integer_config_value',bool:'boolean_config_value',string:'string_config_value',int_list:'integer_list_config_value',bool_list:'boolean_list_config_value',string_list:'string_list_config_value'};
for(const [module,folder]of Object.entries(folders)){
 const contracts=DEFAULT_VERIFIER_CONTRACTS.filter(c=>c.module===module);
 const lines=['// Derived current-catalogue contract profile; not a separate parser.','// Shared syntax is defined in src/language/grammar/visionquest.ebnf.',`${module}_verifier_reference = "${module}", ".", ${module}_verifier_name ;`,`${module}_verifier_name = ${contracts.map(c=>JSON.stringify(c.name)).join(' | ')} ;`,''];
 for(const c of contracts){
  lines.push(`// ${c.id}: source=${c.source}, target=${c.target}, authorization_required=${c.authorizationRequired}.`);
  for(const [clause,fields]of [['option',c.options],['expectation',c.expectations]]){
   lines.push(`// Required ${clause} fields: ${Object.entries(fields).filter(([,f])=>f.required).map(([k])=>k).join(', ')||'none'}.`);
   const entries=Object.entries(fields).map(([name,f])=>`${JSON.stringify(name)}, ":", ${types[f.type]}, ";"`);
   if(entries.length)lines.push(`${module}_${c.name}_${clause}_entry = ${entries.join('\n  | ')} ;`);
   for(const [name,f]of Object.entries(fields))lines.push(`// ${name}: ${JSON.stringify(f)}.`);
  }
  lines.push('');
 }
 await writeFile(`src/security/modules/${folder}/${module}.ebnf`,lines.join('\n').trimEnd()+'\n');
}
await writeFile('tests/fixtures/contracts/default-verifier-contracts.json',JSON.stringify(DEFAULT_VERIFIER_CONTRACTS,null,2)+'\n');
console.log('Generated eight profiles and consolidated contract snapshot.');
