import test from 'node:test';
import assert from 'node:assert/strict';
import {runIntegratedDemonstration} from '../../scripts/demo-integrated-security.mjs';

test('official integrated policy preserves real safe/unsafe/inconclusive checks across four targets and optimization modes',async()=>{
 const result=await runIntegratedDemonstration();
 assert.equal(result.executions,24);assert.ok(result.astChanges>0);
 for(const scenario of ['safe','unsafe','inconclusive'])assert.equal(result.rows.filter(r=>r.scenario===scenario).length,8);
});
