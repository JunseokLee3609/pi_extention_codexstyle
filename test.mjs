import assert from 'node:assert/strict';
import test from 'node:test';
import {existsSync, realpathSync} from 'node:fs';
import {mkdir, mkdtemp, rm, symlink, writeFile} from 'node:fs/promises';
import {homedir, tmpdir} from 'node:os';
import path from 'node:path';
import {createRequire} from 'node:module';

const pi = path.join(homedir(), '.local/bin/pi');
const root = process.env.PIROOT || (existsSync(pi) ? path.resolve(realpathSync(pi), '../../..') : '');
const skip = !root || !existsSync(path.join(root, 'dist/index.js')) || process.platform !== 'darwin';

test('standalone Pi tools share the sandbox, command ownership and reviewed public searches', {skip}, async t => {
  const base = await mkdtemp(path.join(tmpdir(), 'pi-terminal-'));
  const cwd = path.join(base, 'workspace');
  const agentDir = path.join(base, 'agent');
  const search = path.join(agentDir, 'web-search/v1');
  const saved = {...process.env};
  t.after(async () => {
    for (const key of ['PI_CODING_AGENT_DIR', 'WWW_PI_POLICY_KEY', 'PI_OFFLINE']) {
      if (key in saved) process.env[key] = saved[key];
      else delete process.env[key];
    }
    await rm(base, {recursive:true, force:true});
  });
  process.env.PI_CODING_AGENT_DIR = agentDir;
  process.env.PI_OFFLINE = '1';
  delete process.env.WWW_PI_POLICY_KEY;
  await mkdir(cwd);
  await mkdir(path.join(search, 'empty'), {recursive:true, mode:0o700});
  await writeFile(path.join(search, 'papers.py'), 'print(\'[{"title":"fixture paper"}]\')');
  await writeFile(path.join(search, 'ketch-pi'), '#!/bin/sh\necho \'[{"title":"fixture web"}]\'\n', {mode:0o700});
  await writeFile(path.join(agentDir, 'private'), 'private fixture');
  await writeFile(path.join(base, 'neighbor'), 'external fixture');
  await symlink(base, path.join(cwd, 'link'));

  const sdk = await import(root + '/dist/index.js');
  const lookup = createRequire(path.join(root, 'dist/index.js'));
  const ai = lookup.resolve.paths('@earendil-works/pi-ai')
    .map(dir => path.join(dir,'@earendil-works/pi-ai/dist/index.js')).find(existsSync);
  const {createAssistantMessageEventStream} = await import(ai);
  const model = {id:'gpt-6-luna', provider:'openai-codex', api:'openai-codex-responses',
    reasoning:true, contextWindow:272000, maxTokens:128000, input:['text']};
  const runtime = await sdk.ModelRuntime.create({modelsPath:null, authPath:path.join(agentDir, 'auth.json'),
    modelsStorePath:path.join(agentDir,'models.json'), allowModelNetwork:false, refreshOnCreate:false});
  const settingsManager = sdk.SettingsManager.inMemory({retry:{enabled:false}});
  const resourceLoader = new sdk.DefaultResourceLoader({cwd, agentDir, settingsManager,
    noExtensions:true, noContextFiles:true, noSkills:true, noPromptTemplates:true, noThemes:true,
    additionalExtensionPaths:[import.meta.dirname]});
  await resourceLoader.reload();
  assert.deepEqual(resourceLoader.getExtensions().errors, []);
  const manager = sdk.SessionManager.inMemory(cwd);
  const message = {role:'assistant', api:model.api, provider:model.provider, model:model.id,
    timestamp:Date.now(), content:[{type:'text', text:'fixture'}], stopReason:'stop',
    usage:{input:1, output:2, totalTokens:3, cacheRead:0, cacheWrite:0, cost:{total:0}}};
  manager.appendMessage({role:'user', content:'Fixture task', timestamp:Date.now()});
  manager.appendMessage(message);
  const {session} = await sdk.createAgentSession({cwd, agentDir, settingsManager,
    resourceLoader, modelRuntime:runtime, model, sessionManager:manager});
  t.after(() => session.dispose());
  let dialogs = 0;
  const status = new Map();
  await session.bindExtensions({onError:e=>assert.fail(e.error), uiContext:{
    setStatus:(k,v)=>status.set(k,v), notify(){}, select:async(_t,options)=>options[0],
    input:async()=> 'typed', confirm:async()=>{dialogs++;return false;}
  }});
  const tools = session.getActiveToolNames();
  assert.deepEqual([...tools].sort(), ['read','write','edit','bash','grep','find','ls','exec_command',
    'write_stdin','arxiv_search','openalex_search','ketch_search','ketch_docs','ketch_scrape',
    'get_goal','create_goal','update_goal','request_user_input','codemode','obs_recall','update_plan'].sort());
  const reviews = [];
  let verdict = 'allow';
  runtime.hasConfiguredAuth = () => true;
  assert.equal(runtime.getModel(model.provider, model.id)?.id, model.id);
  runtime.streamSimple = (selected,context,options) => {
    reviews.push({id:selected.id, reasoning:options.reasoning, tool:JSON.parse(context.messages[0].content[0].text).tool});
    const text = JSON.stringify({verdict, reason:'fixture decision'});
    return {result:async()=>({content:[{type:'text',text}], stopReason:'stop'})};
  };
  // Nested calls traverse Pi's schema validation, tool_call and tool_result hooks.
  async function tool(name, args, fails=false) {
    const outcome = await session._executeNestedToolCall('fixture', name, args, {});
    const text = outcome.result.content.map(part=>part.text).join('\n');
    assert.equal(!!outcome.isError, fails, name + ' ' + text);
    return {text, details:outcome.result.details};
  }
  const command = (name, args) => session.extensionRunner.getCommand(name).handler(
    args, session.extensionRunner.createCommandContext());
  // SoL-Pi sends the original twice, then exposes only a session-scoped lookup.
  const raw = 'sol-proof ' + 'log entry\n'.repeat(1500);
  const large = {role:'toolResult',toolName:'bash',toolCallId:'long-output',
    timestamp:Date.now(),isError:false,content:[{type:'text',text:raw}]};
  const projected = async () => (await session.extensionRunner.emitContext([large]))[0].content[0].text;
  assert.equal(await projected(), raw);
  assert.equal(await projected(), raw);
  const packed = await projected();
  const id = packed.match(/obs_[0-9a-f]{24}/)?.[0];
  assert.ok(id && packed.length < raw.length);
  assert.match((await tool('obs_recall',{id})).text,/sol-proof/);
  await tool('obs_recall',{id:'obs_'+'0'.repeat(24)},true);
  const fused = await tool('write',{path:'fusion',content:'fused',then_run:{command:'cat fusion'}});
  assert.match(fused.text,/then_run:succeeded[\s\S]*fused/);
  const denied = await tool('edit',{path:'fusion',oldText:'fused',newText:'safe',
    then_run:{command:'echo blocked > ../escape'}},true);
  assert.match(denied.text,/then_run:failed/);
  assert.match((await tool('read',{path:'fusion'})).text,/safe/);
  assert.equal(existsSync(path.join(base,'escape')),false);
  await tool('write',{path:'../outside',content:'blocked',then_run:{command:'echo no'}},true);
  assert.equal(existsSync(path.join(base,'outside')),false);
  await tool('write',{path:'inside',content:'original'});
  await tool('edit',{path:'inside',oldText:'original',newText:'changed'});
  assert.match((await tool('read',{path:'inside'})).text,/changed/);
  assert.equal(reviews.length,0);
  assert.match((await tool('read',{path:'../neighbor'})).text,/external fixture/);
  await tool('write',{path:'../new-file',content:'original'});
  await tool('edit',{path:'../new-file',oldText:'original',newText:'approved'});
  assert.match((await tool('read',{path:'../new-file'})).text,/approved/);
  assert.deepEqual(reviews.map(r=>r.tool),['read','write','edit','read']);
  verdict = 'block';
  await tool('read',{path:'../agent/private'},true);
  assert.equal(reviews.length,4);
  await tool('write',{path:'link/escape',content:'no'},true);
  await tool('edit',{path:'../neighbor',oldText:'fixture',newText:'no'},true);
  await tool('read',{path:'../neighbor'},true);
  assert.deepEqual(reviews.splice(0).slice(-3).map(r=>r.tool),['write','edit','read']);
  verdict = 'allow';
  await tool('bash',{command:'git init -q && git add inside && git diff --cached --name-only'}).then(r=>assert.match(r.text,/inside/));
  await tool('bash',{command:'echo forbidden > ../escape'},true);
  assert.equal(reviews.length,0);
  const request = {sandbox_permissions:'require_escalated',justification:'Test one reviewed operation.'};
  await tool('bash',{...request,command:'echo forbidden > ../escape'},true);
  assert.equal(existsSync(path.join(base,'escape')),false);
  assert.deepEqual(reviews,[{id:'gpt-6-luna',reasoning:'medium',tool:'bash'}]);
  verdict = 'block';
  await tool('bash',{...request,command:'touch denied'},true);
  assert.equal(existsSync(path.join(cwd,'denied')),false);
  verdict = 'allow';
  const start = await tool('exec_command',{...request,cmd:'read line; echo "got $line"',yield_time_ms:80});
  const session_id = start.details.session_id;
  assert(session_id);
  await tool('write_stdin',{session_id,chars:'',yield_time_ms:10});
  assert.equal(reviews.at(-1).tool,'exec_command');
  const completed = await tool('write_stdin',{session_id,chars:'hello\n',yield_time_ms:3000});
  assert.match(completed.text,/got hello/);
  assert.equal(reviews.at(-1).tool,'write_stdin');
  const answer = await tool('request_user_input',{questions:[{title:'Choice',options:['a','b']},{title:'Text'}]});
  assert.deepEqual(answer.details.answers.map(item=>item.answer),['a','typed']);
  await tool('create_goal',{objective:'A fixture goal'});
  assert.match(status.get('pi-context-goal'),/A fixture goal/);
  await command('goal','pause');
  assert.equal((await tool('get_goal',{})).details.goal.status,'paused');
  await command('goal','resume');
  await tool('update_goal',{status:'complete'});
  await command('goal','clear');
  assert.equal((await tool('get_goal',{})).details.goal,null);
  for (const name of ['ketch_search','ketch_search','arxiv_search','openalex_search']) {
    assert.match((await tool(name,{query:'test'})).text,/fixture (web|paper)/);
  }
  assert.equal(reviews.filter(r=>r.tool==='ketch_search').length,2);
  verdict = 'ask';
  await tool('ketch_search',{query:'test'},true);
  assert.equal(dialogs,0);
  verdict = 'allow';

  // Codemode itself is model-only. Use a scripted stream, never a live model.
  runtime.streamSimple = (selected, context) => {
    const {tool, file} = JSON.parse(context.messages[0].content[0].text);
    reviews.push({id:selected.id, tool});
    const text = JSON.stringify({verdict:file?'block':'allow', reason:'nested fixture decision'});
    return {result:async()=>({content:[{type:'text',text}], stopReason:'stop'})};
  };
  let turns = 0;
  runtime.getAuth = async()=>({auth:{apiKey:'test-only'}});
  session.agent.streamFunction = () => {
    const stream = createAssistantMessageEventStream();
    const code = 'text(typeof models); text(await tools.read({path:"inside"})); ' +
      'text(await tools.ketch_search({query:"test"})); ' +
      'try { text(await tools.write({path:"../escape",content:"no"})) } catch (error) { text(String(error)) }';
    const call = turns++ === 0;
    const output = {...message,timestamp:Date.now(),stopReason:call?'toolUse':'stop',
      content:call?[{type:'toolCall',name:'codemode',arguments:{code},id:'cm'}]:[{type:'text',text:'done'}]};
    stream.push({type:'done',reason:output.stopReason,message:output});
    stream.end();
    return stream;
  };
  await session.prompt('Fixture only',{expandPromptTemplates:false});
  const result = session.messages.find(item=>item.role==='toolResult' && item.toolName==='codemode');
  const output = result.content.map(part=>part.text).join('\n');
  assert.match(output,/undefined[\s\S]*changed[\s\S]*fixture web[\s\S]*nested fixture decision/);
  assert.equal(reviews.filter(r=>r.tool==='ketch_search').length,4);
  assert.equal(reviews.at(-1).tool,'write');
  assert.equal(dialogs,0);
  assert.equal(existsSync(path.join(base,'escape')),false);
  await command('pi-permissions','read-only');
  await tool('write',{path:'no',content:'blocked'},true);
  await tool('bash',{command:'echo no > no'},true);
  await command('pi-permissions','workspace-write');
  await assert.rejects(command('pi-permissions','danger-full-access'));
  assert.equal(existsSync(path.join(cwd,'no')),false);
});
