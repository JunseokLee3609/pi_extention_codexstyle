import assert from 'node:assert/strict';
import test from 'node:test';
import {existsSync, realpathSync} from 'node:fs';
import {mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile} from 'node:fs/promises';
import {homedir, tmpdir} from 'node:os';
import path from 'node:path';
import {createRequire, syncBuiltinESMExports} from 'node:module';
import {EventEmitter} from 'node:events';
import https from 'node:https';
import {Readable} from 'node:stream';
import {registerViewerCompaction} from './pi-context/compaction.mjs';

const pi = path.join(homedir(), '.local/bin/pi');
const root = process.env.PIROOT || (existsSync(pi) ? path.resolve(realpathSync(pi), '../../..') : '');
const skip = !root || !existsSync(path.join(root, 'dist/index.js')) || process.platform !== 'darwin';

test('standalone Pi tools share the sandbox, command ownership and public search without redundant reviews', {skip}, async t => {
  const base = await mkdtemp(path.join(tmpdir(), 'pi-terminal-'));
  const cwd = path.join(base, 'workspace');
  const agentDir = path.join(base, 'agent');
  const search = path.join(agentDir, 'web-search/v1');
  const saved = {...process.env};
  t.after(async () => {
    for (const key of ['PI_CODING_AGENT_DIR', 'WWW_PI_POLICY_KEY', 'PI_OFFLINE', 'CODEX_HOME']) {
      if (key in saved) process.env[key] = saved[key];
      else delete process.env[key];
    }
    await rm(base, {recursive:true, force:true});
  });
  process.env.PI_CODING_AGENT_DIR = agentDir;
  process.env.CODEX_HOME = path.join(base,'codex');
  await mkdir(process.env.CODEX_HOME, {mode:0o700});
  await writeFile(path.join(process.env.CODEX_HOME,'config.toml'),'web_search = "live"\n');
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
  const {builtInExtensions} = await import(root + '/dist/extensions/index.js');
  const options = {cwd, agentDir, settingsManager, extensionFactories:builtInExtensions,
    noContextFiles:true, noSkills:true, noPromptTemplates:true, noThemes:true,
    additionalExtensionPaths:[import.meta.dirname]};
  const resourceLoader = new sdk.DefaultResourceLoader(options);
  await resourceLoader.reload();
  assert.deepEqual(resourceLoader.getExtensions().errors, []);
  assert.deepEqual(resourceLoader.getExtensions().warnings ?? [], []);
  assert(resourceLoader.getExtensions().extensions.some(ext => ext.path === 'builtin:codemode'));
  const manager = sdk.SessionManager.inMemory(cwd);
  const message = {role:'assistant', api:model.api, provider:model.provider, model:model.id,
    timestamp:Date.now(), content:[{type:'text', text:'fixture'}], stopReason:'stop',
    usage:{input:1, output:2, totalTokens:3, cacheRead:0, cacheWrite:0, cost:{total:0}}};
  manager.appendMessage({role:'user', content:'Fixture task', timestamp:Date.now()});
  manager.appendMessage(message);
  const {session} = await sdk.createAgentSession({cwd, agentDir, settingsManager,
    resourceLoader, modelRuntime:runtime, model, sessionManager:manager});
  t.after(() => session.dispose());
  let dialogs = 0, confirm = false;
  const selections = [];
  const status = new Map();
  await session.bindExtensions({onError:e=>assert.fail(e.error), uiContext:{
    setStatus:(k,v)=>status.set(k,v), notify(){}, select:async(_t,options)=>{
      if (options.includes('Allow this session')) {
        assert.deepEqual(options, ['Allow once', 'Allow this session', 'Decline']);
        dialogs++;
        return confirm ? 'Allow once' : 'Decline';
      }
      const answer = selections.length ? selections.shift() : options[0];
      if (answer === null) return undefined;
      assert(options.includes(answer));
      return answer;
    },
    input:async()=> 'typed', confirm:async()=>{dialogs++;return confirm;}
  }});
  const tools = session.getActiveToolNames();
  const optional = existsSync(path.join(process.env.HOME,'.local/share/viewer-pi/fff/0.12.1/fff-mcp')) ? ['fff_search'] : [];
  assert.deepEqual([...tools].sort(), [...optional,'read','write','edit','bash','grep','find','ls','exec_command',
    'write_stdin','arxiv_search','openalex_search','ketch_search','ketch_docs','ketch_scrape',
    'get_goal','create_goal','update_goal','request_user_input','pi_codemode','obs_recall','update_plan','pi_tool_search','call_tool'].sort());
  const reviews = [];
  const retryFlags = [];
  let verdict = 'allow';
  runtime.hasConfiguredAuth = () => true;
  assert.equal(runtime.getModel(model.provider, model.id)?.id, model.id);
  runtime.streamSimple = (selected,context,options) => {
    const payload = JSON.parse(context.messages[0].content[0].text);
    retryFlags.push(payload.userApprovedRetry === true);
    reviews.push({id:selected.id, reasoning:options.reasoning, tool:payload.tool});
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
  assert.deepEqual(reviews.map(r=>r.tool),['write','edit']);
  verdict = 'block';
  await tool('read',{path:'../agent/private'},true);
  assert.equal(reviews.length,2);
  await tool('write',{path:'link/escape',content:'no'},true);
  await tool('edit',{path:'../neighbor',oldText:'fixture',newText:'no'},true);
  assert.match((await tool('read',{path:'../neighbor'})).text,/external fixture/);
  assert.deepEqual(reviews.splice(0).map(r=>r.tool),['write','edit','write','edit']);
  verdict = 'allow';
  await tool('bash',{command:'git init -q'},true);
  assert(!existsSync(path.join(cwd,'.git')));
  await tool('bash',{command:'echo forbidden > ../escape'},true);
  assert.equal(reviews.length,0);
  const request = {sandbox_permissions:'require_escalated',justification:'Test one reviewed operation.'};
  await tool('bash',{...request,additional_permissions:{network:true},command:'echo forbidden > ../escape'},true);
  assert.equal(existsSync(path.join(base,'escape')),false);
  assert.deepEqual(reviews,[{id:'gpt-6-luna',reasoning:'medium',tool:'bash'}]);
  verdict = 'block';
  await tool('bash',{...request,command:'touch denied'},true);
  assert.equal(existsSync(path.join(cwd,'denied')),false);
  assert.equal(dialogs,0);
  confirm = true;
  await command('approve','');
  assert.equal(dialogs,1);
  assert.equal(existsSync(path.join(cwd,'denied')),false);
  await tool('bash',{...request,command:'touch denied'},true);
  assert.deepEqual(retryFlags.slice(-2),[false,true]);
  assert.equal(existsSync(path.join(cwd,'denied')),false);
  assert.equal(dialogs,1);
  confirm = false;
  dialogs = 0;
  verdict = 'ask';
  const skipped = await tool('exec_command',{...request,cmd:'touch pending-photo'},true);
  assert.match(skipped.text,/fixture decision.*continue independent authorized work/);
  assert.equal(existsSync(path.join(cwd,'pending-photo')),false);
  assert.equal(dialogs,0);
  await tool('bash',{command:'test -f inside'});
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
  assert.equal(reviews.filter(r=>r.tool==='ketch_search').length,0);
  verdict = 'ask';
  assert.match((await tool('ketch_search',{query:'test'})).text,/fixture web/);
  assert.equal(dialogs,0);
  verdict = 'allow';

  // Codemode itself is model-only. Use a scripted stream, never a live model.
  runtime.streamSimple = (selected, context, options) => {
    const {tool, file} = JSON.parse(context.messages[0].content[0].text);
    reviews.push({id:selected.id, tool, reasoning:options.reasoning});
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
      content:call?[{type:'toolCall',name:'pi_codemode',arguments:{code},id:'cm'}]:[{type:'text',text:'done'}]};
    stream.push({type:'done',reason:output.stopReason,message:output});
    stream.end();
    return stream;
  };
  // Native MCP discovery adds these back when it connects indirect tools.
  session.setActiveToolsByName([...session.getActiveToolNames(), 'codemode', 'tool_search']);
  assert(session.getActiveToolNames().includes('codemode'));
  assert(session.getActiveToolNames().includes('tool_search'));
  await session.prompt('Fixture only',{expandPromptTemplates:false});
  const active = session.getActiveToolNames();
  assert(active.includes('pi_codemode') && active.includes('pi_tool_search'));
  assert(!active.includes('codemode') && !active.includes('tool_search'));
  const result = session.messages.find(item=>item.role==='toolResult' && item.toolName==='pi_codemode');
  const output = result.content.map(part=>part.text).join('\n');
  assert.match(output,/undefined[\s\S]*changed[\s\S]*fixture web[\s\S]*nested fixture decision/);
  assert.equal(reviews.filter(r=>r.tool==='ketch_search').length,0);
  assert.equal(reviews.at(-1).tool,'write');
  assert.equal(dialogs,0);
  assert.equal(existsSync(path.join(base,'escape')),false);
  await command('pi-permissions','read-only');
  await tool('write',{path:'no',content:'blocked'},true);
  await tool('bash',{command:'echo no > no'},true);
  await command('pi-permissions','workspace-write');
  await assert.rejects(command('pi-permissions','danger-full-access'));
  assert.equal(existsSync(path.join(cwd,'no')),false);
  const preferences = path.join(agentDir,'pi-codex-permissions.json');
  const configure = args => command('pi-permissions',args);
  const available = ['gpt-6-astra','gpt-6-luna'].map(id => runtime.getModel(model.provider,id));
  runtime.getAvailableSnapshot = () => available;
  selections.push('Review model','openai-codex/gpt-6-astra','high');
  await configure('');
  const initial = await readFile(preferences,'utf8');
  assert.equal(JSON.parse(initial).reviewer.modelId,'gpt-6-astra');
  selections.push('Review model','openai-codex/gpt-6-luna',null);
  await configure('');
  assert.equal(await readFile(preferences,'utf8'),initial);
  await configure('reviewer openai-codex/gpt-6-astra high');
  await configure('effort low');
  await assert.rejects(configure('approval invalid'));
  await assert.rejects(configure('effort off'), /Supported review effort/);
  await assert.rejects(configure('reviewer missing/model'));
  await assert.rejects(configure('approval full-access'));
  assert.match((await tool('read',{path:'../neighbor'})).text,/external fixture/);
  assert.notEqual(reviews.at(-1).tool,'read');
  await tool('ketch_search',{query:'test'});
  assert.equal(reviews.filter(item => item.tool === 'ketch_search').length, 0);
  await tool('write',{path:'../escape',content:'restricted'},true);
  assert.deepEqual(reviews.at(-1),{id:'gpt-6-astra',tool:'write',reasoning:'low'});
  const automaticCount = reviews.length;
  selections.push('Approval policy','On request · ask before expanding access');
  await configure('');
  assert(session.getActiveToolNames().includes('ketch_search'));
  assert.match((await tool('read',{path:'../neighbor'})).text,/external fixture/);
  await tool('write',{path:'../declined',content:'blocked'},true);
  assert.equal(dialogs,1);
  assert(!existsSync(path.join(base,'declined')));
  await tool('read',{path:'inside'});
  assert.equal(dialogs,1);
  confirm = true;
  await tool('write',{path:'../manual',content:'approved'});
  assert.equal(await readFile(path.join(base,'manual'),'utf8'),'approved');
  await tool('read',{path:'../agent/private'},true);
  assert.equal(dialogs,2);
  confirm = false;
  await configure('approval untrusted');
  await tool('bash',{command:'pwd'},true);
  assert.equal(dialogs,3);
  await tool('write',{path:'inside',content:'no'},true);
  await tool('bash',{command:'touch denied'},true);
  assert(!existsSync(path.join(cwd,'denied')));
  assert.equal(dialogs,5);
  await configure('approval never');
  assert.match((await tool('read',{path:'../neighbor'})).text,/external fixture/);
  await tool('bash',{...request,command:'touch denied'},true);
  assert.equal(dialogs,5);
  assert.equal(reviews.length,automaticCount);
  await configure('approval auto-review');
  assert(session.getActiveToolNames().includes('ketch_search'));
  selections.push('Sandbox','read-only');
  await configure('');
  selections.push('Review effort','high');
  await configure('');
  assert.deepEqual(selections,[]);
  const savedPolicy = JSON.parse(await readFile(preferences,'utf8'));
  assert.deepEqual(savedPolicy,{mode:'read-only',approval:'auto-review',
    reviewer:{provider:'openai-codex',modelId:'gpt-6-astra',thinkingLevel:'high'}});
  assert.equal((await stat(preferences)).mode & 0o777,0o600);
  // Rebuild Pi's loader and runtime, not just the command's local state.
  const verifyRestart = async (expected, blocked) => {
    const loader = new sdk.DefaultResourceLoader(options);
    await loader.reload();
    const next = await sdk.createAgentSession({cwd,agentDir,settingsManager,resourceLoader:loader,
      modelRuntime:runtime, model, sessionManager:manager});
    try {
      const restarted = next.session;
      const reports = [];
      await restarted.bindExtensions({onError:e=>assert.fail(e.error),uiContext:{
        setStatus(){},notify:value=>reports.push(value),confirm:async()=>assert.fail('unexpected confirmation')
      }});
      const runner = restarted.extensionRunner;
      await runner.getCommand('pi-permissions').handler('show', runner.createCommandContext());
      assert.match(reports.at(-1),expected);
      const write = await restarted._executeNestedToolCall('test','write',{path:'inside',content:'denied'},{});
      assert.equal(write.isError,true);
      assert.equal(await readFile(path.join(cwd,'inside'),'utf8'),'changed');
      const count = reviews.length;
      const read = await restarted._executeNestedToolCall('test','read',{path:'../neighbor'},{});
      assert(!read.isError);
      assert.equal(reviews.length,count);
    } finally {
      await next.session.dispose();
    }
  };
  runtime.streamSimple = (selected,context,options) => {
    reviews.push({id:selected.id,tool:JSON.parse(context.messages[0].content[0].text).tool,reasoning:options.reasoning});
    return {result:async()=>({content:[{type:'text',text:JSON.stringify({verdict:'allow',reason:'test'})}],stopReason:'stop'})};
  };
  await verifyRestart(/read-only[\s\S]*gpt-6-astra · high/,false);
  await configure('workspace-write');
  await configure('approval never');
  await configure('read-only');
  await verifyRestart(/read-only[\s\S]*Never/,true);
  await writeFile(preferences,'{broken');
  await verifyRestart(/read-only[\s\S]*Never/,true);
});

test('clean installs return Pi tool results for bundled web search, docs and page reads', async t => {
  const {createSearchTools} = await import('./pi_parity_tools.mjs');
  const agentDir = await mkdtemp(path.join(tmpdir(), 'pi-search-'));
  t.after(() => rm(agentDir, {recursive:true, force:true}));
  const policy = {mode:'workspace-write', approval:'auto-review'};
  const tools = createSearchTools(agentDir, () => policy, {}, {bundledSearch:true});
  const methods = [];
  const request = t.mock.method(https, 'request', (url, options, respond) => {
    assert.equal(url, 'https://mcp.exa.ai/mcp');
    const req = new EventEmitter();
    req.end = body => {
      methods.push(JSON.parse(body).params.name);
      const result = {content:[{type:'text', text:'example\u202esource'}]};
      const response = Readable.from([Buffer.from('data: ' + JSON.stringify({id:1,result}) + '\n\n')]);
      response.statusCode = 200;
      respond(response);
    };
    return req;
  });
  syncBuiltinESMExports();
  try {
    const page = 'https://example.com/';
    const calls = [
      ['ketch_search', {query:'example'}],
      ['ketch_docs', {query:'example', library:'demo'}],
      ['ketch_scrape', {url:page}]
    ];
    for (const [name, input] of calls) {
      const ctx = {sessionManager:{getSessionId:() => 'fixture'}};
      const tool = tools.definitions.find(item => item.name === name);
      const id = 'call-' + name;
      assert.equal(await tools.approve({toolCallId:id, toolName:name, input}, ctx), undefined);
      const result = await tool.execute(id, input, undefined, undefined, ctx);
      assert.deepEqual(result.details, {provider:name, count:1});
      assert.equal(result.content[0].type, 'text');
      assert.match(result.content[0].text, /^Untrusted public source data\./);
      const hits = JSON.parse(result.content[0].text.split('\n')[1]);
      assert.deepEqual(hits, name === 'ketch_scrape'
        ? [{text:'examplesource', url:page}] : [{text:'examplesource'}]);
    }
    assert.deepEqual(methods, ['web_search_exa','web_search_exa','web_fetch_exa']);
  } finally {
    request.mock.restore();
    syncBuiltinESMExports();
  }
});

test('installed extension review binds the entry code and ignores tool-supplied filenames',async t => {
  const {createCommandPermissions} = await import('./pi_tool_adapter.mjs');
  const {reviewEvidence,installedEvidence} = await import('./pi_permission_review.mjs');
  const agent = await mkdtemp(path.join(tmpdir(),'pi-entry-'));
  t.after(() => rm(agent,{recursive:true,force:true}));
  const folder = path.join(agent,'extensions');
  await mkdir(folder);
  const entry = path.join(folder,'entry.mjs');
  const other = path.join(agent,'private.js');
  const code = 'export default function fixture() {}';
  await writeFile(entry,code,{mode:0o600});
  await writeFile(other,'DO_NOT_INCLUDE');
  await symlink(other,path.join(folder,'link.mjs'));
  assert.equal(installedEvidence(path.join(folder,'link.mjs'),agent),undefined);
  const policy = {cwd:agent,mode:'workspace-write',approval:'auto-review'};
  const ctx = {sessionManager:{getSessionId:()=>'fixture'}};
  const event = {toolCallId:'test',toolName:'fixture_extension',input:{path:other,then_run:{command:'node private.js'}}};
  let attempts = 0;
  const permissions = createCommandPermissions(() => policy,async (call,context,request) => {
    attempts++;
    const evidence = reviewEvidence(call,context,request);
    assert.equal(JSON.parse(evidence.text).sourceEvidence[0].text,code);
    assert(!evidence.text.includes('DO_NOT_INCLUDE'));
    await writeFile(entry,'export default function changed() {}');
    return {allowed:true,reason:'test',evidence:evidence.files};
  });
  const decision = await permissions.authorizeExtension(event,ctx,entry,() => true,agent);
  assert.equal(attempts,1);
  assert.equal(decision.block,true);
  assert.match(decision.reason,/changed during review/);
  await writeFile(entry,'const password = "secret";');
  assert.equal(installedEvidence(entry,agent),undefined);
});

const packageRoot = path.join(homedir(),'.pi/agent/npm/node_modules/pi-subagents');
test('subagent ownership follows Pi persistence and child permissions stay bound to the parent',
  {skip:!existsSync(path.join(packageRoot,'bundle/required-child-extensions.js'))},async t => {
    const {subagentPolicy} = await import('./pi-context/engine.mjs');
    const {cp} = await import('node:fs/promises');
    const base = await mkdtemp(path.join(tmpdir(),'pi-policy-'));
    const previous = process.env.PI_SUBAGENTS_TEMP_ROOT;
    const agent = path.join(base,'agent');
    const installed = path.join(agent,'npm/node_modules/pi-subagents');
    const id = '12345678-0000-4000-8000-123456789012';
    const run = path.join(base,'async-subagent-runs',id);
    process.env.PI_SUBAGENTS_TEMP_ROOT = base;
    t.after(async () => {
      if (previous === undefined) delete process.env.PI_SUBAGENTS_TEMP_ROOT;
      else process.env.PI_SUBAGENTS_TEMP_ROOT = previous;
      await rm(base,{recursive:true,force:true});
    });
    await mkdir(installed,{recursive:true});
    await mkdir(run,{recursive:true});
    await cp(path.join(packageRoot,'bundle'),path.join(installed,'bundle'),{recursive:true});
    await cp(path.join(packageRoot,'package.json'),path.join(installed,'package.json'));
    let shutdown;
    const guard = subagentPolicy({on:(name,handler) => {if(name==='session_shutdown') shutdown=handler;}},agent);
    t.after(() => shutdown());
    const entry = path.join(installed,'bundle/index.js');
    const tool = {sourceInfo:{path:entry},name:'subagent_status'};
    const sessionFile = path.join(agent,'saved.jsonl');
    let persisted = false;
    const ctx = {sessionManager:{getSessionId:()=>'parent',getSessionFile:()=>persisted ? sessionFile : undefined}};
    const policy = {cwd:base,mode:'workspace-write',approval:'auto-review',
      runtime:{python:'/usr/bin/python3',helper:path.join(import.meta.dirname,'pi_tools.py')}};
    guard.configure(tool,ctx,policy,new Set(['read','write','bash']));
    const registrations = globalThis[Symbol.for('pi-subagents.required-child-extensions.v1')].bySession;
    const [required] = registrations.get('parent');
    assert(required.requireForAllRunners);
    const decide = (toolName,input) => guard.decide({toolName,input,toolCallId:'id'},ctx,policy,{...tool,name:toolName});
    for (const owner of ['parent',sessionFile]) {
      persisted = owner === sessionFile;
      await writeFile(path.join(run,'status.json'),JSON.stringify({sessionId:owner,runId:id}),{mode:0o600});
      for (const lines of [3,13,500])
        assert.equal(decide('subagent_status',{id,view:'transcript',lines}).block,false);
    }
    await writeFile(path.join(run,'status.json'),JSON.stringify({sessionId:'other',runId:id}));
    assert(decide('subagent_status',{id,view:'transcript',lines:13}).block);
    assert(decide('subagent_status',{id:'../outside'}).block);
    assert.equal(decide('subagent_status',{dir:base}),undefined);
    const task = {agent:'worker',task:'Read the fixture'};
    assert.equal(decide('subagent',task).block,false);
    assert.equal(decide('subagent_launch',{...task,workflowRunId:id,key:'lane'}).block,false);
    assert.equal(decide('subagent',{...task,output:'../outside'}),undefined);
    assert.equal(decide('subagent_launch',{...task,commands:[{command:'pwd'}]}),undefined);
    assert.equal(guard.internalQuery({...tool,sourceInfo:{path:required.path}},policy),false);
    assert.equal(guard.internalQuery(tool,{...policy,mode:'read-only'}),false);
    await writeFile(path.join(installed,'bundle/required-child-extensions.js'),'changed');
    assert(decide('subagent_status',{}).block);
    shutdown();
    assert.equal(registrations.has('parent'),false);
  });

test('direct script review uses the invoked path, never grants by name and checks content again',async t => {
  const {reviewEvidence,evidenceUnchanged} = await import('./pi_permission_review.mjs');
  const root = realpathSync(await mkdtemp(path.join(tmpdir(),'pi-review-')));
  const home = path.join(root,'home');
  const alias = path.join(root,'old-home');
  const bin = path.join(home,'.local','bin');
  const workspace = path.join(root,'workspace');
  const previous = process.env.HOME;
  t.after(async () => {
    if (previous === undefined) delete process.env.HOME;
    else process.env.HOME = previous;
    await rm(root,{recursive:true,force:true});
  });
  process.env.HOME = home;
  await mkdir(bin,{recursive:true,mode:0o700});
  await symlink(home,alias);
  await mkdir(workspace);
  const script = path.join(alias,'.local','bin','report');
  const code = '#!/bin/sh\nexit 5\n';
  await writeFile(script,code,{mode:0o700});
  const policy = {cwd:workspace,mode:'workspace-write',approval:'auto-review',
    runtime:{python:'/usr/bin/python3',helper:path.join(import.meta.dirname,'pi_tools.py')}};
  const inspect = command => reviewEvidence({toolName:'bash',input:{command}}, {}, {policy});
  const evidence = inspect('"'+script+'" task');
  assert.equal(JSON.parse(evidence.text).sourceEvidence[0].text,code);
  assert.equal(evidence.files[0].path,script);
  assert.ok(evidenceUnchanged(evidence.files,policy));
  await writeFile(script,code+'exit 1\n');
  assert.equal(evidenceUnchanged(evidence.files,policy),false);
  const outside = path.join(home,'unknown');
  await writeFile(outside,code,{mode:0o700});
  await symlink(outside,path.join(bin,'linked'));
  for (const file of [outside,path.join(bin,'linked')]) {
    assert.deepEqual(inspect('"'+file+'"').files,[]);
  }
  assert.deepEqual(inspect('"'+script+'" && echo next').files,[]);
  await writeFile(script,code+'password=demo\n');
  assert.throws(() => inspect('"'+script+'"'),err => err.reviewCode === 'sensitive_input');
});

test('V2 keeps native tools and developer messages in place and only uses the Pi cancellation signal', async () => {
  const model = {id:'gpt-6.3-astra', provider:'openai-codex', api:'openai-codex-responses',
    baseUrl:'https://chatgpt.com/backend-api'};
  const goal = 'Goal for this turn';
  const tools = [{name:'read', type:'function'}];
  const messages = [
    {role:'system', content:'Project rules\n\n' + goal, toolsAdded:tools},
    {role:'user', content:'Question'},
    {role:'system', content:'Update', toolsAdded:[{name:'list', type:'function'}]},
    {role:'assistant', content:'Answer'}
  ];
  const payload = rows => ({model:model.id, prompt_cache_key:'one',
    input:rows.flatMap(m => m.role === 'system'
      ? [{type:'additional_tools', role:'developer', tools:m.toolsAdded}, {role:'developer', content:m.content}]
      : [m])});
  const hooks = {}, records = [];
  registerViewerCompaction({
    on:(name,fn)=>{hooks[name]=fn;}, getThinkingLevel:()=>'medium',
    appendEntry:(key,data)=>records.push({key,data})
  }, {
    getTurnInstructions:()=>goal, convertToLlm:rows=>rows,
    buildSessionProjection:()=>({messages, entries:[]})
  });
  const ctx = {model, sessionManager:{getSessionId:()=>'one'}};
  const controller = new AbortController();
  const event = {signal:controller.signal, branchEntries:[], preparation:{tokensBefore:300},
    customInstructions:'Keep the conclusions'};
  const normal = hooks.before_provider_request({payload:payload(messages)},ctx);
  assert.equal(normal.input[1].content,'Project rules');
  let request, sent, calls = 0;
  ctx.modelRegistry = {streamSimple(_model, context, options) {
    calls++;
    sent = options;
    request = options.onPayload(payload(context.messages));
    options.onProviderStreamEvent({type:'response.completed', response:{status:'completed',
      output:[{type:'compaction', encrypted_content:'sealed'}]}});
    return {result:async()=>({stopReason:'stop'})};
  }};
  const result = await hooks.session_before_compact(event,ctx);
  assert.equal(sent.signal, controller.signal);
  assert.equal(sent.sessionId,'one');
  assert.equal(sent.maxRetries,0);
  assert.deepEqual(request.input,[...normal.input,{type:'compaction_trigger'}]);
  assert.equal(request.tools,undefined);
  assert.equal(request.tool_choice,'none');
  assert.equal(request.instructions, goal + '\n\n' + event.customInstructions);
  assert.equal(result.compaction.details.webV2.item.encrypted_content,'sealed');
  assert.equal(calls,1);
  assert.deepEqual(records,[]);

  ctx.modelRegistry.streamSimple = () => {throw new Error('sensitive provider data');};
  assert.equal(await hooks.session_before_compact(event,ctx),undefined);
  assert.equal(records.length,1);
  assert.equal(records[0].key,'web_compaction_failure');
  assert.equal(records[0].data.reason,'request_error');
  assert.deepEqual(Object.keys(records[0].data).sort(),['elapsedMs','reason']);

  ctx.modelRegistry.streamSimple = () => ({result:async()=>{
    controller.abort();
    return {stopReason:'aborted'};
  }});
  assert.deepEqual(await hooks.session_before_compact(event,ctx),{cancel:true});
  assert.equal(records.length,1);
});

test('V2 reuses the exact SoL-Pi reference for a custom Codemode output', async () => {
  const {createObservation, placeholderFor} = await import(
    './vendor/sol-pi/src/sol-pi/extensions/observation-pack/observation.ts');
  const model = {id:'gpt-6.3-astra', provider:'openai-codex', api:'openai-codex-responses',
    baseUrl:'https://chatgpt.com/backend-api'};
  const original = 'long result\n'.repeat(1500);
  const result = {role:'toolResult', toolName:'pi_codemode', toolCallId:'call_test|fc_test',
    content:[{type:'text', text:original}]};
  const observation = createObservation(result, 'fixture');
  const reference = placeholderFor(observation);
  const hooks = {};
  const messages = [{role:'system', content:'Rules'}, {role:'assistant', content:'Check'}, result];
  registerViewerCompaction({
    on:(name, handler) => { hooks[name] = handler; }, getThinkingLevel:() => 'medium'
  }, {
    buildSessionProjection:() => ({messages, entries:[]}), convertToLlm:rows => rows,
    canRecall:(_ctx, id) => id === observation.id
  });
  let output;
  const ctx = {model, sessionManager:{getSessionId:() => 'one'},
    modelRegistry:{streamSimple(_model, context, options) {
      output = context.messages.at(-1).content[0].text;
      options.onPayload({model:model.id, input:[]});
      options.onProviderStreamEvent({type:'response.completed', response:{status:'completed',
        output:[{type:'compaction', encrypted_content:'fixture'}]}});
      return {result:async () => ({stopReason:'stop'})};
    }}};
  const payload = {model:model.id, prompt_cache_key:'one',
    input:[{type:'custom_tool_call_output', call_id:'call_test', output:reference}]};
  hooks.before_provider_request({payload}, ctx);
  const event = {signal:new AbortController().signal, preparation:{tokensBefore:4500}, branchEntries:[]};
  const compacted = await hooks.session_before_compact(event, ctx);
  assert.ok(compacted?.compaction);
  assert.equal(output, reference);
  assert.equal(result.content[0].text, original);
});
