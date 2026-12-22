import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {spawn} from 'node:child_process';
import {createHash, randomBytes} from 'node:crypto';
import {existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync} from 'node:fs';
import {homedir, tmpdir} from 'node:os';
import path from 'node:path';
import {createCommandPermissions, registerFileFinder, registerTools} from '../pi_tool_adapter.mjs';
import {registerShellTools} from '../pi_shell_adapter.mjs';
import {registerSearchTools, registerParityTools, isMcpTool, approveMcp, freezeArguments, mcpMode} from '../pi_parity_tools.mjs';
import {isFullAccess, reviewCommand, reviewFailureCode, sensitiveReviewInput} from '../pi_permission_review.mjs';
import {serviceSettings, userRules} from './command-policy.mjs';
import {sessionDefaults, sessionReviewer} from './settings.mjs';

export function automaticReviewer(pi, notify) {
  return async (event, ctx, request) => {
    const audit = {version:1, toolCallId:event.toolCallId, tool:event.toolName, source:'automatic'};
    let result;
    try {
      result = await reviewCommand(ctx,event,request,meter => Object.assign(audit,meter));
    } catch (error) {
      pi.appendEntry('web_permission_review',{...audit,verdict:'unavailable',failureCode:reviewFailureCode(error)});
      throw error;
    }
    const verdict = result.requiresApproval ? 'ask' : result.allowed ? 'allow' : 'block';
    pi.appendEntry('web_permission_review',{
      ...audit, verdict, ...(request.userApprovedRetry ? {userApprovedRetry:true} : {}),
      ...(request.service ? {service:request.service.kind} : {reason:result.reason}),
      sourceHashes:result.evidence.map(file => file.sha256)
    });
    notify?.(ctx,verdict,result);
    return result;
  };
}

// Pi lets mcp.json replace a registered server of the same name. Give our
// local reader a fresh namespace; a project-defined "spannercg" is external.
export function registerProjectGraph(pi) {
  const entry = path.join(homedir(), '.local/share/viewer-spannercg/current');
  const python = path.join(entry, 'python');
  const bridge = path.join(entry, 'bridge.py');
  if (typeof pi.registerMcpServer !== 'function' || !existsSync(python) || !existsSync(bridge))
    return () => false;

  const server = 'spannercg_' + randomBytes(12).toString('hex');
  pi.registerMcpServer(server, {
    command: python, args: ['-I', '-B', bridge], cwd: process.cwd(), timeout: 65,
    exposure: 'codemode',
    description: 'Offline project code graph. Start with spannercg_search or spannercg_node for callers. Expand with spannercg_explore only as needed.'
  });
  const namespace = 'mcp__' + server;
  const tools = new Set(['search', 'node', 'explore'].map(name => namespace + '__spannercg_' + name));
  return tool => isMcpTool(tool) && tool.namespace?.name === namespace && tools.has(tool.name);
}

function registerCodemode(pi, factory, name) {
  if (typeof factory !== 'function') return false;
  const register = factory({models:false, mode:'on', inlineBudget:450});
  // Both entry points reserve the built-in name for Pi's resource loader.
  // Only the controlled QuickJS instance is active for the model.
  register({
    ...pi,
    registerTool(tool) {
      pi.registerTool({
        ...tool, name,
        prepareLoadout(loadout) {
          const result = tool.prepareLoadout(loadout);
          const {codemode, ...other} = result.descriptions;
          // The first request projects the recorded loadout before turn_start.
          // Also hide old native declarations when resuming that transcript.
          return {
            ...result,
            descriptions:{...other,[name]:codemode},
            hiddenDeclarations:[...(result.hiddenDeclarations ?? []), 'codemode']
          };
        }
      });
    }
  });
  return true;
}

// Both transports hold an OS lock for the same native session. The child
// waits for EOF so a crash releases the lock without a stale PID file.
function sessionWriter(launch = spawn) {
  let child;
  let owner;
  async function release() {
    owner = undefined;
    const previous = child;
    child = undefined;
    if (!previous || previous.exitCode !== null || previous.signalCode !== null) return;
    await new Promise((resolve,reject) => {
      const timer = setTimeout(() => reject(new Error('Pi writer did not release its lock.')),5000);
      previous.once('close',() => { clearTimeout(timer); resolve(); });
      previous.stdin.end();
    });
  }
  async function claim(id,python,helper) {
    await release();
    const proc = launch(python,['-I','-B',helper,'--lease',id],{
      stdio:['pipe','pipe','ignore'],env:{PATH:process.env.PATH,HOME:process.env.HOME}
    });
    child = proc;
    await new Promise((resolve,reject) => {
      const timer = setTimeout(() => {
        reject(new Error('Pi writer lock timed out.'));
        proc.stdin.end();
      },6000);
      proc.stdin.on?.('error',reject);
      proc.stdout.once('data',data => {
        clearTimeout(timer);
        if (data.toString().trim() !== 'ready' || child !== proc) {
          proc.stdin.end();
          reject(new Error('Unable to claim this Pi session.'));
          return;
        }
        owner = id;
        resolve();
      });
      proc.on('error',reject);
      proc.on('close',() => {
        clearTimeout(timer);
        if (child === proc) owner = undefined;
        reject(new Error('This Pi session already has a writer.'));
      });
    });
  }
  return {claim,release,owns:id => !!id && owner === id};
}

// Only this reviewed npm build has the ownership checks, launch protocol and
// mandatory child-extension API used below. A version string is not proof.
const bundleDigest = 'e3a24607ffc26c24731d3dbb86cdccd3d96bf7e58a14c5d70f4af632d29366a6';
const requireModule = createRequire(import.meta.url);
const enginePath = fileURLToPath(import.meta.url);
const sha256 = data => createHash('sha256').update(data).digest();
const queries = new Set(['subagent_status','subagent_wait','subagent_agents']);
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
const only = (input,fields) => Object.keys(input).every(key => fields.includes(key));
const stopped = reason => ({block:true,reason});

function trustedFile(file,limit) {
  const stat = lstatSync(file);
  if (!stat.isFile() || stat.uid !== process.getuid() || stat.mode & 0o022 ||
      stat.size > limit || stat.nlink !== 1) throw new Error('Unsafe Pi runtime file');
  return [stat.dev,stat.ino,stat.size,stat.ctimeMs].join('/');
}

function verifyPackage(entry,agentDir) {
  const root = realpathSync(path.join(agentDir,'npm/node_modules/pi-subagents'));
  const bundle = path.join(root,'bundle');
  if (entry !== path.join(bundle,'index.js') || realpathSync(bundle) !== bundle) return;
  const files = readdirSync(bundle).filter(name => name.endsWith('.js')).sort();
  const digest = createHash('sha256');
  const identities = new Map();
  for (const name of ['package.json',...files.map(name => 'bundle/'+name)]) {
    const file = path.join(root,name);
    identities.set(file,trustedFile(file,8*1024*1024));
    digest.update(name + '\0').update(sha256(readFileSync(file)));
  }
  if (digest.digest('hex') !== bundleDigest) return;
  const unchanged = () => {
    for (const [file,id] of identities)
      if (trustedFile(file,8*1024*1024) !== id) return false;
    return true;
  };
  const {registerRequiredChildExtensions} = requireModule(path.join(bundle,'required-child-extensions.js'));
  const {registerSubagentCapabilityCeiling} = requireModule(path.join(bundle,'capability-ceiling.js'));
  return {entry,unchanged,registerRequiredChildExtensions,registerSubagentCapabilityCeiling};
}

// The package retains this path for delayed, resumed and nested launches.
// Never overwrite a previous launch's policy or store the viewer transport key.
function childEntry(agentDir,policy) {
  const snapshot = {agentDir,policy:{}};
  for (const key of ['mode','approval','cwd','reviewer','scope','workspaceRoots','readOnlyRoots',
    'denyRoots','privateRoots','skillHomes','mcpServers','mcpUnavailable','mcpApprovals','webSearch'])
    if (policy[key] !== undefined) snapshot.policy[key] = policy[key];
  const python = policy.runtime?.python ?? process.env.WWW_PI_PYTHON;
  const helper = policy.runtime?.helper ?? process.env.WWW_PI_HELPER;
  if (!path.isAbsolute(python || '') || !path.isAbsolute(helper || ''))
    throw new Error('Missing sandbox runtime');
  snapshot.policy.runtime = {python,helper};
  const code = 'import {registerChild} from '+JSON.stringify(enginePath)+';\n' +
    'export default pi => registerChild(pi,import.meta.url,'+JSON.stringify(snapshot)+');\n';
  const folder = path.join(realpathSync(agentDir),'codexstyle-children');
  mkdirSync(folder,{recursive:true,mode:0o700});
  const stat = lstatSync(folder);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || stat.mode & 0o077)
    throw new Error('Invalid child policy directory');
  const file = path.join(folder,sha256(code).toString('hex')+'.mjs');
  try { writeFileSync(file,code,{flag:'wx',mode:0o600}); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  const identity = trustedFile(file,512*1024);
  if (readFileSync(file,'utf8') !== code) throw new Error('Child policy changed');
  return {file,valid:() => trustedFile(file,512*1024) === identity};
}

function runOwner(id) {
  const directory = process.env.PI_SUBAGENTS_TEMP_ROOT?.trim() ||
    path.join(tmpdir(),'pi-subagents-uid-' + process.getuid());
  const root = realpathSync(directory);
  const stat = lstatSync(root);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || stat.mode & 0o022) return;
  const file = path.join(root,'async-subagent-runs',id,'status.json');
  if (realpathSync(file) !== file) return;
  trustedFile(file,2*1024*1024);
  const status = JSON.parse(readFileSync(file,'utf8'));
  if (status.runId === id) return status.sessionId;
}

function ordinaryLaunch(input,policy,offer=false) {
  const fields = ['agent','task','cwd','model','async','worktree','output'];
  if (offer) fields.push('workflowRunId','key');
  else fields.push('label','context','timeoutMs','tasks');
  if (!input || typeof input !== 'object' || !only(input,fields) ||
      input.worktree || (input.output !== undefined && input.output !== false) ||
      (input.cwd !== undefined && realpathSync(path.resolve(policy.cwd,input.cwd)) !== realpathSync(policy.cwd))) return false;
  if (input.tasks !== undefined) {
    return !input.agent && !input.task && Array.isArray(input.tasks) && input.tasks.length > 0 &&
      input.tasks.every(task => task && !task.tasks && ordinaryLaunch(task,policy));
  }
  return typeof input.agent === 'string' && /^[\w-][\w.-]*$/.test(input.agent) &&
    typeof input.task === 'string' && !!input.task.trim();
}

export function subagentPolicy(pi,agentDir) {
  let provider, binding;
  function release() {
    binding?.required.dispose();
    binding?.ceiling.dispose();
    binding = undefined;
  }
  pi.on('session_shutdown',release);

  function configure(tool,ctx,policy,names) {
    release();
    const sessionId = ctx.sessionManager?.getSessionId?.();
    if (!sessionId || !tool || policy.scope === 'study' || isFullAccess(policy) ||
        !['read-only','workspace-write','workspace-network'].includes(policy.mode) ||
        !['on-request','auto-review','untrusted','never'].includes(policy.approval)) return;
    let ceiling;
    try {
      const entry = realpathSync(tool.sourceInfo.path);
      if (provider?.entry !== entry) provider = verifyPackage(entry,agentDir);
      if (!provider?.unchanged()) return;
      const child = childEntry(agentDir,policy);
      const allowedTools = ['read','grep','find','ls','bash','edit','write','exec_command','write_stdin']
        .filter(name => names.has(name) && (policy.mode !== 'read-only' || !['write','edit'].includes(name)));
      allowedTools.push('contact_supervisor');
      for (const name of names) if (name.startsWith('mcp__')) allowedTools.push(name);
      ceiling = provider.registerSubagentCapabilityCeiling({
        sessionId,source:'codexstyle',ceiling:{allowedTools}
      });
      const required = provider.registerRequiredChildExtensions({
        sessionId,extensions:[{id:'codexstyle',path:child.file}],requireForAllRunners:true
      });
      binding = {sessionId,policy,child,ceiling,required};
    } catch {
      ceiling?.dispose();
      // Missing optional integration must never grant host execution.
    }
  }

  function internalQuery(tool,policy) {
    if (!binding || binding.policy !== policy || !queries.has(tool?.name)) return false;
    try { return realpathSync(tool.sourceInfo.path) === provider.entry; }
    catch { return false; }
  }

  function decide(event,ctx,policy,tool) {
    if (policy.scope === 'study' || isFullAccess(policy)) return;
    const name = event.toolName;
    if (!queries.has(name) && !['subagent','subagent_launch'].includes(name)) return;
    try {
      const session = ctx.sessionManager?.getSessionId?.();
      if (!provider || realpathSync(tool.sourceInfo.path) !== provider.entry) return;
      if (!binding || binding.policy !== policy || binding.sessionId !== session ||
          !event.toolCallId || typeof event.toolCallId !== 'string' ||
          !binding.child.valid() || !provider.unchanged() || ctx.signal?.aborted)
        return stopped('The subagent policy changed. Reload the session before retrying.');
      const input = event.input ?? {};
      if (sensitiveReviewInput(input)) return stopped('Protected data cannot be passed to a child.');
      if (name === 'subagent_status' || name === 'subagent_wait') {
        const status = name === 'subagent_status';
        if (!only(input,status ? ['id','view','index','lines'] : ['id','all','nonBlocking','stopOnAttention','timeoutMs'])) return;
        if (status && (![undefined,'transcript','fleet','children'].includes(input.view) ||
            (input.index !== undefined && (!Number.isSafeInteger(input.index) || input.index < 0)) ||
            (input.lines !== undefined && (!Number.isSafeInteger(input.lines) || input.lines < 1 || input.lines > 500)))) return;
        // pi-subagents uses the Pi header ID for permission registrations,
        // but uses the session file (when persisted) for run ownership.
        const owner = ctx.sessionManager.getSessionFile?.() ?? session;
        if (input.id !== undefined && (typeof input.id !== 'string' || !uuid.test(input.id) ||
            runOwner(input.id) !== owner)) return stopped('No matching subagent run in this session.');
      } else if (name === 'subagent_agents') {
        if (!only(input,['agent','search','agentScope'])) return;
      } else if (!ordinaryLaunch(input,policy,name === 'subagent_launch')) return;
      freezeArguments(input);
      return {block:false};
    } catch {
      return stopped('The subagent source, session or run could not be verified.');
    }
  }
  return {configure,decide,internalQuery};
}

// The subagent runtime loads this as a mandatory extension. Let it narrow the
// tool list for each role. Never activate tools omitted by its own plan.
export function registerChild(pi,source,{agentDir,policy}) {
  const entry = realpathSync(fileURLToPath(source));
  const getPolicy = () => policy;
  const permissions = createCommandPermissions(getPolicy,automaticReviewer(pi),{rules:userRules(agentDir)});
  registerTools(pi,getPolicy,false,permissions);
  const shells = registerShellTools(pi,getPolicy,permissions);
  const lookup = name => pi.getAllTools().find(tool => tool.name === name);
  pi.on('tool_call',async (event,ctx) => {
    const name = event.toolName;
    const tool = lookup(name);
    const origin = tool?.sourceInfo?.path;
    try {
      if (!origin || ctx.signal?.aborted || realpathSync(ctx.cwd) !== realpathSync(policy.cwd))
        return {block:true,reason:'The child is outside the parent workspace or the call was cancelled.'};
      if (origin === '<inline:pi-subagents:prompt-runtime>' &&
          ['contact_supervisor','structured_output'].includes(name)) return;
      if (isMcpTool(tool))
        return await approveMcp(event,ctx,policy,permissions,getPolicy,lookup);
      if (!path.isAbsolute(origin) || realpathSync(origin) !== entry ||
          !['read','write','edit','bash','grep','find','ls','exec_command','write_stdin'].includes(name))
        return {block:true,reason:'This tool is outside the inherited child policy.'};
      return await permissions.authorize(event,ctx,{
        escalatedInput:name === 'write_stdin' && shells.requiresInputApproval(event.input || {})
      });
    } catch {
      return {block:true,reason:'The inherited tool policy could not be checked.'};
    }
  });
  pi.on('before_agent_start',() => permissions.clear());
  pi.on('agent_end',() => permissions.clear());
  pi.on('session_shutdown',() => permissions.clear(true));
}

const base = ['read','write','edit','bash','grep','find','ls','request_user_input'];
const goals = ['get_goal','create_goal','update_goal'];

// CLI and RPC are transports. A single authority owns registration, review,
// one-use grants and revocation on policy, turn and session boundaries.
export function registerEngine(pi, options) {
  const {agentDir, entry, codemode, sol} = options;
  let basePolicy, effectivePolicy;
  let settings = {};
  function getPolicy() {
    const current = options.getPolicy();
    if (current !== basePolicy) {
      basePolicy = current;
      effectivePolicy = {...current, ...settings};
    }
    return effectivePolicy;
  }
  pi.on('session_start',(_event,ctx) => {
    settings = serviceSettings(agentDir,{...options.getPolicy(),cwd:ctx.cwd});
    basePolicy = undefined;
  });
  const codemodeName = 'pi_codemode';
  const discovery = 'pi_tool_search';
  const advanced = new Set([...goals,'exec_command','write_stdin',discovery,'call_tool']);
  const standard = new Set([...base,...(options.interfaceTools || [])]);
  if (options.asyncQuestions) advanced.add('request_user_input_async');
  const permissions = createCommandPermissions(getPolicy,automaticReviewer(pi,options.notify), {
    rules:userRules(agentDir), hostOperation:options.hostOperation, showDenial:options.showDenial
  });
  const search = registerSearchTools(pi,agentDir,getPolicy,permissions);
  const shells = registerShellTools(pi,getPolicy,permissions);
  const localGraph = options.projectGraph === false ? () => false : registerProjectGraph(pi);
  let fusion = !!options.fusion;
  registerTools(pi,getPolicy,fusion,permissions);
  registerParityTools(pi,{discovery,asyncQuestions:!!options.asyncQuestions,getPolicy});
  if (registerCodemode(pi,codemode,codemodeName)) advanced.add(codemodeName);
  if (registerFileFinder(pi,getPolicy)) advanced.add('fff_search');

  // Pi has already loaded the member's installed extensions. Preserve its
  // activation choices, but never let a project shadow managed capabilities.
  const installed = new Map();
  const children = subagentPolicy(pi,agentDir);
  const managed = new Set([...standard, ...advanced, 'codemode', 'tool_search',
    'request_user_input_async', 'workspace_view', 'obs_recall', 'update_plan',
    'create_image', 'list_mcp_resources', 'list_mcp_resource_templates', 'read_mcp_resource']);
  function installedSource(tool) {
    const source = tool?.sourceInfo;
    if (!source || source.scope === 'project' || tool.exposure === 'hidden' ||
        !path.isAbsolute(source.path || '') || managed.has(tool.name) ||
        search.has(tool.name) || tool.name.startsWith('mcp__')) return;
    try {
      const file = realpathSync(source.path);
      const relative = path.relative(realpathSync(agentDir),file);
      // Explicit --extension paths are temporary in Pi's source metadata.
      // Only accept them within a user extension installation.
      const inside = ['extensions','git','npm'].includes(relative.split(path.sep)[0]);
      if (!inside && !(source.scope === 'user' && source.origin === 'package')) return;
      const stat = lstatSync(file);
      if (stat.isFile() && stat.uid === process.getuid() && !(stat.mode & 0o022))
        return [file,stat.dev,stat.ino,stat.size,stat.mtimeMs,stat.ctimeMs].join('\0');
    } catch { /* An uninstalled or moved extension is no longer active. */ }
  }
  function owned(tool) {
    const file = tool?.sourceInfo?.path;
    if (typeof file !== 'string' || !path.isAbsolute(file)) return false;
    try {return realpathSync(file) === realpathSync(entry);}
    catch {return false;}
  }
  function available(name,ctx,policy,ready) {
    if (standard.has(name)) return true;
    if (!ready) return false;
    if (installed.has(name)) {
      const current = pi.getAllTools().find(tool => tool.name === name);
      return installed.get(name) === installedSource(current) &&
        (permissions.canRequestExtension(policy,name) || children.internalQuery(current,policy));
    }
    if (name === 'create_image')
      return ctx.model?.provider === 'antigravity' && ['workspace-network','danger-full-access'].includes(policy.mode);
    if (search.has(name)) return search.active(policy).includes(name);
    return advanced.has(name);
  }
  function activate(ctx, {ready=true,actionFusion=fusion} = {}) {
    if (fusion !== !!actionFusion) {
      fusion = !!actionFusion;
      registerTools(pi,getPolicy,fusion,permissions);
    }
    const policy = getPolicy();
    const names = new Set();
    const active = new Set(pi.getActiveTools?.() || []);
    for (const tool of pi.getAllTools()) {
      const source = installedSource(tool);
      if (source && !installed.has(tool.name) &&
          (active.has(tool.name) || ['codemode','deferred'].includes(tool.exposure))) {
        installed.set(tool.name,source);
      }
      if (source && available(tool.name,ctx,policy,ready) &&
          ['direct','model-only'].includes(tool.exposure)) names.add(tool.name);
      if (owned(tool) && available(tool.name,ctx,policy,ready)) names.add(tool.name);
      if (ready && (sol?.accepts(tool) || (isMcpTool(tool) && tool.exposure === 'direct' && mcpMode(policy,tool) !== 'disabled'))) names.add(tool.name);
    }
    const childTool = ready && installed.has('subagent') && lookup('subagent');
    children.configure(childTool,ctx,policy,names);
    if (ready && !permissions.canRequestExtension(policy,'subagent')) {
      for (const tool of pi.getAllTools()) {
        if (children.internalQuery(tool,policy) && installed.has(tool.name) &&
            available(tool.name,ctx,policy,ready) && ['direct','model-only'].includes(tool.exposure))
          names.add(tool.name);
      }
    }
    pi.setActiveTools([...names]);
    shells.reconcile();
  }
  const lookup = name => pi.getAllTools().find(tool => tool.name === name);
  async function authorize(event,ctx,ready=true) {
    const name = event.toolName;
    const tool = lookup(name);
    const policy = getPolicy();
    if (ready && localGraph(tool)) return;
    if (ready && isMcpTool(tool)) return approveMcp(event,ctx,policy,permissions,getPolicy,lookup);
    if (ready && sol?.accepts(tool)) return sol.validate(event,ctx);
    if (!available(name,ctx,policy,ready))
      return {block:true,reason:'The requested tool is not available under the current policy.'};
    if (installed.has(name)) {
      const valid = () => installed.get(name) === installedSource(lookup(name));
      const local = children.decide(event,ctx,policy,tool);
      if (local) return local.block ? local : undefined;
      return permissions.authorizeExtension(event,ctx,tool.sourceInfo.path,valid,agentDir);
    }
    if (!owned(tool))
      return {block:true,reason:'The requested tool is not provided by its registered owner.'};
    if (search.has(name)) return search.approve(event,ctx);
    if (name === codemodeName || goals.includes(name)) return;
    if (name === 'write' || name === 'edit') {
      if (policy.mode === 'read-only') return {block:true,reason:'Read-only permissions prohibit file changes.'};
      if (event.input?.then_run && !fusion) return {block:true,reason:'Action Fusion is not enabled'};
    }
    return permissions.authorize(event,ctx,{
      escalatedInput:name === 'write_stdin' && shells.requiresInputApproval(event.input || {})
    });
  }
  function clear(reset = false) {
    permissions.clear(reset);
    if (reset) search.reset();
    else search.clear();
  }
  // A new user prompt can follow direct SDK tool calls without an agent_end.
  // Revoke turn-only decisions here as well, preserving session approvals.
  pi.on('before_agent_start', () => clear());
  // MCP discovery can reactivate Pi's built-ins after the session loadout
  // has been set. Keep connected tools, and prefer the managed entry points.
  pi.on('turn_start', () => {
    const active = pi.getActiveTools();
    const duplicates = new Set();
    if (active.includes(codemodeName)) duplicates.add('codemode');
    if (active.includes(discovery)) duplicates.add('tool_search');
    if (active.some(name => duplicates.has(name))) {
      pi.setActiveTools(active.filter(name => !duplicates.has(name)));
    }
  });
  pi.on('agent_end', () => clear());
  pi.on('session_shutdown', () => clear(true));
  return {
    activate, authorize, clear, permissions, shells, writer:sessionWriter(options.writerSpawn),
    sessionDefaults:() => sessionDefaults(agentDir),
    sessionReviewer
  };
}
