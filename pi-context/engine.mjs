import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {existsSync, lstatSync, realpathSync} from 'node:fs';
import {homedir} from 'node:os';
import path from 'node:path';
import {createCommandPermissions, registerFileFinder, registerTools} from '../pi_tool_adapter.mjs';
import {registerShellTools} from '../pi_shell_adapter.mjs';
import {registerSearchTools, registerParityTools, isMcpTool, approveMcp, mcpMode} from '../pi_parity_tools.mjs';
import {reviewCommand, reviewFailureCode} from '../pi_permission_review.mjs';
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
        return [file,stat.dev,stat.ino,stat.size,stat.mtimeMs].join('\0');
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
        permissions.canRequestExtension(policy,name);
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
      return permissions.authorizeExtension(event,ctx,tool.sourceInfo.path,valid);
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
