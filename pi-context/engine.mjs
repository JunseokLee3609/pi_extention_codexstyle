import {randomBytes} from 'node:crypto';
import {existsSync, realpathSync} from 'node:fs';
import {homedir} from 'node:os';
import path from 'node:path';
import {createCommandPermissions, registerFileFinder, registerTools} from '../pi_tool_adapter.mjs';
import {registerShellTools} from '../pi_shell_adapter.mjs';
import {registerSearchTools, registerParityTools, isMcpTool, approveMcp} from '../pi_parity_tools.mjs';
import {reviewCommand, reviewFailureCode} from '../pi_permission_review.mjs';
import {userRules} from './command-policy.mjs';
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
    if (request.service?.kind !== 'public-search') notify?.(ctx,verdict,result);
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
  // The terminal reserves 'codemode' for Pi's built-in. Keep the same QuickJS
  // executor and nested hooks, without activating a second model entry point.
  if (name === 'codemode') register(pi);
  else register({
    ...pi,
    registerTool(tool) {
      pi.registerTool({
        ...tool, name,
        prepareLoadout(loadout) {
          const result = tool.prepareLoadout(loadout);
          const {codemode, ...other} = result.descriptions;
          return {...result, descriptions:{...other,[name]:codemode}};
        }
      });
    }
  });
  return true;
}

const base = ['read','write','edit','bash','grep','find','ls','request_user_input'];
const goals = ['get_goal','create_goal','update_goal'];

// CLI and RPC are transports. A single authority owns registration, review,
// one-use grants and revocation on policy, turn and session boundaries.
export function registerEngine(pi, options) {
  const {agentDir, getPolicy, entry, codemode, codemodeName, sol} = options;
  const discovery = options.discovery || 'tool_search';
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
  registerParityTools(pi,{discovery,asyncQuestions:!!options.asyncQuestions});
  if (registerCodemode(pi,codemode,codemodeName)) advanced.add(codemodeName);
  if (registerFileFinder(pi,getPolicy)) advanced.add('fff_search');

  function owned(tool) {
    const file = tool?.sourceInfo?.path;
    if (typeof file !== 'string' || !path.isAbsolute(file)) return false;
    try {return realpathSync(file) === realpathSync(entry);}
    catch {return false;}
  }
  function available(name,ctx,policy,ready) {
    if (standard.has(name)) return true;
    if (!ready) return false;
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
    for (const tool of pi.getAllTools()) {
      if (owned(tool) && available(tool.name,ctx,policy,ready)) names.add(tool.name);
      if (ready && (sol?.accepts(tool) || (isMcpTool(tool) && tool.exposure === 'direct'))) names.add(tool.name);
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
    if (!owned(tool) || !available(name,ctx,policy,ready))
      return {block:true,reason:'This extension tool has no isolated adapter. Unadapted tools cannot access other agents on your behalf, including in Full access.'};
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
  pi.on('agent_end', () => clear());
  pi.on('session_shutdown', () => clear(true));
  return {
    activate, authorize, clear, permissions, shells,
    sessionDefaults:ctx => sessionDefaults(agentDir,ctx.modelRegistry),
    sessionReviewer
  };
}
