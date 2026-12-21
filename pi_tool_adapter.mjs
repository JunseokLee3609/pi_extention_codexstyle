import {commandDecision, commandRequest, dangerousCommand, ruleDecision} from './pi-context/command-policy.mjs';
import {evidenceUnchanged,isFullAccess,reviewFailureCode,serviceAllowed,sensitiveReviewInput} from './pi_permission_review.mjs';
import {readFileSync,mkdirSync,writeFileSync,existsSync,realpathSync} from 'node:fs';
import {homedir} from 'node:os';
import path from 'node:path';
import {createHash, randomUUID} from 'node:crypto';
import {spawn} from 'node:child_process';
export function executeTool(policy,name,args,signal,onUpdate) {
    return new Promise((resolve,reject) => {
      const helper = policy.runtime?.helper ?? process.env.WWW_PI_HELPER;
      const python = policy.runtime?.python ?? process.env.WWW_PI_PYTHON;
      if(!helper || !python){reject(new Error('Tool helper unavailable'));return;}
      const child=spawn(python,['-I',helper],{cwd:policy.cwd,stdio:['pipe','pipe','pipe'],
        env:{PATH:process.env.PATH,HOME:process.env.HOME,USER:process.env.USER,SSH_AUTH_SOCK:process.env.SSH_AUTH_SOCK,LANG:process.env.LANG || 'en_US.UTF-8'}});
      // The two 2 MiB file versions can expand when JSON escapes control characters.
      const responseLimit = (name === 'edit' || name === 'write' ? 32 : 4) * 1024 * 1024;
      let output='',error='',finished=false,result=null;
      const value=result=>({...(result.isError?{isError:true}:{}),content:result.content || [{type:'text',text:result.text || ''}],details:result.details || {}});
      const abort=()=>{child.kill('SIGTERM');};
      signal?.addEventListener('abort',abort,{once:true});
      if(signal?.aborted)abort();
      child.stdout.on('data',chunk=>{
        output+=chunk.toString();
        let newline;
        while((newline=output.indexOf('\n'))>=0){
          const line=output.slice(0,newline);output=output.slice(newline+1);
          try{const packet=JSON.parse(line);if(packet.update)onUpdate?.(value(packet.update));else result=packet;}
          catch{error='Invalid tool response';child.kill('SIGTERM');}
        }
        if(output.length>responseLimit){child.kill('SIGTERM');error='Tool response too large';}
      });
      child.stderr.on('data',chunk=>{error=(error+chunk.toString()).slice(-2000);});
      child.on('error',err=>{if(!finished){finished=true;signal?.removeEventListener('abort',abort);reject(err);}});
      child.on('close',code=>{
        if(finished)return;finished=true;signal?.removeEventListener('abort',abort);
        if(signal?.aborted){reject(new Error('Tool aborted'));return;}
        try {
          if(output.trim())result=JSON.parse(output);
          if(!result)throw new Error('Missing tool result');
          if(code || result.error){reject(new Error(result.error || error || 'Tool failed'));return;}
          resolve(value(result));
        } catch(err){reject(new Error(error || err.message || 'Invalid tool response'));}
      });
      child.stdin.end(JSON.stringify({tool:name,args,policy}));
    });
  }

// Match the Codex command contract: ordinary commands stay within the selected
// policy; an explicit, one-call escalation needs a separate approval. These
// arguments are requests, never authority supplied directly to the helper.
const scopePaths = {type:'array', items:{type:'string', minLength:1, maxLength:4096}};
export const commandPermissionProperties={
  sandbox_permissions:{type:'string',enum:['use_default','with_additional_permissions','require_escalated'],
    description:'Use the sandbox, request specific permissions or request one reviewed command outside workspace limits.'},
  additional_permissions:{
    type:'object', additionalProperties:false,
    description:'Limit this command to the requested additional paths or network. Prefer this to broad escalation.',
    properties:{
      network:{anyOf:[{type:'boolean'}, {type:'object', additionalProperties:false,
        required:['enabled'], properties:{enabled:{type:'boolean'}}}]},
      write:scopePaths,
      file_system:{type:'object',additionalProperties:false,properties:{read:scopePaths,write:scopePaths}}
    }
  },
  justification:{type:'string',minLength:1,maxLength:2000,description:'Explain why this command needs expanded permissions; shown before approval.'}
};
const fileMutations = new Set(['write', 'edit']);

// Local calls need no extra helper process or AI round trip. The Python
// executor rechecks the boundary after this hint, including changed aliases.
function needsWriteScopeCheck(cwd, filename) {
  if (typeof filename !== 'string' || !filename) return false;
  const workspace = realpathSync.native(cwd);
  if (filename.startsWith('~/')) return true;
  let candidate = path.resolve(workspace, filename);
  // The helper owns the protected-directory list. Ask it about dot paths,
  // including a not-yet-created directory and aliases of an existing one.
  if (path.relative(workspace, candidate).startsWith('.')) return true;
  for (;;) {
    try {
      const relative = path.relative(workspace, realpathSync.native(candidate));
      return relative.startsWith('.') || path.isAbsolute(relative);
    } catch (error) {
      const parent = path.dirname(candidate);
      if (error.code !== 'ENOENT' || parent === candidate) return true;
      candidate = parent;
    }
  }
}

function commandOf(name, input) {
  if (name === 'bash') return input.command;
  if (name === 'exec_command') return input.cmd;
  if (fileMutations.has(name)) return input.then_run?.command;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object')
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  return value;
}

export function createCommandPermissions(getPolicy, review, {rules, hostOperation, showDenial} = {}) {
  // Retain only the ten most recent denials in this engine instance. Human
  // consent is for the next identical call, not a new process or a prefix.
  const denials = new Map();
  const binding = ctx => fingerprint(ctx.sessionManager?.getSessionId?.(), canonical(getPolicy()), ctx.cwd);
  function listDenials(ctx) {
    const owner = binding(ctx);
    return [...denials.values()].reverse()
      .filter(entry => !entry.accepted && entry.owner === owner)
      .map(entry => entry.display);
  }
  function answerDenial(ctx, id, accept) {
    const entry = denials.get(id);
    if (!entry || entry.accepted || entry.owner !== binding(ctx) || typeof accept !== 'boolean')
      throw new Error('This denial has already been handled or is no longer available.');
    if (accept) entry.accepted = true;
    else denials.delete(id);
  }


  const grants=new Map();let revision=0;
  const fingerprint=(name,input,p)=>createHash('sha256').update(JSON.stringify([name,input,p])).digest('hex');
  // Never share an approval. An overlapping or previously declined operation
  // in this user turn may only be blocked, never authorized from this set.
  const pendingOrDeclined = new Set();
  const sessionApprovals = new Set();
  let approvalOwner;
  const outcomes = [];
  let consecutiveDenials = 0;
  let interrupted = false;
  function recordReview(status, ctx) {
    const denied = status === 'block';
    outcomes.push(denied);
    if (outcomes.length > 50) outcomes.shift();
    consecutiveDenials = denied ? consecutiveDenials + 1 : 0;
    if (!denied || interrupted) return;
    if (consecutiveDenials < 3 && outcomes.filter(Boolean).length < 10) return;
    interrupted = true;
    grants.clear();
    ctx.ui?.notify?.('Auto-review denial limit reached. Stopping this turn.', 'warning');
    ctx.abort?.();
  }
  const clear = (reset = false) => {
    if (reset) {
      denials.clear();
      sessionApprovals.clear();
      approvalOwner = undefined;
    }
    revision++;
    grants.clear();
    pendingOrDeclined.clear();
    outcomes.length = 0;
    consecutiveDenials = 0;
    interrupted = false;
  };
  const requested = input => ['require_escalated','with_additional_permissions'].includes(input?.sandbox_permissions);
  function resolve(id,name,input,expandedInput=false){
    const current=getPolicy();
    const grant = grants.get(id);
    grants.delete(id);
    if (!grant && !requested(input) && !expandedInput && !dangerousCommand(commandOf(name,input))) return current;
    if (!grant || grant.expires <= Date.now() || grant.signal?.aborted || !grant.unchanged() ||
        grant.fingerprint !== fingerprint(name,input,current))
      throw new Error('Expanded permissions were not approved for this exact command. No command was started.');
    if (!evidenceUnchanged(grant.evidence || [], current))
      throw new Error('Reviewed script changed before execution; request approval again. No command was started.');
    if (grant.file) return {...current, reviewedFile:grant.file};
    if (!grant.expansion) return current;
    const {host, network, targets, approvedCommand} = grant.expansion;
    if (host) return {...current, ...host.grant};
    // Only the private packet for this child can carry the expanded profile.
    return {...current, networkAccess:network, approvedCommand,
      ...(targets.length ? {reviewedTargets:targets} : {})};
  }
  // All operations that need a decision use this path. Only resolve() can
  // spend a command grant. A service decision can never expand the sandbox.
  async function decide(event,ctx,request,unchanged) {
    const {policy, reason, details, service} = request;
    const automatic = policy.approval === 'auto-review' && request.rule !== 'prompt-user';
    const stopped = () => interrupted || ctx.signal?.aborted || !unchanged();
    const stale = {block:true, reason:'Permissions changed or approval cancelled. Nothing was executed.'};
    const skip = ' Skip this action and continue independent authorized work; do not stop the task or repeatedly request this same action.';
    const {toolName, input = {}} = event;
    const command = toolName === 'bash' ? input.command : toolName === 'exec_command' ? input.cmd : null;
    const operation = command != null ? ['shell', command, input.sandbox_permissions, input.additional_permissions] :
      [toolName, request.file ? {...input, path:request.file.path} : input];
    const decisionKey = fingerprint(ctx.sessionManager?.getSessionId?.(), canonical(operation), revision);
    const duplicate = {block:true, reason:'The same action is awaiting approval or was declined in this turn. Nothing was executed.' + skip};
    // A typed or clicked /approve never starts a tool itself. Only a subsequent
    // call with the same canonical input, scope, source hashes and owner may
    // consume it. Recheck the engine policy and sandbox on every attempt.
    const owner = binding(ctx);
    const session = ctx.sessionManager?.getSessionId?.();
    let sessionKey;
    if (session && service?.kind === 'mcp' && service.rememberKey) {
      sessionKey = fingerprint(owner, toolName, service.rememberKey);
    } else if (session && !automatic && request.rule !== 'prompt-user' && !service && !request.scope?.host) {
      // Session decisions never cross owners, modes, workspaces or tools.
      // Recompute the resolved file/command scope on every invocation.
      if (command != null) {
        sessionKey = fingerprint(owner, toolName, canonical({
          command, tty:!!input.tty, sandbox:input.sandbox_permissions || 'use_default',
          permissions:input.additional_permissions, scope:request.scope, rule:request.rule
        }));
      } else if (request.file && !input.then_run) {
        sessionKey = fingerprint(owner, toolName, request.file.path);
      }
    }
    if (approvalOwner !== owner) {
      sessionApprovals.clear();
      approvalOwner = owner;
    }
    if (sessionKey && sessionApprovals.has(sessionKey) && !stopped())
      return {evidence:[]};
    const identity = fingerprint(toolName, canonical(input), canonical({
      file:request.file, service, expansion:request.scope, rule:request.rule
    }));
    const prior = automatic && [...denials.values()].find(item => item.owner === owner && item.key === identity);
    if (stopped()) return stale;
    const retry = prior?.accepted === true;
    if (retry) {
      // Spend the user's confirmation before awaiting the reviewer. It is
      // evidence of intent for one review, never an execution grant.
      denials.delete(prior.display.id);
      pendingOrDeclined.delete(decisionKey);
      if (!evidenceUnchanged(prior.evidence,policy)) return stale;
    }
    if (pendingOrDeclined.has(decisionKey)) return duplicate;
    let evidence = [];
    let title = reason;
    let fallback = '';
    if (automatic) {
      // Reserve the action before contacting the reviewer. An overlapping
      // invocation cannot reuse or spend another tool call's decision.
      pendingOrDeclined.add(decisionKey);
      let verdict;
      try {
        verdict = await review(event,ctx,retry ? {...request,userApprovedRetry:true} : request);
        if (typeof verdict === 'boolean' && !service)
          verdict = {allowed:verdict, reason:'', evidence:[]};
        if (!verdict || typeof verdict.allowed !== 'boolean' ||
            typeof verdict.reason !== 'string' || verdict.reason.length > 512 ||
            /[\x00-\x1f\x7f]/.test(verdict.reason) || !Array.isArray(verdict.evidence) ||
            (verdict.requiresApproval !== undefined &&
             (typeof verdict.requiresApproval !== 'boolean' || (verdict.requiresApproval && verdict.allowed))))
          throw new Error('Invalid automatic review result');
        evidence = verdict.evidence.map(file => ({path:file.path,sha256:file.sha256}));
      } catch (error) {
        const code = reviewFailureCode(error);
        if (stopped() || code === 'cancelled') return stale;
        event.webPermissionReview = {status:'unavailable',reason:code};
        recordReview('unavailable',ctx);
        return {block:true,reason:'Automatic review failed ('+code+'). Nothing was executed.'+skip};
      } finally {
        pendingOrDeclined.delete(decisionKey);
      }
      if (stopped()) return stale;
      const status = verdict.requiresApproval ? 'ask' : verdict.allowed ? 'allow' : 'block';
      event.webPermissionReview = {status,reason:verdict.reason};
      recordReview(status,ctx);
      if (retry && status === 'ask') {
        pendingOrDeclined.add(decisionKey);
        return {block:true,reason:'The reviewer still needs more information. Nothing was executed. '+verdict.reason+skip};
      }
      if (status === 'block') {
        pendingOrDeclined.add(decisionKey);
        if ((!prior || retry) &&
            ctx.sessionManager?.getSessionId?.() && policy.scope !== 'study' &&
            details.length <= 16000 && JSON.stringify(input).length <= 4000) {
          const display = Object.freeze({id:randomUUID(), command:details,
            reason:verdict.reason, cwd:policy.cwd});
          if (denials.size >= 10) denials.delete(denials.keys().next().value);
          denials.set(display.id,{key:identity,owner,display,evidence});
          showDenial?.(ctx,display);
        }
        return {block:true,reason:'Automatic review denied this tool call. '+verdict.reason+' It was not approved; nothing was executed.'+skip};
      }
      if (status === 'allow') return {evidence};
      if (status === 'ask') {
        fallback = 'Automatic review requested human approval; it was declined or cancelled. ';
        title = 'Automatic review requests your approval. '+verdict.reason+'\n'+reason;
      }
    } else {
      event.webPermissionReview = {status:'manual',reason:policy.approval};
    }
    if (stopped()) return stale;
    if (!evidenceUnchanged(evidence,policy)) return {block:true,reason:'Reviewed script changed during approval; nothing was executed.'};
    pendingOrDeclined.add(decisionKey);
    if (ctx.hasUI === false) return {block:true,reason:'User approval is required but no interactive session is available.'};
    let accepted, remember = false;
    try {
      if (sessionKey && typeof ctx.ui.select === 'function') {
        const choices = ['Allow once', 'Allow this session', 'Decline'];
        const reply = await ctx.ui.select(title + '\n' + details, choices);
        remember = reply === choices[1];
        accepted = remember || reply === choices[0];
      } else {
        accepted = await ctx.ui.confirm(title,details);
      }
    } catch {
      return {block:true,reason:fallback+'Approval did not complete; nothing was executed.'};
    }
    if (stopped()) return stale;
    if (accepted !== true) return {block:true,reason:fallback+'This tool call was not approved; nothing was executed.'+(automatic ? skip : '')};
    if (remember && sessionKey && approvalOwner === owner && sessionApprovals.size < 256)
      sessionApprovals.add(sessionKey);
    pendingOrDeclined.delete(decisionKey);
    return {evidence};
  }

  function canRequestExtension(policy,name) {
    return serviceAllowed(policy,'installed-extension',name);
  }

  // Installed tools use one decision for the verified source and exact input.
  // Manual mode and an explicit reviewer "ask" both use the native prompt.
  async function authorizeExtension(event,ctx,source,valid) {
    const policy = getPolicy();
    const target = event.toolName;
    const input = JSON.stringify(event.input ?? {});
    const manual = !isFullAccess(policy) && policy.approval !== 'auto-review';
    if (!canRequestExtension(policy,target) || !valid() || input.length > 16000 ||
        sensitiveReviewInput(event.input) || (manual && ctx.hasUI === false))
      return {block:true,reason:'Cannot obtain permission for this installed extension.'};
    return authorizeService(event,ctx,{
      policy,valid,
      service:{kind:'installed-extension',target,source},
      reason:'Allow this installed Pi extension to run once outside the file and shell sandbox?',
      details:target + '\n' + source + '\n' + input
    });
  }

  async function authorizeService(event,ctx,request) {
    delete event.webPermissionReview;
    if (typeof event.toolCallId !== 'string' || !event.toolCallId.trim())
      return {block:true,reason:'The service request has no tool-call ID.'};
    const current = getPolicy();
    if (current !== request.policy || !serviceAllowed(current,request.service?.kind,event.toolName))
      return {block:true,reason:'Service permissions unavailable.'};
    const before = revision;
    const callId = event.toolCallId;
    const key = fingerprint(event.toolName,event.input,current);
    const unchanged = () => before === revision && getPolicy() === current && event.toolCallId === callId &&
      key === fingerprint(event.toolName,event.input,current) && request.valid();
    // Keep the same identity, source and cancellation checks for direct calls.
    if (request.service.kind !== 'installed-extension' || !isFullAccess(current)) {
      const decision = await decide(event,ctx,request,unchanged);
      if (decision.block) return decision;
    }
    if (interrupted || !unchanged() || ctx.signal?.aborted) return {block:true,reason:'The service request changed or was cancelled.'};
  }

  async function authorize(event,ctx,{escalatedInput=false}={}){
    const input=event.input || {},name=event.toolName,current=getPolicy();
    grants.delete(event.toolCallId);
    delete event.webPermissionReview;
    const command = commandOf(name,input) ?? null;
    if (input.additional_permissions !== undefined && !requested(input))
      return {block:true, reason:'Additional permissions need an explicit escalation.'};
    const escalation=requested(input);
    if(input.sandbox_permissions!==undefined && input.sandbox_permissions !== 'use_default' && !escalation)
      return {block:true,reason:'Invalid sandbox_permissions request.'};
    if(escalation && (typeof command!=='string' || !command.trim() || command.length>16000 || typeof event.toolCallId!=='string' || !event.toolCallId || typeof input.justification!=='string' || !input.justification.trim() || input.justification.length>2000))
      return {block:true,reason:'Expanded permissions require a command, tool-call ID and justification.'};
    if((escalation || escalatedInput) && current.approval==='never')
      return {block:true,reason:'Never approval cannot grant expanded permissions. Run within the selected permissions or change settings for a future turn.'};
    if (escalation && (current.mode === 'read-only' || !['bash','exec_command'].includes(name)))
      return {block:true,reason:'Only writable shell sessions can request command expansion.'};
    const isDangerous = dangerousCommand(command);
    let rule;
    if (command && rules) {
      const version = revision;
      const before = fingerprint(name,input,current);
      rule = await ruleDecision(command,rules);
      if (version !== revision || ctx.signal?.aborted ||
          before !== fingerprint(event.toolName,event.input || {},getPolicy()))
        return {block:true,reason:'The request changed while checking command rules.'};
    }
    if (rule === 'forbidden' || rule === 'unavailable')
      return {block:true, reason:rule === 'forbidden' ? 'A user command rule forbids this operation.' : 'Command rules could not be checked.'};
    const decisionForCommand = command == null ? undefined
      : commandDecision(rule, isDangerous, current, escalation);
    const needsCommandReview = decisionForCommand && decisionForCommand !== 'allow';
    if (needsCommandReview && current.approval === 'never')
      return {block:true,reason:'The command needs review, which is unavailable under Never.'};
    let file;
    if (fileMutations.has(name) && current.mode !== 'danger-full-access') {
      if (current.mode === 'read-only')
        return {block:true,reason:'Read-only permissions prohibit file changes.'};
      if (current.approval !== 'never' && (current.readOnlyRoots?.length || needsWriteScopeCheck(current.cwd, input.path))) {
        const before = revision;
        const original = fingerprint(name, input, current);
        try {
          const result = await executeTool(current, 'file_scope', {operation:name, path:input.path}, ctx.signal);
          if (before !== revision || getPolicy() !== current || original !== fingerprint(name,event.input,current))
            throw new Error('File scope changed before review.');
          if (result.details?.inWorkspace !== true) {
            file = result.details;
            if (file?.operation !== name || !path.isAbsolute(file.path)) throw new Error('Invalid file scope.');
          }
        } catch (error) {
          return {block:true,reason:error.message};
        }
      }
      if (file && input.then_run)
        return {block:true,reason:'Request the external file and the command separately.'};
    }
    const passive=name==='write_stdin' && (!input.chars || input.terminate===true);
    const routine=['read','grep','find','fff_search','ls','workspace_view','request_user_input','request_user_input_async','tool_search','pi_tool_search','call_tool'].includes(name);
    const strict = current.approval === 'untrusted' && !routine && !passive &&
      (fileMutations.has(name) || command == null);
    if (!file && !escalation && !escalatedInput && !strict && !needsCommandReview && !isDangerous) return;
    if (!event.toolCallId) return {block:true,reason:'A reviewed action needs a tool-call ID.'};
    const before=revision,key=fingerprint(name,input,current);
    const reason = file ? 'Allow one ' + name + ' outside the writable area?' : escalation?'Allow expanded permissions for this command?':escalatedInput?'Allow input to this expanded-permission command?':'Allow this tool call?';
    const operation=command ?? (name==='write_stdin'?name+'\nSession: '+String(input.session_id || '')+'\nInput: '+String(input.chars || ''):
      name+'\n'+(input.then_run?String(input.path || '')+'\nFollow-up command: '+String(input.then_run.command || '')+'\n':'')+JSON.stringify(input).slice(0,4000));
    const callId = event.toolCallId;
    const session = ctx.sessionManager?.getSessionId?.();
    const unchanged = () => before === revision && event.toolCallId === callId && event.toolName === name &&
      session === ctx.sessionManager?.getSessionId?.() && key === fingerprint(name,event.input || {},getPolicy());
    let expansion;
    let description = file ? [file.path, file.exists ? 'Existing file' : 'New file'].join('\n') : '';
    if (escalation) {
      try {
        const {network, read, write, approvedCommand} = commandRequest(input,current);
        const host = hostOperation?.(name, command);
        let targets = [];
        if (host && !approvedCommand) throw new Error('Host operations cannot combine with scoped grants.');
        if (read.length || write.length) {
          const result = await executeTool(current, 'command_scope', {read,write}, ctx.signal);
          targets = result.details?.targets;
          if (!Array.isArray(targets) || targets.length !== write.length ||
              targets.some(t => !path.isAbsolute(t.path))) throw new Error('Invalid command scope.');
        }
        // An existing prefix may authorize this invocation. It cannot by
        // itself authorize an unspecified, unrestricted filesystem expansion.
        expansion = {host, network, targets, approvedCommand:approvedCommand && rule !== 'allow'};
        description = host?.description || [
          network ? 'Network access.' : 'No extra network access.',
          expansion.approvedCommand ? 'Write access outside the workspace for this command only.' : '',
          ...read.map(name => 'Read: ' + name), ...targets.map(t => 'Write: ' + t.path)
        ].filter(Boolean).join('\n');
      } catch (error) {
        return {block:true,reason:error.message};
      }
    }
    const details = [current.cwd, escalation ? 'One command only; private paths and other sessions remain protected.' : '',
      description, input.justification || '', operation].filter(Boolean).join('\n');
    if (description) event.permissionDescription = description;
    const request = {reason,details,policy:current,description,rule,isDangerous,scope:expansion,file};
    // An explicit command allow is already the user's decision. Never extend
    // it to a separate file mutation, host operation, stdin or wider path request.
    const allowedByRule = rule === 'allow' && !file && !strict && !escalatedInput &&
      !expansion?.host && !input.additional_permissions && ['bash','exec_command'].includes(name);
    const decision = allowedByRule ? {evidence:[]} : await decide(event,ctx,request,unchanged);
    if (decision.block) return decision;
    if (interrupted || !unchanged() || ctx.signal?.aborted)
      return {block:true,reason:'Permissions changed during approval. Request approval again; nothing was executed.'};
    const {evidence} = decision;
    if (!evidenceUnchanged(evidence,current)) return {block:true,reason:'Reviewed script changed during approval; nothing was executed.'};
    if (file || escalation || escalatedInput || needsCommandReview || strict || isDangerous) {
      if(grants.size>=64)return {block:true,reason:'Too many pending command approvals.'};
      grants.set(event.toolCallId,{file,expansion,fingerprint:key,expires:Date.now()+120000,evidence,signal:ctx.signal,unchanged});
    }
  }
  return {authorize,authorizeService,authorizeExtension,canRequestExtension,resolve,clear,listDenials,answerDenial};
}
function executionPolicy(policy,permissions,id,name,args){
  if (permissions && (fileMutations.has(name) || name === 'bash')) return permissions.resolve(id,name,args);
  if (['require_escalated','with_additional_permissions'].includes(args.sandbox_permissions)) {
    if(!permissions)throw new Error('Expanded command permissions are unavailable in this runtime.');
    return permissions.resolve(id,name,args);
  }
  return policy();
}

const string={type:'string'},integer={type:'integer',minimum:1};
export function registerFileFinder(pi, policy) {
  const binary = path.join(homedir(), '.local/share/viewer-pi/fff/0.12.1/fff-mcp');
  if (!existsSync(binary)) return false;
  pi.registerTool({
    name:'fff_search', label:'FFF',
    description:'Optional fuzzy file search or code search in the current project. Prefer find/grep for exact patterns.',
    parameters:{type:'object', additionalProperties:false, required:['query'], properties:{
      query:{type:'string', minLength:1, maxLength:300}, kind:{type:'string', enum:['files','text']},
      limit:{type:'integer', minimum:1, maximum:50}
    }},
    execute:(id, args, signal) => executeTool(policy(), 'fff_search', args, signal)
  });
  return true;
}

export const toolDefinitions=[
    {name:'grep',description:'Search text with ripgrep or system grep within OS read-only restrictions. Results are bounded; truncated is reported in details.',
      properties:{pattern:string,path:string,glob:string,ignoreCase:{type:'boolean'},literal:{type:'boolean'},context:{type:'integer',minimum:0,maximum:20},limit:{...integer,maximum:1000}},required:['pattern']},
    {name:'find',description:'Find file paths using a glob pattern with bounded output and read-only restrictions.',
      properties:{pattern:string,path:string,limit:{...integer,maximum:1000}},required:['pattern']},
    {name:'ls',description:'List a bounded number of entries in a local directory without changing files.',
      properties:{path:string,limit:{...integer,maximum:1000}},required:[]},
    {name:'read',description:'Read UTF-8 text or PNG/JPEG/GIF/WebP images (2 MiB, 16 megapixels max). Text uses bounded offset/limit; details.nextOffset continues a truncated result.',
      properties:{path:string,offset:integer,limit:integer},required:['path']},
    {name:'write',description:'Write a UTF-8 file. With automatic review, a file outside the workspace needs an individual decision.',
      properties:{path:string,content:string},required:['path','content']},
    {name:'edit',description:'Replace one exact occurrence in a permitted UTF-8 file.',
      properties:{path:string,oldText:string,newText:string},required:['path','oldText','newText']},
    {name:'bash',description:'Run a sandboxed shell command. Use with_additional_permissions for specific paths or network, or require_escalated for one reviewed command.',
      properties:{command:{type:'string',minLength:1,maxLength:16000},timeout:{type:'number',exclusiveMinimum:0},...commandPermissionProperties},required:['command']}
  ];
export function registerTools(pi,policy,fusion=false,permissions=null){
  for(const definition of toolDefinitions)pi.registerTool({name:definition.name,label:definition.name,description:definition.description,
    parameters:{type:'object',properties:{...definition.properties,...(fusion && ['write','edit'].includes(definition.name)?{then_run:{type:'object',additionalProperties:false,properties:{command:{type:'string',minLength:1,maxLength:16000},timeout:{type:'number',exclusiveMinimum:0}},required:['command']}}:{})},required:definition.required,additionalProperties:false},
    execute:async(id,args,signal,onUpdate)=>executeTool(executionPolicy(policy,permissions,id,definition.name,args),definition.name,args,signal,onUpdate)});
}

export function pinHelper(sourcePath,agentDirectory,folder='web-tool-runtime'){
  // A workspace-editing model must not replace the helper for its next call.
  // Pin this runtime's trusted helper in agent-private, content-addressed storage.
  const helperSource=readFileSync(sourcePath);
  const helperHash=createHash('sha256').update(helperSource).digest('hex');
  const helperDirectory=path.join(agentDirectory,folder);
  mkdirSync(helperDirectory,{recursive:true,mode:0o700});
  const helperPath=path.join(helperDirectory,helperHash+'.py');
  try{writeFileSync(helperPath,helperSource,{flag:'wx',mode:0o600});}
  catch(error){if(error.code!=='EEXIST')throw error;
    if(!readFileSync(helperPath).equals(helperSource))throw new Error('Invalid private tool runtime');}
  return helperPath;
}
