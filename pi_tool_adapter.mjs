import {evidenceUnchanged,reviewFailureCode,serviceAllowed} from './pi_permission_review.mjs';
import {readFileSync,mkdirSync,writeFileSync,existsSync,realpathSync} from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
export function executeTool(policy,name,args,signal,onUpdate) {
    return new Promise((resolve,reject) => {
      const helper = policy.runtime?.helper;
      const python = policy.runtime?.python;
      if(!helper || !python){reject(new Error('Tool helper unavailable'));return;}
      const child=spawn(python,['-I',helper],{cwd:policy.cwd,stdio:['pipe','pipe','pipe'],
        env:{PATH:process.env.PATH,HOME:process.env.HOME,USER:process.env.USER,LANG:process.env.LANG || 'en_US.UTF-8'}});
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
export const commandPermissionProperties={
  sandbox_permissions:{type:'string',enum:['use_default','require_escalated'],description:'Use the selected permissions, or request network access for this command only. Private agent paths and foreign-session controls stay blocked.'},
  justification:{type:'string',minLength:1,maxLength:2000,description:'Explain why this command needs expanded permissions; shown before approval.'}
};
function trustedCommand(command) {
  // Deliberately small, syntax-free allowlist. Quoting/operators/substitution,
  // option-based execution (find -exec, git -c, pagers, etc.) need review in
  // Untrusted mode; On request does not use this heuristic.
  if (typeof command !== 'string' || !command.trim() || /[^a-zA-Z0-9_./ :@=,+%-]/.test(command)) return false;
  const [name, ...args] = command.trim().split(/\s+/);
  if (name === 'pwd' || name === 'whoami') return args.length === 0;
  if (name === 'git') {
    if (args.length === 1 && ['status','rev-parse'].includes(args[0])) return true;
    return command.trim() === 'git diff --no-ext-diff --no-textconv';
  }
  return ['ls','cat','head','tail','wc'].includes(name) &&
    args.every(arg => !arg.startsWith('--') || ['--','--help','--version'].includes(arg));
}
const directFiles = new Set(['read', 'write', 'edit']);

// Local calls need no extra helper process or AI round trip. The Python
// executor rechecks the boundary after this hint, including changed aliases.
function mayLeaveWorkspace(cwd, filename) {
  if (typeof filename !== 'string' || !filename) return false;
  const workspace = realpathSync.native(cwd);
  let candidate = path.resolve(workspace, filename);
  for (;;) {
    try {
      const relative = path.relative(workspace, realpathSync.native(candidate));
      return relative === '..' || relative.startsWith('../') || path.isAbsolute(relative);
    } catch (error) {
      const parent = path.dirname(candidate);
      if (error.code !== 'ENOENT' || parent === candidate) return true;
      candidate = parent;
    }
  }
}

export function createCommandPermissions(getPolicy,review){
  const grants=new Map();let revision=0;
  const fingerprint=(name,input,p)=>createHash('sha256').update(JSON.stringify([name,input,p])).digest('hex');
  const clear=()=>{revision++;grants.clear();};
  const requested=input=>input?.sandbox_permissions==='require_escalated';
  function resolve(id,name,input,expandedInput=false){
    const current=getPolicy();
    const file = grants.get(id)?.file;
    if (!file && !requested(input) && !expandedInput) return current;
    const grant=grants.get(id);grants.delete(id); // single use, even on mismatch
    if(!grant || grant.expires<=Date.now() || grant.signal?.aborted || !grant.unchanged() || grant.fingerprint!==fingerprint(name,input,current))
      throw new Error('Expanded permissions were not approved for this exact command. No command was started.');
    if(!evidenceUnchanged(grant.evidence||[],current))throw new Error('Reviewed script changed before execution; request approval again. No command was started.');
    if (file) return {...current, reviewedFile:file};
    // A terminal grant can add networking, never host control or wider writes.
    if (current.mode !== 'workspace-write') throw new Error('No network expansion in read-only mode.');
    return {...current,mode:'workspace-network'};
  }
  // All operations that need a decision use this path. Only resolve() can
  // spend a command grant. A service decision can never expand the sandbox.
  async function decide(event,ctx,request,unchanged) {
    const {policy, reason, details, service} = request;
    const automatic = policy.approval === 'auto-review';
    const publicQuery = service?.kind === 'public-search';
    const stopped = () => ctx.signal?.aborted || !unchanged();
    const stale = {block:true, reason:'Permissions changed or approval cancelled. Nothing was executed.'};
    const skip = ' Skip this action and continue independent authorized work; do not stop the task or repeatedly request this same action.';
    let evidence = [];
    let title = reason;
    let fallback = '';
    if (stopped()) return stale;
    if (automatic) {
      let verdict;
      try {
        verdict = await review(event,ctx,request);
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
        if (service || request.file || code === 'sensitive_input')
          return {block:true,reason:'Automatic review failed ('+code+'). Nothing was executed.'+skip};
        fallback = 'Automatic review failed ('+code+'); manual approval was declined or cancelled. ';
        title = 'Automatic review unavailable ('+code+'). '+reason;
      }
      if (!fallback) {
        if (stopped()) return stale;
        const status = verdict.requiresApproval ? 'ask' : verdict.allowed ? 'allow' : 'block';
        event.webPermissionReview = {status,reason:verdict.reason};
        if (status === 'block' || (publicQuery && status !== 'allow')) {
          const prefix = status === 'ask' ? 'Public search needs further authorization. ' : 'Automatic review denied this tool call. ';
          return {block:true,reason:prefix+verdict.reason+' It was not approved; nothing was executed.'+skip};
        }
        if (status === 'allow' && (!service || publicQuery)) return {evidence};
        if (status === 'ask') {
          fallback = 'Automatic review requested human approval; it was declined or cancelled. ';
          title = 'Automatic review requests your approval. '+verdict.reason+'\n'+reason;
        }
      }
    } else {
      event.webPermissionReview = {status:'manual',reason:policy.approval};
    }
    if (stopped()) return stale;
    if (!evidenceUnchanged(evidence,policy)) return {block:true,reason:'Reviewed script changed during approval; nothing was executed.'};
    let accepted;
    try {
      accepted = await ctx.ui.confirm(title,details);
    } catch {
      return {block:true,reason:fallback+'Approval did not complete; nothing was executed.'};
    }
    if (stopped()) return stale;
    if (accepted !== true) return {block:true,reason:fallback+'This tool call was not approved; nothing was executed.'+(automatic ? skip : '')};
    return {evidence};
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
    const decision = await decide(event,ctx,request,unchanged);
    if (decision.block) return decision;
    if (!unchanged() || ctx.signal?.aborted) return {block:true,reason:'The service request changed or was cancelled.'};
  }

  async function authorize(event,ctx,{escalatedInput=false}={}){
    const input=event.input || {},name=event.toolName,current=getPolicy();
    grants.delete(event.toolCallId);
    delete event.webPermissionReview;
    const command=name==='bash'?input.command:name==='exec_command'?input.cmd:null;
    const escalation=requested(input);
    if(input.sandbox_permissions!==undefined && !['use_default','require_escalated'].includes(input.sandbox_permissions))
      return {block:true,reason:'Invalid sandbox_permissions request.'};
    if(escalation && (typeof command!=='string' || !command.trim() || command.length>16000 || typeof event.toolCallId!=='string' || !event.toolCallId || typeof input.justification!=='string' || !input.justification.trim() || input.justification.length>2000))
      return {block:true,reason:'Expanded permissions require a command, tool-call ID and justification.'};
    if((escalation || escalatedInput) && current.approval==='never')
      return {block:true,reason:'Never approval cannot grant expanded permissions. Run within the selected permissions or change settings for a future turn.'};
    if (current.scope === 'terminal' && escalation &&
        (current.mode !== 'workspace-write' || /^(?:\/(?:usr\/)?bin\/)?(?:ssh|launchctl)(?:\s|$)/.test(command.trim())))
      return {block:true,reason:'Only per-command network access is available in a writable terminal workspace.'};
    const untrusted = current.approval === 'untrusted';
    if (directFiles.has(name)) {
      if (escalation) return {block:true, reason:'File tools cannot request command permissions.'};
      if (name !== 'read' && current.mode === 'read-only')
        return {block:true, reason:'Read-only permissions prohibit file changes.'};
      if (!mayLeaveWorkspace(current.cwd, input.path)) {
        if (!untrusted || name === 'read') return;
        const decision = await decide(event, ctx, {
          reason:'Allow this workspace ' + name + '?',
          details:[current.cwd, input.path, input.then_run?.command, JSON.stringify(input).slice(0,4000)].filter(Boolean).join('\n'),
          policy:current
        }, () => getPolicy() === current);
        return decision.block ? decision : undefined;
      }
      if (current.approval === 'never') return {block:true, reason:'External file access is disabled.'};
      if (input.then_run) return {block:true, reason:'Request the external file and the command separately.'};
      if (!event.toolCallId) return {block:true, reason:'File review requires a tool-call ID.'};
      const before = revision;
      const id = event.toolCallId;
      const session = ctx.sessionManager?.getSessionId?.();
      const key = fingerprint(name, input, current);
      const unchanged = () => revision === before && current === getPolicy() &&
        session === ctx.sessionManager?.getSessionId?.() && event.toolCallId === id &&
        event.toolName === name && key === fingerprint(name, event.input, current);
      let file;
      try {
        const result = await executeTool(current, 'file_scope', {operation:name, path:input.path}, ctx.signal);
        file = result.details;
        if (file?.operation !== name || !path.isAbsolute(file.path)) throw new Error('Invalid file scope.');
      } catch (error) {
        return {block:true, reason:error.message};
      }
      const reason = 'Allow one ' + name + ' outside this workspace?';
      const details = [current.cwd, file.path, file.exists ? 'Existing file' : 'New file',
        JSON.stringify(input).slice(0,4000)].join('\n');
      const decision = await decide(event, ctx, {reason,details,policy:current,file}, unchanged);
      if (decision.block) return decision;
      if (!unchanged() || ctx.signal?.aborted || grants.size >= 64)
        return {block:true, reason:'File review expired or changed. Nothing was executed.'};
      grants.set(id, {file, fingerprint:key, unchanged, signal:ctx.signal, expires:Date.now()+120000});
      return;
    }
    const sendsInput = name === 'write_stdin' && input.chars && !input.terminate;
    const strict = untrusted && (sendsInput || (command !== null && !trustedCommand(command)));
    if (!escalation && !escalatedInput && !strict) return;
    const before=revision,key=fingerprint(name,input,current);
    const reason=escalation?'Allow expanded permissions for this command?':escalatedInput?'Allow input to this expanded-permission command?':'Allow this tool call?';
    const operation=command ?? (name==='write_stdin'?name+'\nSession: '+String(input.session_id || '')+'\nInput: '+String(input.chars || ''):
      name+'\n'+(input.then_run?String(input.path || '')+'\nFollow-up command: '+String(input.then_run.command || '')+'\n':'')+JSON.stringify(input).slice(0,4000));
    const details = [current.cwd, escalation && 'Network only. Workspace write limits stay in place.',
      input.justification,operation].filter(Boolean).join('\n');
    const callId = event.toolCallId;
    const session = ctx.sessionManager?.getSessionId?.();
    const unchanged = () => before === revision && event.toolCallId === callId && event.toolName === name &&
      session === ctx.sessionManager?.getSessionId?.() && key === fingerprint(name,event.input || {},getPolicy());
    const decision = await decide(event,ctx,{reason,details,policy:current},unchanged);
    if (decision.block) return decision;
    if (!unchanged() || ctx.signal?.aborted)
      return {block:true,reason:'Permissions changed during approval. Request approval again; nothing was executed.'};
    if (!escalation && !escalatedInput) return;
    const {evidence} = decision;
    if (!evidenceUnchanged(evidence,current)) return {block:true,reason:'Reviewed script changed during approval; nothing was executed.'};
    if (grants.size >= 64) return {block:true,reason:'Too many pending command approvals.'};
    grants.set(event.toolCallId,{fingerprint:key,expires:Date.now()+120000,evidence,signal:ctx.signal,unchanged});
  }
  return {authorize,authorizeService,resolve,clear};
}
function executionPolicy(policy,permissions,id,name,args){
  if (permissions && directFiles.has(name)) return permissions.resolve(id,name,args);
  if(args.sandbox_permissions==='require_escalated'){
    if(!permissions)throw new Error('Expanded command permissions are unavailable in this runtime.');
    return permissions.resolve(id,name,args);
  }
  return policy();
}

const string={type:'string'},integer={type:'integer',minimum:1};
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
    {name:'bash',description:'Run Bash in the OS sandbox. require_escalated requests network only. Writes stay in the workspace.',
      properties:{command:{type:'string',minLength:1,maxLength:16000},timeout:{type:'number',exclusiveMinimum:0},...commandPermissionProperties},required:['command']}
  ];
export function registerTools(pi,policy,fusion=false,permissions=null){
  for(const definition of toolDefinitions)pi.registerTool({name:definition.name,label:definition.name,description:definition.description,
    parameters:{type:'object',properties:{...definition.properties,...(fusion && ['write','edit'].includes(definition.name)?{then_run:{type:'object',additionalProperties:false,properties:{command:{type:'string',minLength:1,maxLength:16000},timeout:{type:'number',exclusiveMinimum:0}},required:['command']}}:{})},required:definition.required,additionalProperties:false},
    execute:async(id,args,signal,onUpdate)=>executeTool(executionPolicy(policy,permissions,id,definition.name,args),definition.name,args,signal,onUpdate)});
}

export function pinHelper(sourcePath,agentDirectory){
  // A workspace-editing model must not replace the helper for its next call.
  // Pin this runtime's trusted helper in agent-private, content-addressed storage.
  const helperSource=readFileSync(sourcePath);
  const helperHash=createHash('sha256').update(helperSource).digest('hex');
  const helperDirectory=path.join(agentDirectory,'web-tool-runtime');
  mkdirSync(helperDirectory,{recursive:true,mode:0o700});
  const helperPath=path.join(helperDirectory,helperHash+'.py');
  try{writeFileSync(helperPath,helperSource,{flag:'wx',mode:0o600});}
  catch(error){if(error.code!=='EEXIST')throw error;
    if(!readFileSync(helperPath).equals(helperSource))throw new Error('Invalid private tool runtime');}
  return helperPath;
}
