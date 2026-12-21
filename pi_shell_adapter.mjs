import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {commandPermissionProperties} from './pi_tool_adapter.mjs';
const result=value=>({content:[{type:'text',text:JSON.stringify(value)}],details:value});
const scope = p => JSON.stringify([p.cwd, p.mode, p.approval, p.privateRoots, p.reviewer,
  p.workspaceRoots, p.denyRoots, p.readOnlyRoots]);
export function registerShellTools(pi,policy,permissions=null) {
  const sessions=new Map();
  function close(s){if(s.child.exitCode===null)s.child.kill('SIGTERM');}
  function cleanup(){for(const s of sessions.values())close(s);sessions.clear();}
  pi.on('session_shutdown',cleanup);
  // A completed turn is not the end of this owned command session.
  pi.on('session_start',cleanup);
  const reconcile=()=>{for(const [id,s] of sessions)if(s.scope!==scope(policy())){close(s);sessions.delete(id);}};
  pi.on('before_agent_start',reconcile);
  async function take(s,wait,max){
    let timer;await Promise.race([s.done,new Promise(resolve=>{timer=setTimeout(resolve,wait);})]);clearTimeout(timer);
    if(s.error){sessions.delete(s.id);throw new Error(s.error);}
    const output=s.output.slice(-max),truncated=s.truncated||s.output.length>max;
    s.output='';s.truncated=false;
    const value={output,truncated,...(s.finished?{exit_code:s.code}:{session_id:s.id})};
    if(s.finished)sessions.delete(s.id);
    return result(value);
  }
  const waitFor=v=>Math.max(1,Math.min(30000,Number.isInteger(v)?v:1000));
  const maxChars=v=>Math.max(256,Math.min(64000,(Number.isInteger(v)?v:2000)*4));
  pi.registerTool({name:'exec_command',label:'Run command',description:'Run a command in a private sandboxed session. Poll or send input with write_stdin. Request one-time network or file access with require_escalated. Changing permissions or workspace closes the session.',
    parameters:{type:'object',additionalProperties:false,required:['cmd'],properties:{cmd:{type:'string',minLength:1,maxLength:16000},tty:{type:'boolean'},yield_time_ms:{type:'integer',minimum:1,maximum:30000},max_output_tokens:{type:'integer',minimum:64,maximum:16000},...commandPermissionProperties}},
    execute:async(id,args,signal)=>{
      if(signal?.aborted)throw new Error('Command cancelled before execution');
      const baseline=policy(),escalated=['require_escalated','with_additional_permissions'].includes(args.sandbox_permissions);
      if(escalated && !permissions)throw new Error('Expanded command permissions are unavailable in this runtime.');
      const current=permissions?permissions.resolve(id,'exec_command',args):baseline,sessionId=randomUUID().replaceAll('-','');
      const python = current.runtime?.python ?? process.env.WWW_PI_PYTHON;
      const helper = current.runtime?.helper ?? process.env.WWW_PI_HELPER;
      const child=spawn(python,['-I',helper,'--command-session'],{cwd:current.cwd,stdio:['pipe','pipe','pipe'],env:{PATH:process.env.PATH,HOME:process.env.HOME,USER:process.env.USER,SSH_AUTH_SOCK:process.env.SSH_AUTH_SOCK,LANG:process.env.LANG||'en_US.UTF-8'}});
      const s={id:sessionId,child,scope:scope(baseline),escalated,output:'',truncated:false,finished:false,error:'',code:null};
      let finish;s.done=new Promise(resolve=>finish=resolve);sessions.set(sessionId,s);
      const abort=()=>close(s);signal?.addEventListener('abort',abort,{once:true});
      let buffer='';child.stdout.setEncoding('utf8');
      child.stdout.on('data',chunk=>{
        buffer+=chunk;let n;
        while((n=buffer.indexOf('\n'))>=0){
          const line=buffer.slice(0,n);buffer=buffer.slice(n+1);
          try{const packet=JSON.parse(line);if(packet.output){s.output+=packet.output;if(s.output.length>128000){s.truncated=true;s.output=s.output.slice(-128000);}}
            if(packet.error)s.error=String(packet.error).slice(0,16000);
            if(Number.isInteger(packet.exit_code))s.code=packet.exit_code;
          }catch{s.error='Invalid command session response';close(s);}
        }
        if(buffer.length>256000){s.error='Command session response too large';close(s);}
      });
      child.stderr.resume();child.stdin.on('error',()=>{});
      child.on('error',e=>{s.error=e.message;s.finished=true;finish();});
      child.on('close',code=>{s.finished=true;s.code??=code??-1;signal?.removeEventListener('abort',abort);finish();});
      child.stdin.write(JSON.stringify({args,policy:current})+'\n');
      return take(s,waitFor(args.yield_time_ms),maxChars(args.max_output_tokens));
    }});
  pi.registerTool({name:'write_stdin',label:'Command input',description:'Read output from or send input to an exec_command session owned by this Pi chat. Empty chars only polls. terminate stops that command process group; unknown/foreign sessions are rejected.',
    parameters:{type:'object',additionalProperties:false,required:['session_id'],properties:{session_id:{type:'string',pattern:'^[a-f0-9]{32}$'},chars:{type:'string',maxLength:16000},terminate:{type:'boolean'},yield_time_ms:{type:'integer',minimum:1,maximum:30000},max_output_tokens:{type:'integer',minimum:64,maximum:16000}}},
    execute:async(_id,args,signal)=>{
      const s=sessions.get(args.session_id);
      if(!s)throw new Error('Command session is unavailable or belongs to another chat.');
      if(s.scope!==scope(policy())){close(s);sessions.delete(s.id);throw new Error('Command permissions changed; the old session was stopped.');}
      if(signal?.aborted)throw new Error('Input cancelled before sending');
      if(!s.finished){
        if(args.terminate)close(s);
        else if(args.chars){
          if(s.escalated)permissions.resolve(_id,'write_stdin',args,true);
          s.child.stdin.write(JSON.stringify({chars:args.chars})+'\n');
        }
      }
      // A later turn has a different abort signal from the original exec call.
      const abort=()=>close(s);signal?.addEventListener('abort',abort,{once:true});
      try{return await take(s,waitFor(args.yield_time_ms),maxChars(args.max_output_tokens));}
      finally{signal?.removeEventListener('abort',abort);}
    }});
  return {reconcile,activeCount:()=>[...sessions.values()].filter(s=>!s.finished).length,requiresInputApproval:args=>{
    const s=sessions.get(args.session_id);
    return !!(s && !s.finished && s.escalated && args.chars && !args.terminate);
  }};
}
