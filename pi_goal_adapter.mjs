/** Durable Pi implementation of the common viewer Goal contract. */
export function createGoalAdapter(pi, allowed, publishGoal) {
  let goal=null, activeRun=null, attempted=null, revision=0, futureSettings=null;
  const clone=x=>x==null?null:JSON.parse(JSON.stringify(x));
  const publish = publishGoal
    ? ctx => publishGoal(ctx, clone(goal))
    : ctx => ctx.ui.setStatus('__web_goal',JSON.stringify({goal:clone(goal),revision,attempted,futureSettings:clone(futureSettings)}));
  const persist=ctx=>{revision++;pi.appendEntry('web_goal',{goal:clone(goal),revision,attempted,futureSettings:clone(futureSettings)});publish(ctx);};
  const read=ctx=>{publish(ctx);return {goal:clone(goal),available:true,futureSettings:clone(futureSettings)};};
  function set(ctx, params) {
    if(params.threadId!==ctx.sessionManager.getSessionId())throw Error('Goal session changed');
    const objective=params.objective??goal?.objective;
    if(typeof objective!=='string'||!objective.trim()||objective.length>4000)throw Error('Enter a goal of up to 4,000 characters');
    const budget='tokenBudget' in params?params.tokenBudget:goal?.tokenBudget??null;
    if(budget!==null&&(!Number.isSafeInteger(budget)||budget<1))throw Error('Invalid token budget');
    const status=params.status??goal?.status??'active';
    if(!['active','paused','complete','blocked','budgetLimited','usageLimited'].includes(status))throw Error('Invalid goal status');
    const replaced=!goal||objective!==goal.objective;
    const oldStatus=goal?.status;
    goal={...(replaced?{tokensUsed:0,timeUsedSeconds:0,blockedAttempts:0}:goal),threadId:params.threadId,
      objective:objective.trim(),tokenBudget:budget,status};
    if(status==='active'&&oldStatus!=='active'){goal.blockedAttempts=0;goal.blockedRun=null;attempted=null;}
    if(status==='active'&&budget!==null&&goal.tokensUsed>=budget)goal.status='budgetLimited';
    if(replaced)futureSettings=null;
    if('futureSettings' in params)futureSettings=clone(params.futureSettings);
    if(activeRun&&replaced)activeRun.goal=goal.objective;
    persist(ctx);return read(ctx);
  }
  function operation(ctx, request) {
    if(!allowed())throw Error('Goal bridge is unavailable');
    const {method,params={}}=request;
    if(params.threadId!==ctx.sessionManager.getSessionId())throw Error('Goal session changed');
    if(method==='get')return read(ctx);
    if(method==='clear'){goal=null;attempted=null;futureSettings=null;persist(ctx);return read(ctx);}
    if(method==='set')return set(ctx,params);
    if(method==='continue'){
      if(goal?.status!=='active'||!ctx.isIdle()||attempted)throw Error('Goal continuation is not ready or is unconfirmed');
      if(typeof params.token!=='string'||!/^[a-f0-9]{32}$/.test(params.token))throw Error('Invalid goal continuation receipt');
      attempted=params.token;persist(ctx); // Never replay an uncertain start.
      pi.sendMessage({customType:'web_goal_continue',display:false,details:{token:attempted},
        content:'Continue the explicitly authorized goal: '+goal.objective+'\nUse get_goal for remaining budget and update_goal when complete. Continue independent work while ordinary questions are pending; never invent required answers or bypass execution approvals.'},
        {triggerTurn:true,deliverAs:'followUp'});
      return {goal:clone(goal),started:true,token:attempted};
    }
    throw Error('Unknown goal operation');
  }
  pi.on('session_start',(_e,ctx)=>{
    const saved=ctx.sessionManager.getBranch().filter(e=>e.type==='custom'&&e.customType==='web_goal').at(-1)?.data;
    goal=saved?.goal?.threadId===ctx.sessionManager.getSessionId()?clone(saved.goal):null;
    revision=saved?.revision||0;attempted=saved?.attempted||null;activeRun=null;futureSettings=goal?clone(saved?.futureSettings):null;
    // A fork never inherits authorization. A crash never replays a pending run.
    if(goal?.status==='active'&&attempted){goal.status='paused';persist(ctx);}else publish(ctx);
  });
  function instructions() {
    if (goal?.status !== 'active') return '';
    const remaining = goal.tokenBudget == null ? 'unlimited' : Math.max(0, goal.tokenBudget-goal.tokensUsed);
    return 'Active user-authorized goal: '+goal.objective+
      '\nContinue until complete, explicitly paused, blocked after three distinct turns, or budget-limited. '+
      'Use get_goal and update_goal. Tokens remaining: '+remaining+'. Ordinary questions do not grant execution approval.';
  }
  pi.on('agent_start',(_e,ctx)=>{
    activeRun={started:Date.now(),id:Date.now()+':'+revision,seen:new Set(),goal:goal?.objective};
    if(goal?.status==='active'&&!attempted){attempted='running';persist(ctx);}
  });
  pi.on('message_end',(event,ctx)=>{
    const m=event.message;
    if(!goal||!activeRun||goal.objective!==activeRun.goal||m?.role!=='assistant')return;
    const key=String(m.timestamp);if(activeRun.seen.has(key))return;activeRun.seen.add(key);
    const u=m.usage||{},total=Number.isFinite(u.totalTokens)?u.totalTokens:['input','output','cacheRead','cacheWrite'].reduce((sum,k)=>sum+(Number.isFinite(u[k])?u[k]:0),0);
    goal.tokensUsed+=Math.max(0,total);
    activeRun.lastStop=m.stopReason;activeRun.lastError=m.errorMessage||'';
    if(goal.status==='active'&&goal.tokenBudget!==null&&goal.tokensUsed>=goal.tokenBudget)goal.status='budgetLimited';
    persist(ctx);
  });
  pi.on('agent_end',(_e,ctx)=>{
    if(goal&&activeRun&&goal.objective===activeRun.goal){
      goal.timeUsedSeconds+=(Date.now()-activeRun.started)/1000;
      // Transient abort/error during native retry/compaction is not a final stop.
      if(goal.status==='active'){
        if(activeRun.lastStop==='error')goal.status=/rate|limit|quota|capacity/i.test(activeRun.lastError)?'usageLimited':'paused';
        else if(activeRun.lastStop==='aborted')goal.status='paused';
      }
    }
    attempted=null;activeRun=null;if(goal)persist(ctx);
  });
  const result=ctx=>({content:[{type:'text',text:JSON.stringify(read(ctx))}],details:{goal:clone(goal)}});
  for(const name of ['get_goal','create_goal','update_goal'])pi.registerTool({name,label:name.replaceAll('_',' '),
    description:name==='create_goal'?'Create a persistent goal only when explicitly requested by the user. Never infer authorization. Token budget is optional and may only be set when requested.':name==='get_goal'?'Read the active goal, token usage, budget and elapsed time.':'Mark complete only when all required work is achieved; paused only on explicit user request; blocked only after three distinct unsuccessful goal turns. Never bypass pending questions or approvals.',
    parameters:{type:'object',additionalProperties:false,properties:name==='create_goal'?{objective:{type:'string',minLength:1,maxLength:4000},token_budget:{type:'integer',minimum:1}}:name==='update_goal'?{status:{type:'string',enum:['complete','paused','blocked']}}:{},required:name==='create_goal'?['objective']:name==='update_goal'?['status']:[]},
    execute:async(_id,args,_signal,_update,ctx)=>{
      if(!allowed())throw Error('Goal bridge is unavailable');
      if(name==='create_goal'){
        if(goal&&goal.status!=='complete')throw Error('An unfinished goal already exists');
        goal=null;
        set(ctx,{threadId:ctx.sessionManager.getSessionId(),objective:args.objective,tokenBudget:args.token_budget??null,status:'active'});
      }else if(name==='update_goal'){
        if(!goal)throw Error('No goal exists');
        if(!['complete','paused','blocked'].includes(args.status))throw Error('Invalid goal status');
        if(args.status==='blocked'){
          const run=activeRun?.id;if(!run)throw Error('No goal turn is running');
          if(goal.blockedRun!==run){goal.blockedAttempts=(goal.blockedAttempts||0)+1;goal.blockedRun=run;}
          if(goal.blockedAttempts>=3)goal.status='blocked';
        }else goal.status=args.status;
        persist(ctx);
      }
      return result(ctx);
    }});
  return {operation, instructions};
}
