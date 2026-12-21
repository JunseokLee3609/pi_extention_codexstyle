import {registerPermissions} from './permissions.mjs';
import {runtimeRoot} from '../vendor/sol-pi/src/sol-pi/runtime-paths.ts';
import {registerObservationPack} from '../vendor/sol-pi/src/sol-pi/extensions/observation-pack/index.ts';
import {registerEvidencePreservingReducer} from '../vendor/sol-pi/src/sol-pi/extensions/evidence-preserving-reducer/index.ts';
import {registerOnlineContextCompact} from '../vendor/sol-pi/src/sol-pi/extensions/online-context-compact/index.ts';
import {existsSync, realpathSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {
  buildSessionProjection, convertToLlm, createCodemodeExtension, getAgentDir
} from '@earendil-works/pi-coding-agent';
import {registerViewerCompaction} from './compaction.mjs';
import {createGoalAdapter} from '../pi_goal_adapter.mjs';
import {pinHelper} from '../pi_tool_adapter.mjs';
import {registerEngine} from './engine.mjs';

const entry = fileURLToPath(import.meta.url);
const root = path.resolve(path.dirname(entry), '..');

function terminalRuntime(agentDir) {
  const python = ['/opt/homebrew/bin/python3', '/usr/local/bin/python3', '/usr/bin/python3'].find(existsSync);
  if (!python) throw new Error('Pi Context requires Python 3.');
  const helper = pinHelper(path.join(root, 'pi_tools.py'), agentDir);
  const bundle = path.join(root, 'public-search',process.platform + '-' + process.arch);
  const searchRoot = existsSync(bundle) ? bundle : path.join(agentDir,'web-search/v1');
  return {python, helper, searchRoot, bundledSearch:true};
}

function registerQuestions(pi) {
  let pending = false;
  pi.registerTool({
    name:'request_user_input', label:'Ask user',
    description:'Ask 1–3 questions in the terminal and wait for answers. Never use as execution approval.',
    parameters:{
      type:'object', additionalProperties:false, required:['questions'],
      properties:{questions:{type:'array', minItems:1, maxItems:3, items:{
        type:'object', additionalProperties:false, required:['title'],
        properties:{
          title:{type:'string', minLength:1, maxLength:2000},
          options:{type:'array', maxItems:10, items:{type:'string', minLength:1, maxLength:200}}
        }
      }}}
    },
    executionMode:'sequential',
    async execute(_id, args, signal, _update, ctx) {
      if (!ctx.hasUI) throw new Error('An interactive Pi terminal is required. No answer received.');
      if (pending) throw new Error('A question is already open.');
      const owner = ctx.sessionManager.getSessionId();
      const questions = args.questions;
      if (questions.some(q => !q.title.trim() || q.options?.some(option => !option.trim())))
        throw new Error('Empty question or option.');
      const answers = [];
      pending = true;
      try {
        for (const {title, options} of questions) {
          signal?.throwIfAborted();
          let answer;
          if (options?.length) {
            const labels = options.map((label, index) => (index + 1) + '. ' + label);
            const other = '직접 입력';
            const selected = await ctx.ui.select(title, [...labels, other], {signal});
            answer = selected === other ? await ctx.ui.input(title, '', {signal}) : options[labels.indexOf(selected)];
          } else {
            answer = await ctx.ui.input(title, '', {signal});
          }
          signal?.throwIfAborted();
          if (ctx.sessionManager.getSessionId() !== owner || !answer?.trim())
            throw new Error('Question cancelled or session changed. No answer supplied.');
          answers.push({title, answer});
        }
        return {content:[{type:'text', text:JSON.stringify(answers)}], details:{answers}};
      } finally {
        pending = false;
      }
    }
  });
}

function registerGoals(pi) {
  const goals = createGoalAdapter(pi, () => true, (ctx, goal) => {
    const summary = goal && goal.objective.replace(/\s+/g, ' ').slice(0, 52);
    ctx.ui.setStatus('pi-context-goal', goal ? 'Goal · ' + goal.status + ' · ' + summary : undefined);
  });
  pi.registerCommand('goal', {
    description:'Show goal or use /goal set <objective> | pause | resume | clear',
    async handler(args, ctx) {
      const input = args.trim();
      const params = {threadId:ctx.sessionManager.getSessionId()};
      let method = 'get';
      if (input) {
        if (!ctx.isIdle()) throw new Error('Wait for the current turn to finish.');
        method = 'set';
        if (input === 'clear') method = 'clear';
        else if (input === 'pause') params.status = 'paused';
        else if (input === 'resume') params.status = 'active';
        else if (input.startsWith('set ')) {
          params.objective = input.slice(4).trim();
          params.status = 'active';
          params.tokenBudget = null;
        } else throw new Error('Use /goal set <objective> | pause | resume | clear');
      }
      const {goal} = goals.operation(ctx, {method, params});
      ctx.ui.notify(goal ? [goal.status, goal.objective, goal.tokensUsed + ' tokens'].join(' · ') : '설정된 목표가 없습니다.', 'info');
    }
  });
  return goals;
}

export default function piContext(pi) {
  // Viewer sessions own their tools, branch projection, and approval transport.
  if (process.env.WWW_PI_POLICY_KEY) return;
  const agentDir = getAgentDir();
  const runtime = terminalRuntime(agentDir);
  const privateRoots = [agentDir, process.env.CODEX_HOME, root].filter(Boolean);
  let policy = {
    scope:'terminal', cwd:realpathSync(process.cwd()), mode:'read-only', approval:'never',
    runtime, privateRoots, skillHomes:[agentDir,process.env.CODEX_HOME].filter(Boolean)
  };
  const getPolicy = () => policy;
  registerObservationPack(pi);
  registerEvidencePreservingReducer(pi, {reducerProvider:'openai-codex', reducerModel:'gpt-6-luna'});
  registerOnlineContextCompact(pi, 12.5);
  const goals = registerGoals(pi);
  registerQuestions(pi);
  const engine = registerEngine(pi,{
    getPolicy,agentDir,entry,codemode:createCodemodeExtension,codemodeName:'pi_codemode',fusion:true,
    discovery:'pi_tool_search', projectGraph:agentDir === path.join(process.env.HOME,'.pi/agent'),
    sol:{
      accepts(tool) {
        if (!['obs_recall','update_plan'].includes(tool?.name)) return false;
        const file = tool.sourceInfo?.path;
        return file && path.isAbsolute(file) && realpathSync(file) === realpathSync(entry);
      },
      validate(event,ctx) {
        if (event.toolName === 'obs_recall' && !canRecall(ctx,event.input.id))
          return {block:true,reason:'Observation is missing or belongs to another session.'};
      }
    }
  });
  pi.registerCommand('approve', {
    description:'Approve one retry of a recent automatic review denial',
    async handler(args,ctx) {
      if (args.trim() || !ctx.hasUI) throw new Error('Use /approve in an interactive session.');
      const denials = engine.permissions.listDenials(ctx);
      if (!denials.length) return ctx.ui.notify('No recent AI-denied actions in this chat.','info');
      const labels = denials.map((entry,index) => (index + 1) + '. ' + entry.reason);
      const selected = await ctx.ui.select('Select a denied action', labels);
      const entry = denials[labels.indexOf(selected)];
      if (!entry) return;
      const allow = await ctx.ui.confirm('Allow one retry?', entry.command + '\n\n' + entry.reason);
      if (allow === true) {
        engine.permissions.answerDenial(ctx, entry.id, true);
        ctx.ui.notify('One retry approved. No command was started.', 'info');
      }
    }
  });
  let instructions = '';
  function canRecall(ctx, id) {
    if (!/^obs_[a-f0-9]{24}$/.test(id)) return false;
    try {
      const dir = ctx.sessionManager.getSessionDir();
      const root = runtimeRoot(ctx);
      const sessionRoot = dir
        ? path.join(realpathSync(dir), 'sol-pi', ctx.sessionManager.getSessionId())
        : realpathSync(root);
      const rel = path.join('observation-pack', 'objects', id + '.txt');
      return realpathSync(path.join(root, rel)) === path.join(sessionRoot, rel);
    } catch {
      return false;
    }
  }
  registerViewerCompaction(pi, {buildSessionProjection, convertToLlm, getTurnInstructions:() => instructions, canRecall});
  pi.on('before_agent_start', event => {
    instructions = goals.instructions();
    if (instructions) return {systemPrompt:event.systemPrompt + '\n\n' + instructions};
  });

  registerPermissions(pi,agentDir,getPolicy,(settings,cwd,ctx) => {
    engine.clear(true);
    instructions = '';
    policy = {...policy,...settings,cwd:realpathSync(cwd)};
    engine.activate(ctx);
  });
  pi.on('tool_call',(event,ctx) => engine.authorize(event,ctx));
}
