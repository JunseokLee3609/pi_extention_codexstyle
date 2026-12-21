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
import {registerSearchTools} from '../search/index.mjs';
import {reviewCommand, reviewFailureCode} from '../pi_permission_review.mjs';
import {registerShellTools} from '../pi_shell_adapter.mjs';
import {createCommandPermissions, pinHelper, registerTools} from '../pi_tool_adapter.mjs';

const entry = fileURLToPath(import.meta.url);
const root = path.resolve(path.dirname(entry), '..');

function terminalRuntime(agentDir) {
  const python = ['/opt/homebrew/bin/python3', '/usr/local/bin/python3', '/usr/bin/python3'].find(existsSync);
  if (!python) throw new Error('Pi Context requires Python 3.');
  const helper = pinHelper(path.join(root, 'pi_tools.py'), agentDir);
  const searchRoot = path.join(agentDir, 'web-search/v1');
  return {python, helper, searchRoot};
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

// The CLI reserves 'codemode' for its built-in, which also exposes models.*.
// Use Pi's executor with the restricted options and a distinct registration.
// Keep Pi's original label and move its generated tool description with it.
function registerSandboxedCodemode(pi) {
  const name = 'pi_codemode';
  const factory = createCodemodeExtension({models:false, mode:'on', inlineBudget:450});
  factory({
    ...pi,
    registerTool(tool) {
      pi.registerTool({
        ...tool, name,
        prepareLoadout(loadout) {
          const result = tool.prepareLoadout(loadout);
          const {codemode, ...other} = result.descriptions;
          return {...result, descriptions:{...other, [name]:codemode}};
        }
      });
    }
  });
}

export default function piContext(pi) {
  // Viewer sessions own their tools, branch projection, and approval transport.
  if (process.env.WWW_PI_POLICY_KEY) return;
  const agentDir = getAgentDir();
  const runtime = terminalRuntime(agentDir);
  const privateRoots = [agentDir, process.env.CODEX_HOME, root].filter(Boolean);
  let policy = {
    scope:'terminal', cwd:realpathSync(process.cwd()), mode:'read-only', approval:'never',
    runtime, privateRoots
  };
  const getPolicy = () => policy;
  const permissions = createCommandPermissions(getPolicy, async (event, ctx, request) => {
    const audit = {version:1, toolCallId:event.toolCallId, source:'automatic', tool:event.toolName};
    try {
      const result = await reviewCommand(ctx, event, request, usage => Object.assign(audit, usage));
      audit.verdict = result.requiresApproval ? 'ask' : result.allowed ? 'allow' : 'block';
      return result;
    } catch (error) {
      audit.verdict = 'unavailable';
      audit.failureCode = reviewFailureCode(error);
      throw error;
    } finally {
      pi.appendEntry('web_permission_review', audit);
    }
  });
  // Use the sandbox's then_run implementation. Registering a second copy
  // of native edit/write would let a load-order change select the wrong tool.
  registerTools(pi, getPolicy, true, permissions);
  registerObservationPack(pi);
  registerEvidencePreservingReducer(pi, {reducerProvider:'openai-codex', reducerModel:'gpt-6-luna'});
  registerOnlineContextCompact(pi, 12.5);
  const shells = registerShellTools(pi, getPolicy, permissions);
  const search = registerSearchTools(pi, getPolicy, permissions);
  const goals = registerGoals(pi);
  registerQuestions(pi);
  registerSandboxedCodemode(pi);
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

  // Do not trust a same-named built-in or third-party tool, even inside codemode.
  function owned(tool) {
    const source = tool?.sourceInfo?.path;
    return source && path.isAbsolute(source) && realpathSync(source) === realpathSync(entry);
  }
  function activate() {
    const active = new Set(search.active(policy));
    const names = pi.getAllTools().filter(tool => owned(tool) &&
      (!search.has(tool.name) || active.has(tool.name))).map(tool => tool.name);
    pi.setActiveTools(names);
  }
  function reset() {
    permissions.clear();
    search.reset();
    instructions = '';
  }
  registerPermissions(pi, agentDir, getPolicy, (settings, cwd) => {
    reset();
    policy = {...policy, ...settings, cwd:realpathSync(cwd)};
    shells.reconcile();
    activate();
  });
  pi.on('session_shutdown', reset);
  pi.on('agent_end', () => {
    permissions.clear();
    search.clear();
  });
  pi.on('tool_call', (event, ctx) => {
    const tool = pi.getAllTools().find(item => item.name === event.toolName);
    if (!owned(tool)) return {block:true, reason:'This tool is outside the terminal sandbox.'};
    if (event.toolName === 'obs_recall' && !canRecall(ctx, event.input.id))
      return {block:true, reason:'Observation is missing or belongs to another session.'};
    if (search.has(event.toolName)) return search.approve(event, ctx);
    if (policy.mode === 'read-only' && ['write','edit'].includes(event.toolName))
      return {block:true, reason:'Read-only permissions prohibit file changes.'};
    return permissions.authorize(event, ctx, {
      escalatedInput:event.toolName === 'write_stdin' && shells.requiresInputApproval(event.input)
    });
  });
}
