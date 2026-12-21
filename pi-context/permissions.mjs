import {randomUUID} from 'node:crypto';
import {lstatSync, readFileSync, renameSync, unlinkSync, writeFileSync} from 'node:fs';
import path from 'node:path';
import {getSupportedThinkingLevels} from '@earendil-works/pi-ai';
import {authenticatedReviewer} from '../pi_permission_review.mjs';

const modes = ['read-only', 'workspace-write'];
const approvals = new Map([
  ['auto-review', 'Approve for me · AI review'],
  ['on-request', 'On request · ask before expanding access'],
  ['untrusted', 'Untrusted · ask before changes and non-trusted commands'],
  ['never', 'Never · deny expansion without asking']
]);
const defaults = {
  mode:'workspace-write',
  approval:'auto-review',
  reviewer:{provider:'openai-codex', modelId:'gpt-6-luna', thinkingLevel:'medium'}
};

function validate(settings) {
  const {mode, approval, reviewer} = settings;
  if (!modes.includes(mode) || !approvals.has(approval)) throw new Error('Invalid permission mode or approval policy.');
  const {provider, modelId, thinkingLevel} = reviewer;
  if (![provider, modelId].every(value => typeof value === 'string' && /^[^\s\p{Cc}]{1,512}$/u.test(value)) ||
      provider.includes('/') || !['off','minimal','low','medium','high','xhigh','max'].includes(thinkingLevel))
    throw new Error('Invalid reviewer settings.');
  // Persist only these preferences. Paths, grants and session state are never restored.
  return {mode, approval, reviewer:{provider, modelId, thinkingLevel}};
}

function readSettings(file) {
  try {
    const stat = lstatSync(file);
    if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o022) || stat.size > 8192)
      throw new Error('Invalid permission file');
    return validate(JSON.parse(readFileSync(file, 'utf8')));
  } catch (error) {
    if (error.code === 'ENOENT') return validate(defaults);
    return null;
  }
}

function saveSettings(file, settings) {
  const temporary = file + '.' + randomUUID();
  writeFileSync(temporary, JSON.stringify(settings, null, 2) + '\n', {flag:'wx',mode:0o600});
  try {
    renameSync(temporary, file);
  } catch (error) {
    unlinkSync(temporary);
    throw error;
  }
}

function nameOf(reviewer) {
  return reviewer.provider + '/' + reviewer.modelId;
}

function describe(policy) {
  return [policy.cwd, policy.mode, approvals.get(policy.approval),
    policy.approval === 'auto-review'
      ? nameOf(policy.reviewer) + ' · ' + policy.reviewer.thinkingLevel
      : 'AI review and public search off'].join('\n');
}

function reviewModel(registry, name) {
  const slash = name.indexOf('/');
  const provider = slash === -1 ? 'openai-codex' : name.slice(0, slash);
  const modelId = name.slice(slash + 1);
  const model = authenticatedReviewer(registry, provider, modelId);
  if (!model) throw new Error('Reviewer unavailable. Use /login and choose an available model.');
  return model;
}

function selectReviewer(model, level) {
  const levels = getSupportedThinkingLevels(model);
  if (!levels.includes(level)) throw new Error('Supported review effort: ' + levels.join(', '));
  return {provider:model.provider, modelId:model.id, thinkingLevel:level};
}

async function choose(policy, ctx) {
  const fields = ['Sandbox', 'Approval policy', 'Review model', 'Review effort'];
  const field = await ctx.ui.select(describe(policy), fields);
  if (!field) return;
  if (field === fields[0]) {
    const mode = await ctx.ui.select('Sandbox', modes);
    return mode && {...policy,mode};
  }
  if (field === fields[1]) {
    const choices = [...approvals.values()];
    const selected = await ctx.ui.select('Approval policy · only Approve for me enables public search', choices);
    if (selected) return {...policy,approval:[...approvals.keys()][choices.indexOf(selected)]};
    return;
  }
  const registry = ctx.modelRegistry;
  let name = nameOf(policy.reviewer);
  if (field === fields[2]) {
    const models = registry.getAvailable().map(model => model.provider + '/' + model.id).sort();
    if (!models.length) throw new Error('Use /login before choosing a reviewer.');
    name = await ctx.ui.select('Review model · receives proposed actions and task context', models);
    if (!name) return;
  }
  const model = reviewModel(registry, name);
  const effort = await ctx.ui.select('Review effort · ' + name, getSupportedThinkingLevels(model));
  if (effort) return {...policy,reviewer:selectReviewer(model,effort)};
}

function parse(args, policy, ctx) {
  const [key, value, level, extra] = args.split(/\s+/);
  if (modes.includes(key) && !value) return {...policy,mode:key};
  if (key === 'approval' && approvals.has(value) && !level) return {...policy,approval:value};
  if (key === 'reviewer' && value && !extra) {
    const reviewer = selectReviewer(reviewModel(ctx.modelRegistry, value), level || policy.reviewer.thinkingLevel);
    return {...policy,reviewer};
  }
  if (key === 'effort' && value && !level) {
    const reviewer = selectReviewer(reviewModel(ctx.modelRegistry, nameOf(policy.reviewer)), value);
    return {...policy,reviewer};
  }
  throw new Error('Use /pi-permissions, show, read-only, workspace-write, approval <' +
    [...approvals.keys()].join('|') + '>, reviewer <provider/model> [effort], or effort <level>.');
}

export function registerPermissions(pi, agentDir, current, apply) {
  const file = path.join(agentDir,'pi-codex-permissions.json');
  pi.on('session_start', (_event,ctx) => {
    const settings = readSettings(file);
    apply(settings ?? {...defaults,mode:'read-only',approval:'never'},ctx.cwd);
    if (!settings) ctx.ui.notify('Cannot read permission settings. Using read-only, no expansion. Check /pi-permissions.', 'warning');
  });
  pi.registerCommand('pi-permissions', {
    description:'Choose sandbox, approval policy, review model and review effort. Use show for status.',
    async handler(args,ctx) {
      const policy = current();
      const input = args.trim();
      if (input === 'show' || (!input && !ctx.hasUI)) return ctx.ui.notify(describe(policy),'info');
      if (!ctx.isIdle()) throw new Error('Wait for the current turn to finish.');
      const next = input ? parse(input,policy,ctx) : await choose(policy,ctx);
      if (!next) return;
      if (!ctx.isIdle() || current() !== policy) throw new Error('The session changed. Reopen /pi-permissions.');
      const settings = validate(next);
      saveSettings(file,settings);
      apply(settings,policy.cwd);
      ctx.ui.notify(describe(current()),'info');
    }
  });
}
