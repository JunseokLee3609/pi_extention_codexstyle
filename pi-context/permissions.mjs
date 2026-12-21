import {randomUUID} from 'node:crypto';
import {renameSync, unlinkSync, writeFileSync} from 'node:fs';
import path from 'node:path';
import {getSupportedThinkingLevels} from '@earendil-works/pi-ai';
import {modes, approvals, defaults, validate, readSettings, reviewModel, selectReviewer} from './settings.mjs';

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
  if (effort) return {...policy,reviewer:selectReviewer(model,effort,getSupportedThinkingLevels)};
}

function parse(args, policy, ctx) {
  const [key, value, level, extra] = args.split(/\s+/);
  if (modes.includes(key) && !value) return {...policy,mode:key};
  if (key === 'approval' && approvals.has(value) && !level) return {...policy,approval:value};
  if (key === 'reviewer' && value && !extra) {
    const reviewer = selectReviewer(reviewModel(ctx.modelRegistry, value), level || policy.reviewer.thinkingLevel, getSupportedThinkingLevels);
    return {...policy,reviewer};
  }
  if (key === 'effort' && value && !level) {
    const reviewer = selectReviewer(reviewModel(ctx.modelRegistry, nameOf(policy.reviewer)), value, getSupportedThinkingLevels);
    return {...policy,reviewer};
  }
  throw new Error('Use /pi-permissions, show, read-only, workspace-write, approval <' +
    [...approvals.keys()].join('|') + '>, reviewer <provider/model> [effort], or effort <level>.');
}

export function registerPermissions(pi, agentDir, current, apply) {
  const file = path.join(agentDir,'pi-codex-permissions.json');
  pi.on('session_start', (_event,ctx) => {
    const settings = readSettings(file);
    apply(settings ?? {...defaults,mode:'read-only',approval:'never'},ctx.cwd,ctx);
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
      apply(settings,policy.cwd,ctx);
      ctx.ui.notify(describe(current()),'info');
    }
  });
}
