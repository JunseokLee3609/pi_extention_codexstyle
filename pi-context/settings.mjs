import {lstatSync, readFileSync} from 'node:fs';
import path from 'node:path';
import {authenticatedReviewer} from '../pi_permission_review.mjs';

export const modes = ['read-only', 'workspace-write'];
export const approvals = new Map([
  ['auto-review', 'Approve for me · AI review'],
  ['on-request', 'On request · ask before expanding access'],
  ['untrusted', 'Untrusted · ask before changes and commands without an allow rule'],
  ['never', 'Never · deny expansion without asking']
]);
export const defaults = {
  mode:'workspace-write',
  approval:'auto-review',
  reviewer:{provider:'openai-codex', modelId:'gpt-6-luna', thinkingLevel:'medium'}
};

export function validate(settings) {
  const {mode, approval, reviewer} = settings;
  if (!modes.includes(mode) || !approvals.has(approval)) throw new Error('Invalid permission mode or approval policy.');
  const {provider, modelId, thinkingLevel} = reviewer;
  if (![provider, modelId].every(value => typeof value === 'string' && /^[^\s\p{Cc}]{1,512}$/u.test(value)) ||
      provider.includes('/') || !['off','minimal','low','medium','high','xhigh','max'].includes(thinkingLevel))
    throw new Error('Invalid reviewer settings.');
  // Persist only these preferences. Paths, grants and session state are never restored.
  return {mode, approval, reviewer:{provider, modelId, thinkingLevel}};
}

export function readSettings(file) {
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

export function reviewModel(registry, name) {
  const slash = name.indexOf('/');
  const provider = slash === -1 ? 'openai-codex' : name.slice(0, slash);
  const modelId = name.slice(slash + 1);
  const model = authenticatedReviewer(registry, provider, modelId);
  if (!model) throw new Error('Reviewer unavailable. Use /login and choose an available model.');
  return model;
}

export function selectReviewer(model, level, getSupportedThinkingLevels) {
  const levels = getSupportedThinkingLevels(model);
  if (!levels.includes(level)) throw new Error('Supported review effort: ' + levels.join(', '));
  return {provider:model.provider, modelId:model.id, thinkingLevel:level};
}

// Only a member's installed preferences may supply new-session defaults.
// The working directory, sandbox resources and any grant come from the runtime.
export function sessionDefaults(agentDir) {
  const preference = readSettings(path.join(agentDir,'pi-codex-permissions.json'));
  if (!preference) return {mode:'read-only', approval:'never', profile:''};
  const {mode, approval, reviewer} = preference;
  const result = {mode,approval,profile:''};
  if (approval === 'auto-review') {
    // Keep the selected reviewer even when temporarily signed out. An
    // unavailable reviewer blocks only operations that need its decision.
    result.reviewModel = reviewer.provider + '/' + reviewer.modelId;
    result.reviewEffort = reviewer.thinkingLevel;
  }
  return result;
}

export function sessionReviewer(ctx, request, getLevels) {
  const requested = request.reviewModel || ctx.model?.provider + '/' + ctx.model?.id;
  const slash = requested.indexOf('/');
  const model = slash > 0 && authenticatedReviewer(ctx.modelRegistry, requested.slice(0,slash), requested.slice(slash+1));
  if (!model) {
    const provider = requested.slice(0,slash);
    const modelId = requested.slice(slash+1);
    const resolved = ctx.modelRegistry.find(provider,modelId);
    if (resolved && (resolved.provider !== provider || resolved.id !== modelId))
      throw new Error('Registry returned a different model from the authenticated AI review model requested.');
    const reviewer = {provider, modelId, thinkingLevel:request.reviewEffort || 'off'};
    return validate({...defaults,reviewer}).reviewer;
  }
  const requestedLevel = request.reviewEffort || 'off';
  const supported = getLevels(model);
  const levels = ['off','minimal','low','medium','high','xhigh','max'];
  const level = levels.slice(0,levels.indexOf(requestedLevel)+1).reverse()
    .find(effort => supported.includes(effort)) || supported[0];
  if (!level) throw new Error('The selected AI review model has no supported reasoning levels. Choose another review model.');
  if (level !== requestedLevel)
    ctx.ui.notify('AI review reasoning adjusted from '+requestedLevel+' to '+level+' for '+requested+'.','info');
  return selectReviewer(model,level,getLevels);
}
