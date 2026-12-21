import {readFileSync, realpathSync} from 'node:fs';
import path from 'node:path';
import {getAgentDir} from '@earendil-works/pi-coding-agent';
import {findConfigPath, loadSolPiConfig} from '../vendor/sol-pi/src/sol-pi/config.ts';
import {runtimeRoot} from '../vendor/sol-pi/src/sol-pi/runtime-paths.ts';
import {registerObservationPack} from '../vendor/sol-pi/src/sol-pi/extensions/observation-pack/index.ts';
import {registerEvidencePreservingReducer} from '../vendor/sol-pi/src/sol-pi/extensions/evidence-preserving-reducer/index.ts';
import {registerOnlineContextCompact} from '../vendor/sol-pi/src/sol-pi/extensions/online-context-compact/index.ts';

const features = ['actionFusion','observationPack','evidencePreservingReducer','onlineContextCompact'];
const solTools = new Map([['obs_recall','observationPack'], ['update_plan','onlineContextCompact']]);

function origin(tool) {
  const source = tool?.sourceInfo;
  if (!solTools.has(tool?.name) || source?.scope === 'project' || !path.isAbsolute(source?.path || '')) return;
  try { return realpathSync(source.path); }
  catch { return undefined; }
}

function installedSol(tool) {
  const file = origin(tool);
  if (!file?.endsWith('/src/sol-pi/index.ts')) return;
  const manifest = path.resolve(path.dirname(file),'../../package.json');
  try {
    if (JSON.parse(readFileSync(manifest, 'utf8')).name === 'sol-pi') return file;
  } catch { /* No installed package at this path. */ }
}

function canRecall(ctx, id) {
  if (!/^obs_[a-f0-9]{24}$/.test(id || '')) return false;
  try {
    const dir = ctx.sessionManager.getSessionDir();
    const root = runtimeRoot(ctx);
    const sessionRoot = dir
      ? path.join(realpathSync(dir), 'sol-pi', ctx.sessionManager.getSessionId())
      : realpathSync(root);
    const relative = path.join('observation-pack', 'objects', id + '.txt');
    return realpathSync(path.join(root,relative)) === path.join(sessionRoot,relative);
  } catch {
    return false;
  }
}

function validate(event,ctx) {
  const input = event.input || {};
  if (event.toolName === 'obs_recall') {
    if (!Number.isSafeInteger(input.offset ?? 0) || (input.offset ?? 0) < 0 ||
        !/^obs_[a-f0-9]{24}$/.test(input.id || ''))
      return {block:true,reason:'Invalid session observation reference'};
    if (!canRecall(ctx,input.id))
      return {block:true,reason:'Observation does not belong to this session or is unavailable'};
  } else if (!Array.isArray(input.steps) || input.steps.length < 1 ||
      input.steps.length > 128 || JSON.stringify(input).length > 65536) {
    return {block:true,reason:'Invalid bounded session plan'};
  }
}

// Pi binds getAllTools only after loading the user's packages. At the first
// session_start we can use the actual owner, regardless of package load order.
export function registerSol(pi,entry) {
  let source;
  let externalRoot;
  let enabled = {};
  let initialized = false;
  pi.on('session_start', async (event,ctx) => {
    if (initialized) return;
    initialized = true;
    const provided = pi.getAllTools().filter(tool => solTools.has(tool.name));
    const settings = [ctx.cwd,getAgentDir(),ctx.isProjectTrusted?.() === true];
    const explicit = findConfigPath(...settings);
    const config = loadSolPiConfig(...settings);
    if (provided.length) {
      const installed = installedSol(provided[0]);
      if (!installed || !provided.every(tool => installedSol(tool) === installed)) return;
      source = installed;
      externalRoot = path.resolve(path.dirname(source),'../..');
      enabled = Object.fromEntries(features.map(key => [key,config[key]]));
      return;
    }

    source = realpathSync(entry);
    enabled = Object.fromEntries(features.map(key => [key,explicit ? config[key] : true]));
    // Pi snapshots handlers before dispatch. Run the newly registered restore
    // hook once for this first session and let Pi handle later session changes.
    const start = [];
    const api = Object.create(pi);
    api.on = (name,handler) => {
      if (name === 'session_start') start.push(handler);
      pi.on(name,handler);
    };
    if (enabled.observationPack) registerObservationPack(api);
    if (enabled.evidencePreservingReducer) registerEvidencePreservingReducer(api, {
      reducerProvider:explicit ? config.evidencePreservingReducerProvider : 'openai-codex',
      reducerModel:explicit ? config.evidencePreservingReducerModel : 'gpt-6-luna'
    });
    if (enabled.onlineContextCompact) registerOnlineContextCompact(api,config.cacheWriteReadRatio);
    for (const restore of start) await restore(event,ctx);
  });
  return {
    accepts:tool => !!enabled[solTools.get(tool?.name)] && !!source && origin(tool) === source,
    validate,
    canRecall:(ctx,id) => enabled.observationPack && pi.getActiveTools().includes('obs_recall') && canRecall(ctx,id),
    privateRoot:() => externalRoot,
    enabled:() => ({...enabled})
  };
}
