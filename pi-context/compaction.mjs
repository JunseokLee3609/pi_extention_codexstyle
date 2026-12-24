// Use Pi's signed-in provider, never a second agent, API client or auth store.
// The encrypted item is meaningful only for the provider that issued it.
import {createHash, randomUUID} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {usageMeter} from './usage.mjs';

const MAX_CHECKPOINT_BYTES = 2 * 1024 * 1024;
const marker = 'Pi · Codex V2 · ';

function compatible(model) {
  return model?.provider === 'openai-codex' && model.api === 'openai-codex-responses' &&
    /^https:\/\/chatgpt\.com\/backend-api(?:\/codex(?:\/responses)?)?\/?$/.test(model.baseUrl);
}

// On GPT-6.2 and later the Responses API appends top-level instructions
// after the cacheable input. Keep a nonempty field for Codex sign-in, but
// send Pi's stable system text once at the start of the current request.
// Do not change the session transcript, user data, or Pi's other providers.
const defaultInstructions = 'Follow the developer instructions.';

function prefixRequest(payload, model, turn = '') {
  if (!compatible(model) || !/^gpt-6\.(?:[2-9]|\d{2,})-/.test(model.id) ||
      payload?.model !== model.id || payload.previous_response_id || !Array.isArray(payload.input)) return payload;

  // Pi 1.10 already puts the system text first. Move only the exact suffix
  // supplied by the viewer, preserving the SDK's message shape and metadata.
  // The SDK can declare tools before its first developer text.
  const index = payload.input.findIndex(item => item?.type !== 'additional_tools');
  const head = payload.input[index];
  if (payload.instructions == null && head?.role === 'developer' && typeof head.content === 'string') {
    if (!turn || !head.content.endsWith('\n\n' + turn)) return payload;
    const content = head.content.slice(0, -turn.length - 2);
    if (!content.trim()) return payload;
    const input = payload.input.slice();
    input[index] = {...head, content};
    return {...payload, instructions:turn, input};
  }
  if (typeof payload.instructions !== 'string' || !payload.instructions.trim()) return payload;
  if (head?.role === 'developer' &&
      (payload.instructions === defaultInstructions || payload.instructions === turn)) return payload;
  // Only split a suffix the viewer itself supplied. Never parse markers from
  // project instructions, model output or the user's question.
  const separate = turn && payload.instructions.endsWith('\n\n'+turn);
  const fixed = separate ? payload.instructions.slice(0, -turn.length-2) : payload.instructions;
  if (!fixed.trim()) return payload;
  const instructions = separate ? turn : defaultInstructions;
  const developer = {role:'developer', content:[{type:'input_text', text:fixed}]};
  return {...payload, instructions, input:[developer, ...payload.input]};
}

function checkpoint(item) {
  if (item?.type !== 'compaction' || typeof item.encrypted_content !== 'string' ||
      !item.encrypted_content.trim() || item.encrypted_content.length > MAX_CHECKPOINT_BYTES) return;
  const sealed = {type:'compaction', encrypted_content:item.encrypted_content};
  if (typeof item.id === 'string' && item.id.length <= 256) sealed.id = item.id;
  return sealed;
}

// Build a small readable backup for Pi's ordinary summary, other models and
// clients that do not load this extension. Never store image or tool bytes twice.
function fallbackSummary(messages, previous) {
  const excerpt = [];
  let remaining = 6000;
  for (let i = messages.length - 1; i >= 0 && remaining > 0; --i) {
    const message = messages[i];
    if (!['user','assistant'].includes(message.role)) continue;
    const text = typeof message.content === 'string' ? message.content :
      (message.content || []).filter(part => part.type === 'text').map(part => part.text).join('\n');
    if (!text.trim()) continue;
    const line = message.role + ': ' + text.slice(0, Math.min(remaining, 1800));
    excerpt.unshift(line);
    remaining -= line.length;
  }
  if (previous && remaining > 0) excerpt.unshift(previous.slice(-remaining));
  return marker + randomUUID() + '\nRecent conversation excerpts for continuity:\n' + excerpt.join('\n');
}

// A provider checkpoint can omit exact values from a short final answer.
// Keep only branch-local references. Never replay reasoning, calls or tool data.
function recentAnswers(branch, ids) {
  const allowed = new Set(ids);
  const answers = new Map();
  if (!allowed.size) return answers;
  let remaining = 2048;
  for (let i = branch.length - 1; i >= 0 && answers.size < 32; i--) {
    const {id, type, message} = branch[i];
    if (type !== 'message' || !allowed.has(id) || message.role !== 'assistant' ||
        message.stopReason !== 'stop' || !Array.isArray(message.content)) continue;
    if (message.content.some(part => part.type !== 'text' && part.type !== 'thinking')) continue;
    const text = message.content.filter(part => part.type === 'text').map(part => part.text).join('\n');
    const size = Buffer.byteLength(text);
    if (!size || size > 512 || size > remaining) continue;
    remaining -= size;
    answers.set(id, {...message, content:[{type:'text', text}]});
  }
  return answers;
}

function restore(messages, branch, model, convertToLlm) {
  if (!compatible(model)) return;
  const index = messages.findIndex(m => m.role === 'compactionSummary' && m.summary?.startsWith(marker));
  if (index < 0) return;
  const entry = branch.findLast(e => e.type === 'compaction');
  const saved = entry?.details?.webV2;
  if (entry?.summary !== messages[index].summary || saved?.model !== model.id ||
      !Array.isArray(saved.users)) return;
  const item = checkpoint(saved.item);
  if (!item) return;

  // Resolve IDs only inside this branch. An imported or incomplete fork can
  // always fall back to the readable summary without consulting its parent.
  const ids = new Set(saved.users);
  const answers = recentAnswers(branch, Array.isArray(saved.answers) ? saved.answers : []);
  const retained = [];
  let found = 0;
  for (const e of branch) {
    if (e === entry) break;
    if (ids.has(e.id) && e.type === 'message' && e.message.role === 'user') {
      retained.push(e.message);
      found++;
    } else if (answers.has(e.id)) {
      retained.push(answers.get(e.id));
    }
  }
  if (found !== ids.size) return;
  const placeholder = convertToLlm([messages[index]])[0]?.content?.[0]?.text;
  if (!placeholder) return;
  const expanded = [...messages.slice(0,index), ...retained, ...messages.slice(index)];
  return {expanded, placeholder, item, users:saved.users, answers:[...answers.keys()], model:model.id};
}

function withCheckpoint(payload, state) {
  if (!state || payload?.model !== state.model || !Array.isArray(payload.input)) return payload;
  const index = payload.input.findIndex(m => m.role === 'user' && m.content?.length === 1 &&
    m.content[0].type === 'input_text' && m.content[0].text === state.placeholder);
  if (index < 0) return payload;
  const input = payload.input.slice();
  input[index] = state.item;
  return {...payload, input};
}

// Pi projects SoL-Pi archives only for interactive requests. V2 reads the
// persisted transcript, so keep the short references the model already saw.
// Never cache raw results or make a second tool call.
function packedOutputs(input) {
  if (!Array.isArray(input)) return;
  const references = new Map();
  for (const item of input) {
    if (item?.type !== 'function_call_output' && item?.type !== 'custom_tool_call_output') continue;
    if (typeof item.output !== 'string' || item.output.length > 4096 ||
        !item.output.startsWith('[large tool result replaced ')) continue;
    const id = item.output.match(/\nid: (obs_[a-f0-9]{24})\n/)?.[1];
    if (id && item.output.includes('retrieve: call obs_recall ')) {
      references.set(item.call_id, {id, text:item.output});
      if (references.size === 256) break;
    }
  }
  return references.size ? references : undefined;
}

function reusePackedOutput(message, references, canRecall, ctx) {
  if (message.role !== 'toolResult' || message.isError || typeof message.toolCallId !== 'string') return message;
  const ref = references.get(message.toolCallId.split('|', 1)[0]);
  if (!ref || !Array.isArray(message.content) ||
      !message.content.every(part => part?.type === 'text' && typeof part.text === 'string')) return message;
  const original = message.content.map(part => part.text).join('\n');
  if (ref.text.length >= original.length) return message;
  // Bind the reference to the exact call and text using SoL-Pi's archive
  // identity. If its format changes, leave the original result intact.
  const digest = createHash('sha256').update(original).digest('hex');
  const key = [message.toolName, message.toolCallId, digest].join('\0');
  const id = 'obs_' + createHash('sha256').update(key).digest('hex').slice(0, 24);
  if (id !== ref.id) return message;
  try {
    if (!canRecall(ctx, id)) return message;
  } catch {
    // A missing archive must not abandon V2 and start another summarizer.
    return message;
  }
  return {...message, content:[{type:'text', text:ref.text}]};
}

const MIN_READ_CHARS = 512;
const fileReaders = new Set(['read', 'grep', 'ls', 'find']);

function readCall(name, args) {
  if (!args) return false;
  if (fileReaders.has(name)) return true;
  const command = name === 'bash' ? args.command : name === 'exec_command' ? args.cmd : undefined;
  return typeof command === 'string' && /^cat[ \t]+(?:--[ \t]+)?(?!-)[\w./-]+$/.test(command);
}

// Pi drops structuredContent before saving its built-in tools' results.
// Keep only their completion flags, leaving the output and permissions intact.
export function nativeReadDetails(event, ctx, pi) {
  if (!compatible(ctx.model) || event.isError || event.parentToolCallId || event.details != null ||
      event.content?.length !== 1 || event.content[0]?.type !== 'text' ||
      !readCall(event.toolName, event.input)) return;
  const text = event.content[0].text;
  if (typeof text !== 'string' || text.length < MIN_READ_CHARS) return;
  const tool = pi.getAllTools().find(item => item.name === event.toolName);
  if (tool?.sourceInfo?.source !== 'builtin') return;
  if (event.toolName === 'bash') {
    const output = event.structuredContent;
    if (output?.exit_code !== 0 || output.truncated !== false || output.output !== text) return;
    return {details:{truncated:false, exitCode:0}};
  }
  if (event.toolName === 'read' && (event.input.limit != null || event.input.offset != null ||
      event.structuredContent !== text)) return;
  if (fileReaders.has(event.toolName)) return {details:{truncated:false}};
}

// Project only complete, consecutive read results. Both calls have already run
// with their own permissions. Keep the first result and the stored transcript intact.
function completeRead(callMessage, result) {
  if (result?.role !== 'toolResult' || result.isError || result.details?.truncated !== false ||
      result.details.running || result.details.session_id != null ||
      result.content?.length !== 1 || result.content[0]?.type !== 'text' ||
      typeof result.content[0].text !== 'string' || result.content[0].text.length < MIN_READ_CHARS ||
      result.content[0].text.startsWith('[large tool result replaced ')) return;
  if (callMessage?.role !== 'assistant' || !Array.isArray(callMessage.content)) return;
  const calls = callMessage.content.filter(part => part.type === 'toolCall');
  const [call] = calls;
  if (calls.length !== 1 || !call.id || call.id !== result.toolCallId ||
      call.name !== result.toolName || !readCall(call.name, call.arguments)) return;
  if (call.name === 'bash' && result.details.exitCode !== 0) return;
  if (call.name === 'exec_command' && result.details.exit_code !== 0) return;
  return call;
}

function compactRepeatedReads(messages) {
  let projected;
  for (let i = 3; i < messages.length; i++) {
    const result = messages[i];
    const first = messages[i - 2];
    if (result.role !== 'toolResult' || first.role !== 'toolResult' ||
        first.toolName !== result.toolName || first.toolCallId === result.toolCallId) continue;
    const call = completeRead(messages[i - 1], result);
    if (!call) continue;
    const prior = completeRead(messages[i - 3], first);
    if (!prior || !isDeepStrictEqual(prior.arguments, call.arguments) ||
        !isDeepStrictEqual(first.details, result.details) ||
        first.content[0].text !== result.content[0].text) continue;
    projected ??= messages.slice();
    projected[i] = {...result, content:[{type:'text',
      text:'[Identical successful read. Use the full output above for this same call.]'}]};
  }
  return projected ?? messages;
}

async function compact(event, ctx, sdk, effort, cache) {
  const {model, modelRegistry} = ctx;
  const {branchEntries, preparation, signal} = event;
  const projection = sdk.buildSessionProjection(branchEntries);
  // Pi 1.10 projects the original developer prompt and tool changes in order.
  // Use that same transcript for inference, including after checkpoint restore.
  const messages = projection.messages;
  const hasSystem = messages[0]?.role === 'system';
  if (!messages.length || !messages.some(m => m.role === 'assistant')) return;
  const prior = restore(messages, branchEntries, model, sdk.convertToLlm);
  const users = [...(prior?.users || [])];
  const answerIds = [...(prior?.answers || [])];
  for (const {sourceEntry, messages:visible} of projection.entries) {
    if (sourceEntry.type !== 'message' || !visible.length) continue;
    const {message, id} = sourceEntry;
    if (message.role === 'user') {
      // A replaced user message must never reappear from the original entry.
      if (visible[0] !== message) return {failure:'replaced_user'};
      users.push(id);
    } else if (message.role === 'assistant' && visible[0] === message) {
      answerIds.push(id);
    }
  }
  const session = ctx.sessionManager?.getSessionId?.();
  const reuse = session && cache?.session === session && cache.model === model.id;
  const goal = sdk.getTurnInstructions?.();
  const history = prior?.expanded || messages;
  const projected = reuse && cache.references
    ? history.map(message => reusePackedOutput(message, cache.references, sdk.canRecall, ctx))
    : history;
  const reduced = compactRepeatedReads(projected);
  const context = {messages:sdk.convertToLlm(reduced)};
  if (!hasSystem) {
    // Older sessions carry the prompt outside the transcript.
    const current = ctx.getSystemPrompt();
    context.systemPrompt = reuse && cache.fixed && current === cache.base ? cache.fixed : current;
    context.tools = [];
  }
  let completed, sent = false;
  const options = {
    signal,
    reasoning:effort, transport:'sse', maxRetries:0,
    ...(reuse ? {sessionId:session} : {cacheRetention:'none'}),
    onPayload(payload) {
      if (sent || !Array.isArray(payload.input) || payload.model !== model.id)
        throw new Error('Unexpected compaction request');
      const ready = withCheckpoint(payload, prior);
      if (prior && ready === payload) throw new Error('Previous compaction unavailable');
      sent = true;
      const request = prefixRequest(ready, model, goal);
      // Keep compaction-only instructions out of the shared input prefix.
      const instructions = [request.instructions, event.customInstructions].filter(Boolean).join('\n\n');
      const inline = request.input.some(item => item?.type === 'additional_tools');
      const tools = !inline && reuse && cache.tools;
      const local = tools?.length && tools.every(t => t.type === 'function' || t.type === 'custom');
      return {...request, ...(instructions ? {instructions} : {}),
        ...(local ? {tools} : {}), ...(inline || local || request.tools?.length ? {tool_choice:'none'} : {}),
        input:[...request.input, {type:'compaction_trigger'}]};
    },
    onProviderStreamEvent(event) {
      if (event.type === 'response.completed') completed = event.response;
    }
  };
  const result = await modelRegistry.streamSimple(model, context, options).result();
  const complete = sent && !signal.aborted && result.stopReason === 'stop' &&
    (!completed?.status || completed.status === 'completed') && completed?.output?.length === 1;
  const item = complete && checkpoint(completed.output[0]);
  // A rejected response can still have usage. The native fallback records
  // only its own inference, so retain the first receipt separately.
  if (!item) {
    const failure = result.stopReason === 'error' ? 'provider_error' :
      result.stopReason === 'aborted' ? 'provider_aborted' : 'invalid_checkpoint';
    return {failure, rejected:usageMeter(model, result.usage)};
  }

  // Pi writes a self-retaining entry for null. All inputs have already been
  // processed; retaining Pi's ordinary tail here would replay tools twice.
  const files = preparation.fileOps;
  const webV2 = {model:model.id, users, item};
  const answers = [...recentAnswers(branchEntries, answerIds).keys()];
  if (answers.length) webV2.answers = answers;
  return {compaction:{
    summary:fallbackSummary(messages, preparation.previousSummary),
    firstKeptEntryId:null, tokensBefore:preparation.tokensBefore, usage:result.usage,
    details:{
      readFiles:[...(files?.read || [])],
      modifiedFiles:[...new Set([...(files?.edited || []), ...(files?.written || [])])],
      webV2
    }
  }};
}

export function registerViewerCompaction(pi, sdk) {
  let current, cache, base;
  pi.on('session_start', () => { current = cache = base = undefined; });
  pi.on('before_agent_start', event => {
    base = event.systemPrompt;
    cache = undefined;
  });
  // The Codex transport does not serialize Pi's one-token warming cap.
  // Block speculative replays only, leaving normal prompt caching enabled.
  pi.on('cache_warming_decision', (_event, ctx) => {
    if (compatible(ctx.model)) return {action:'stop'};
  });
  pi.on('context', (event, ctx) => {
    current = undefined;
    if (!compatible(ctx.model)) return;
    let messages = event.messages;
    if (messages.some(m => m.role === 'compactionSummary')) {
      const restored = restore(messages, ctx.sessionManager.getBranch(), ctx.model, sdk.convertToLlm);
      if (restored) {
        const {expanded, ...state} = restored;
        current = state;
        messages = expanded;
      }
    }
    const projected = compactRepeatedReads(messages);
    if (projected !== event.messages) return {messages:projected};
  });
  pi.on('before_provider_request', (event, ctx) => {
    const {model} = ctx;
    const {payload} = event;
    if (!compatible(model) || payload?.model !== model.id) return;
    const session = ctx.sessionManager?.getSessionId?.();
    const ready = withCheckpoint(payload, current);
    const request = prefixRequest(ready, model, sdk.getTurnInstructions?.());
    // Only the fixed settings and short archive references carry forward.
    const head = request.input?.find?.(item => item?.type !== 'additional_tools');
    const fixed = head?.role === 'developer' && typeof head.content === 'string' &&
        (request !== ready || ready.instructions == null)
      ? head.content
      : request !== ready ? head?.content?.[0]?.text : undefined;
    cache = session && payload.prompt_cache_key === session
      ? {session, model:model.id, base, fixed,
          references:sdk.canRecall ? packedOutputs(request.input) : undefined,
          tools:Array.isArray(payload.tools) ? payload.tools : undefined}
      : undefined;
    if (request !== payload) return request;
  });
  pi.on('session_before_compact', async (event, ctx) => {
    if (event.signal.aborted) return {cancel:true};
    if (!compatible(ctx.model) || !ctx.modelRegistry?.streamSimple) return;
    const started = Date.now();
    let outcome;
    try {
      outcome = await compact(event, ctx, sdk, pi.getThinkingLevel(), cache);
    } catch (error) {
      outcome = {failure:error?.name === 'TimeoutError' ? 'provider_timeout' : 'request_error'};
    }
    if (event.signal.aborted) return {cancel:true};
    if (outcome?.compaction) return outcome;
    if (outcome?.rejected) pi.appendEntry?.('web_compaction_usage', outcome.rejected);
    if (outcome?.failure) {
      pi.appendEntry?.('web_compaction_failure', {reason:outcome.failure, elapsedMs:Date.now() - started});
    }
    // Undefined delegates once to Pi's normal summarizer. Do not expose raw
    // provider errors or retry a submitted prompt.
  });
}
