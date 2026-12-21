// Compatibility entry for existing callers. The engine owns all search policy.
import {getAgentDir} from '@earendil-works/pi-coding-agent';
import {registerSearchTools as register} from '../pi_parity_tools.mjs';

export function registerSearchTools(pi, getPolicy, permissions) {
  return register(pi, getAgentDir(), getPolicy, permissions);
}
