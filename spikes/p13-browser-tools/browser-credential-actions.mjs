const WAIT_FOR = new Set([
  'gateway-ready', 'credential-created', 'create-upload-committed', 'create-verified',
  'credential-replaced', 'replace-upload-committed', 'replace-verified', 'profile-saved',
  'profile-visible', 'certificate-pending', 'challenge-accepted', 'session-connected', 'keyframe-acked', 'session-closed',
  'credential-cleared', 'clear-verified', 'credential-replaced-again',
  'replace-again-verified', 'profile-unlinked', 'credential-deleted', 'delete-verified', 'metadata-clean',
]);
const SLOTS = new Set(['initial-create', 'target-replace', 'target-replace-again']);

export function credentialActionsFrom(text) {
  const actions = JSON.parse(text);
  if (!Array.isArray(actions) || actions.length < 1 || actions.length > 256) throw new Error('actions file must have 1..256 steps');
  for (const action of actions) {
    if (!action || typeof action !== 'object' || Array.isArray(action)) throw new Error('invalid action');
    if (action.type === 'click' && Number.isFinite(action.x) && action.x >= 0 && action.x <= 10000
      && Number.isFinite(action.y) && action.y >= 0 && action.y <= 10000
      && [1, 2].includes(action.clickCount ?? 1)
      && [undefined, 'left', 'right'].includes(action.button)
      && !(action.button === 'right' && (action.clickCount ?? 1) !== 1)) continue;
    if (action.type === 'wheel' && Number.isFinite(action.x) && action.x >= 0 && action.x < 1280
      && Number.isFinite(action.y) && action.y >= 0 && action.y < 800
      && Number.isFinite(action.deltaY) && action.deltaY !== 0 && Math.abs(action.deltaY) <= 4096) continue;
    if (action.type === 'certificate-accept' && Number.isFinite(action.x) && action.x >= 0 && action.x <= 10000 && Number.isFinite(action.y) && action.y >= 0 && action.y <= 10000) continue;
    if (action.type === 'key' && ['ENTER', 'TAB', 'ESCAPE', 'BACKSPACE', 'CTRL+A'].includes(action.key)) continue;
    if (action.type === 'wait' && Number.isInteger(action.ms) && action.ms >= 50 && action.ms <= 30000) continue;
    if (action.type === 'wait-for' && WAIT_FOR.has(action.condition) && Number.isInteger(action.timeoutMs) && action.timeoutMs >= 1000 && action.timeoutMs <= 120000) continue;
    if (action.type === 'screenshot' && typeof action.name === 'string' && /^[a-z0-9-]{1,32}$/.test(action.name)) continue;
    if (action.type === 'secret-slot' && SLOTS.has(action.slot)) continue;
    if (['gateway-password', 'credential-name', 'credential-username', 'profile-name', 'target-host', 'target-port'].includes(action.type)) continue;
    throw new Error('invalid credential action; use documented types and symbolic secret slots');
  }
  const required = [
    'gateway-ready', 'credential-created', 'create-upload-committed', 'create-verified',
    'credential-replaced', 'replace-upload-committed', 'replace-verified', 'profile-saved',
    'profile-visible', 'certificate-pending', 'challenge-accepted', 'session-connected', 'keyframe-acked', 'session-closed',
    'credential-cleared', 'clear-verified', 'credential-replaced-again',
    'replace-again-verified', 'profile-unlinked', 'credential-deleted', 'delete-verified', 'metadata-clean',
  ];
  const positions = new Map(actions.flatMap((action, index) => action.type === 'wait-for' ? [[action.condition, index]] : []));
  for (const condition of required) if (!positions.has(condition)) throw new Error(`actions file must wait for ${condition}`);
  const stages = [
    ['initial-create', 'credential-created'], ['target-replace', 'credential-replaced'],
    ['target-replace-again', 'credential-replaced-again'],
  ];
  for (const [slot, condition] of stages) {
    const slotIndex = actions.findIndex((action) => action.type === 'secret-slot' && action.slot === slot);
    if (slotIndex < 0 || slotIndex >= positions.get(condition) || actions.filter((action) => action.type === 'secret-slot' && action.slot === slot).length !== 1) throw new Error(`actions file must place exactly one ${slot} before ${condition}`);
  }
  const ordered = required.map((condition) => positions.get(condition));
  if (ordered.some((position, index) => index > 0 && position <= ordered[index - 1])) throw new Error('credential CRUD, private verification, RDP proof, and metadata cleanup stages are out of order');
  const pendingIndex = positions.get('certificate-pending'), acceptedIndex = positions.get('challenge-accepted');
  const accept = actions.findIndex((action) => action.type === 'certificate-accept');
  if (pendingIndex < positions.get('profile-visible') || accept <= pendingIndex || acceptedIndex <= accept || acceptedIndex >= positions.get('session-connected')) throw new Error('RDP certificate acceptance must follow profile visibility and be conditionally gated before connection');
  if (!actions.some((action) => action.type === 'screenshot' && action.name === 'credential-rdp-connected')) throw new Error('actions file must capture the connected RDP desktop for visual review');
  const gatewayPassword = actions.findIndex((action) => action.type === 'gateway-password');
  let priorToGatewayPassword = gatewayPassword - 1;
  while (priorToGatewayPassword >= 0 && actions[priorToGatewayPassword].type === 'wait') priorToGatewayPassword--;
  if (gatewayPassword < 0 || gatewayPassword >= positions.get('gateway-ready')
    || actions[priorToGatewayPassword]?.type !== 'click'
    || !actions.slice(gatewayPassword + 1, positions.get('gateway-ready')).some((action) => action.type === 'click')) {
    throw new Error('actions file must focus the gateway password with a trusted click before entry and submit through the visible login UI');
  }
  const shot = actions.findIndex((action) => action.type === 'screenshot' && action.name === 'credential-rdp-connected');
  if (shot <= positions.get('keyframe-acked') || shot >= positions.get('session-closed')) throw new Error('RDP screenshot must follow the exact keyframe ACK and precede the trusted session close');
  for (const type of ['profile-name', 'target-host', 'target-port']) {
    const index = actions.findIndex((action) => action.type === type);
    if (index < 0 || index >= positions.get('profile-saved')) throw new Error(`actions file must set ${type} through the trusted profile UI before profile-saved`);
  }
  for (const type of ['credential-name', 'credential-username']) {
    const index = actions.findIndex((action) => action.type === type);
    if (index < 0 || index >= positions.get('credential-created')) throw new Error(`actions file must set ${type} through the trusted credential UI before credential-created`);
  }
  return actions;
}
