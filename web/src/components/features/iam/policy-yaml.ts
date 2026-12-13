/**
 * Builds the canonical one-rule IAM Policy YAML the Create Policy page
 * sends (#2054). Create and Validate both use it, so Validate checks the
 * exact YAML Create would send.
 */

export interface PolicyYamlInput {
  name: string;
  tenantId: string;
  description: string;
  effect: string;
  /** Comma-separated actions. */
  actions: string;
  /** Comma-separated resources. */
  resources: string;
}

function splitList(value: string): string[] {
  return value
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function buildPolicyYaml(input: PolicyYamlInput): string {
  // A JSON string is a valid YAML double-quoted scalar, so every
  // user-supplied value is written with JSON.stringify: a colon, a `#` or a
  // quote in it cannot break the YAML.
  const q = (s: string) => JSON.stringify(s);
  return [
    'apiVersion: v1',
    'kind: Policy',
    'metadata:',
    `  name: ${q(input.name)}`,
    `  tenant: ${q(input.tenantId)}`,
    `  description: ${q(input.description || '')}`,
    'spec:',
    '  rules:',
    '    - name: rule-1',
    `      effect: ${input.effect}`,
    `      actions: [${splitList(input.actions).map(q).join(', ')}]`,
    `      resources: [${splitList(input.resources).map(q).join(', ')}]`,
  ].join('\n');
}
