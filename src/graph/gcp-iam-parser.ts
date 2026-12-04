import { dirname } from 'node:path';
import type { GraphResult } from '../types.ts';
import { addFinding, buildBraceMap, createLineIndex, emptyGraph, stripHclCommentsAndHeredocs } from './firebase-rules-parser.ts';

export const powerfulRoles = new Set([
  'roles/owner', 'roles/editor', 'roles/secretmanager.secretAccessor',
  'roles/bigquery.dataEditor', 'roles/bigquery.admin', 'roles/bigquery.dataOwner',
  'roles/storage.admin', 'roles/cloudsql.admin', 'roles/container.admin',
  'roles/aiplatform.admin', 'roles/aiplatform.user',
  'roles/datastore.owner', 'roles/firebase.admin', 'roles/firebaserules.admin',
  'roles/cloudkms.admin', 'roles/cloudkms.cryptoKeyEncrypterDecrypter',
  'roles/logging.admin', 'roles/orgpolicy.policyAdmin', 'roles/accesscontextmanager.policyAdmin',
  'roles/run.admin', 'roles/cloudfunctions.admin', 'roles/spanner.admin', 'roles/spanner.databaseAdmin',
]);
export const escalationRoles = new Set([
  'roles/iam.serviceAccountUser', 'roles/iam.serviceAccountTokenCreator',
  'roles/iam.securityAdmin', 'roles/iam.serviceAccountAdmin', 'iam.serviceAccounts.actAs',
  'iam.serviceAccounts.getAccessToken', 'roles/iam.workloadIdentityUser',
  'roles/iam.workloadIdentityPoolAdmin', 'iam.serviceAccounts.implicitDelegation',
  'roles/container.admin', 'roles/container.developer',
  'roles/resourcemanager.projectIamAdmin', 'roles/resourcemanager.folderIamAdmin', 'roles/resourcemanager.organizationAdmin',
  'roles/iam.roleAdmin', 'roles/iam.organizationRoleAdmin', 'roles/cloudbuild.builds.editor',
  'roles/run.admin', 'roles/cloudfunctions.admin', 'roles/cloudfunctions.developer', 'roles/orgpolicy.policyAdmin',
]);
export const dataRoles: Record<string, string> = {
  'roles/secretmanager.secretAccessor': 'Secret Manager secrets',
  'roles/bigquery.dataEditor': 'BigQuery datasets',
  'roles/bigquery.admin': 'BigQuery datasets',
  'roles/bigquery.dataOwner': 'BigQuery datasets',
  'roles/bigquery.dataViewer': 'BigQuery datasets',
  'roles/storage.admin': 'Cloud Storage objects',
  'roles/storage.objectViewer': 'Cloud Storage objects',
  'roles/datastore.user': 'Firestore data',
  'roles/datastore.owner': 'Firestore data',
  'roles/cloudsql.admin': 'Cloud SQL databases',
  'roles/cloudsql.client': 'Cloud SQL databases',
  'roles/spanner.databaseAdmin': 'Cloud Spanner databases',
  'roles/spanner.databaseReader': 'Cloud Spanner databases',
  'roles/spanner.databaseUser': 'Cloud Spanner databases',
  'roles/aiplatform.admin': 'Vertex AI models & endpoints',
  'roles/aiplatform.user': 'Vertex AI models & datasets',
  'roles/cloudkms.cryptoKeyEncrypterDecrypter': 'Cloud KMS cryptographic keys',
  'roles/owner': 'Project administration',
  'roles/editor': 'Project resources',
};

function identity(member: string): string {
  return `identity:${member.replace(/^serviceAccount:/, '')}`;
}

function addGrant(graph: GraphResult, file: string, line: number, member: string, role: string,
  scope: string, targetIdentity?: string, conditional = false): void {
  const publicMember = member === 'allUsers' || member === 'allAuthenticatedUsers';
  const external = publicMember || /^principal(?:Set)?:\/\//.test(member);
  const from = publicMember ? `entry:iam:${member}` : identity(member);
  const findings: string[] = [];
  const evidence = `${member} -> ${role} on ${scope}${conditional ? ' (conditional)' : ''}`;
  graph.nodes.push({ id: from, kind: external ? 'entry' : 'identity', label: member, location: { file, line } });
  if (/^(?:serviceAccount:)?(?:[^@]+-compute@developer\.gserviceaccount\.com|[^@]+@appspot\.gserviceaccount\.com|[^@]+@cloudbuild\.gserviceaccount\.com)$/.test(member) && powerfulRoles.has(role)) {
    findings.push(addFinding(graph, file, line, 'iam/default-service-account', 'high',
      'Default service account has a powerful role', `${role} is granted to a default service account; use a dedicated identity with only required permissions.`, evidence).id);
  }
  if (escalationRoles.has(role)) findings.push(addFinding(graph, file, line, 'iam/privilege-escalation',
    'high', 'Service account or IAM escalation capability',
    `${role} can participate in privilege escalation. Resource scope, conditions, and required execution permissions must be verified.`, evidence).id);
  if (publicMember) findings.push(addFinding(graph, file, line, 'gcp/public-service', 'high',
    'Public IAM grant', `${member} has ${role} on ${scope}; allAuthenticatedUsers includes identities outside the organization.`, evidence).id);
  const impersonation = targetIdentity && escalationRoles.has(role);
  const destination = impersonation ? targetIdentity : dataRoles[role] ? `data:${scope}:${dataRoles[role]}` : `resource:${scope}`;
  graph.nodes.push({ id: destination, kind: impersonation ? 'identity' : dataRoles[role] ? 'data' : 'resource',
    label: impersonation ? targetIdentity.replace(/^identity:/, '') : dataRoles[role] ? `${dataRoles[role]} in ${scope}` : scope, location: { file, line } });
  const prerequisite = role === 'roles/iam.serviceAccountUser' || role === 'iam.serviceAccounts.actAs' || role.includes('Admin');
  graph.edges.push({ id: `${file}:${line}:${from}:${destination}:${role}`, from, to: destination,
    kind: impersonation ? 'service-account-impersonation' : 'iam-grant', findingIds: findings, evidence,
    confidence: conditional || prerequisite ? 'potential' : 'confirmed' });
}

export function parseIamPolicy(source: string, file: string): GraphResult {
  const graph = emptyGraph();
  const lineIndex = createLineIndex(source);
  let searchFrom = 0;
  try {
    const policy: unknown = JSON.parse(source);
    if (!policy || typeof policy !== 'object' || Array.isArray(policy)) throw new Error('Invalid policy');
    const record = policy as Record<string, unknown>;
    if (!Array.isArray(record.bindings)) throw new Error('Missing bindings');
    if ([record.resource, record.name].some(value => typeof value === 'string' && value.length > 2048)) {
      throw new Error('IAM resource exceeds the 2048 character limit');
    }
    const resource = typeof record.resource === 'string' ? record.resource : typeof record.name === 'string' ? record.name : undefined;
    const scope = resource || `unresolved IAM resource in ${file}`;
    const target = resource?.match(/(?:^|\/)serviceAccounts\/([^/@]+@[^/@]+)$/)?.[1];
    if (!resource) graph.limitations.push(`${file}: IAM policy resource is unspecified; grants remain scoped to this file and cannot establish cross-resource escalation.`);
    for (const binding of record.bindings) {
      if (!binding || typeof binding !== 'object' || typeof binding.role !== 'string' ||
        !Array.isArray(binding.members) || !binding.members.every((member: unknown) => typeof member === 'string')) throw new Error('Invalid binding');
      const conditional = binding.condition !== undefined && binding.condition !== null;
      if (conditional && (typeof binding.condition !== 'object' || Array.isArray(binding.condition))) throw new Error('Invalid condition');
      const roleText = JSON.stringify(binding.role), offset = source.indexOf(roleText, searchFrom);
      const line = lineIndex(Math.max(0, offset));
      // Escaped spellings may not occur verbatim; never rescan a failed suffix.
      searchFrom = offset < 0 ? source.length : offset + roleText.length;
      for (const member of binding.members) addGrant(graph, file, line, member, binding.role, scope,
        target ? identity(target) : undefined, conditional);
    }
  } catch {
    addFinding(graph, file, 1, 'scan/invalid-input', 'high', 'Invalid IAM policy',
      'Expected a JSON IAM policy object containing bindings with string roles and members, and resource/name strings of at most 2048 characters.', 'Invalid IAM policy shape or JSON');
  }
  return graph;
}

interface Attribute { raw: string; offset: number; depth: number }
interface Attributes { top: Map<string, Attribute>; nested: Map<string, Attribute> }
interface Resource { type: string; name: string; body: string; attributes: Attributes; offset: number; line: number }

function quoted(value: string): string | undefined {
  if (!/^"(?:\\.|[^"\\])*"$/.test(value)) return undefined;
  try { return JSON.parse(value); } catch { return undefined; }
}

/** Consume each attribute/value once, excluding identifiers inside quoted values. */
function indexAttributes(body: string, allowSingleQuotes = false): Attributes {
  const top = new Map<string, Attribute>(), nested = new Map<string, Attribute>();
  const identifier = /[A-Za-z_][\w-]*/y;
  let cursor = 0, depth = 0;
  const skipQuote = (): void => {
    const quote = body[cursor++];
    while (cursor < body.length) {
      if (body[cursor] === '\\') cursor += 2;
      else if (body[cursor++] === quote) break;
    }
  };
  while (cursor < body.length) {
    const c = body[cursor];
    if (c === '"' || (allowSingleQuotes && c === "'")) { skipQuote(); continue; }
    if (c === '{') { depth++; cursor++; continue; }
    if (c === '}') { depth--; cursor++; continue; }
    identifier.lastIndex = cursor;
    const match = identifier.exec(body);
    if (!match) { cursor++; continue; }
    const offset = cursor, key = match[0];
    cursor = identifier.lastIndex;
    while (cursor < body.length && /\s/.test(body[cursor])) cursor++;
    if (body[cursor] !== '=') continue;
    cursor++;
    while (cursor < body.length && /\s/.test(body[cursor])) cursor++;
    const start = cursor;
    if (body[cursor] === '"' || (allowSingleQuotes && body[cursor] === "'")) skipQuote();
    else if (body[cursor] === '[') {
      let brackets = 0;
      do {
        const c = body[cursor];
        if (c === '"' || (allowSingleQuotes && c === "'")) { skipQuote(); continue; }
        if (c === '[') brackets++;
        else if (c === ']') brackets--;
        cursor++;
      } while (cursor < body.length && brackets > 0);
    } else {
      while (cursor < body.length && !/[\s{}]/.test(body[cursor])) cursor++;
    }
    if (cursor === start) continue;
    const attribute = { raw: body.slice(start, cursor), offset, depth };
    if (!nested.has(key)) nested.set(key, attribute);
    if (depth === 0 && !top.has(key)) top.set(key, attribute);
  }
  return { top, nested };
}

function attr(attributes: Attributes, key: string, nested = false): Attribute | undefined {
  return (nested ? attributes.nested : attributes.top).get(key);
}

function resolveLocalText(raw: string, locals?: ReadonlyMap<string, string>): string {
  if (!locals || locals.size === 0) return raw;
  const direct = raw.match(/^local\.([A-Za-z_][\w-]*)$/);
  if (direct) return locals.get(direct[1]) ?? raw;
  let current = raw;
  for (let pass = 0; pass < 4 && current.includes('local.'); pass++) {
    const next = current.replace(/\$\{local\.([A-Za-z_][\w-]*)\}/g, (match, name: string) => locals.get(name) ?? match);
    if (next === current) break;
    current = next;
  }
  return current;
}

function value(attributes: Attributes, key: string, nested = false, locals?: ReadonlyMap<string, string>): string | undefined {
  const raw = attr(attributes, key, nested)?.raw;
  if (raw === undefined) return undefined;
  const unquoted = quoted(raw) ?? raw;
  return resolveLocalText(unquoted, locals);
}

/** Extract disjoint brace blocks matching `blockName { ... }` outside quoted strings. */
function extractNamedBlocks(text: string, blockName: string): Array<{ start: number; body: string }> {
  if (!text.includes(blockName) || !text.includes('{')) return [];
  const blocks: Array<{ start: number; body: string }> = [];
  const bracePairs = buildBraceMap(text, false);
  const re = new RegExp(`\\b${blockName}\\s*\\{`, 'y');
  let cursor = 0;
  while (cursor < text.length) {
    if (text[cursor] === '"') {
      cursor++;
      while (cursor < text.length) {
        if (text[cursor] === '\\') cursor += 2;
        else if (text[cursor++] === '"') break;
      }
      continue;
    }
    re.lastIndex = cursor;
    const match = re.exec(text);
    if (match) {
      const open = re.lastIndex - 1;
      const close = bracePairs.get(open) ?? -1;
      if (close > open) {
        blocks.push({ start: cursor, body: text.slice(open + 1, close) });
        cursor = close + 1;
        continue;
      }
    }
    cursor++;
  }
  return blocks;
}

function referenceId(expression: string, module: string): string | undefined {
  const match = expression.match(/^(?:\$\{)?(google_[a-z0-9_]+\.[A-Za-z0-9_-]+)\.(?:name|id|email)(?:\})?$/);
  return match ? `tf:${module}:${match[1]}` : undefined;
}

export function serviceIdentity(expression: string, module: string, accounts: Map<string, string>, locals?: ReadonlyMap<string, string>): string | undefined {
  const resolved = resolveLocalText(expression, locals);
  const member = resolved.replace(/^serviceAccount:/, '');
  if (/^(?:[\w.+-]+|\$\{var\.[A-Za-z0-9_-]+\}(?:-compute)?)@[\w.-]+\.gserviceaccount\.com$/.test(member)) return identity(member);
  const account = member.match(/(?:^|\/)serviceAccounts\/([^/@]+@[^/@]+)$/)?.[1];
  if (account) return identity(account);
  const ref = referenceId(member, module);
  return ref ? accounts.get(ref) ?? `identity:${ref}` : undefined;
}

export interface PreparedTerraformUnit {
  source: string;
  text: string;
  hasHeredoc: boolean;
  lineIndex: (offset: number) => number;
  blocks: Array<{ offset: number; open: number; close: number; type: string | undefined; name: string | undefined }>;
}

/**
 * Strips HCL comments/heredocs, indexes line offsets, and scans top-level Terraform blocks
 * in a single pass so locals extraction, resource indexing, and IAM parsing share zero redundant work.
 */
export function prepareTerraformUnit(source: string): PreparedTerraformUnit {
  const { text, hasHeredoc } = stripHclCommentsAndHeredocs(source);
  const lineIndex = createLineIndex(text);
  const blocks = Array.from(scanTerraformBlocks(text)).map((b) => ({
    offset: b.offset,
    open: b.open,
    close: b.close,
    type: b.type,
    name: b.name,
  }));
  return { source, text, hasHeredoc, lineIndex, blocks };
}

export function extractTerraformLocals(sourceOrUnit: string | PreparedTerraformUnit): Map<string, string> {
  const locals = new Map<string, string>();
  const text = typeof sourceOrUnit === 'string'
    ? stripHclCommentsAndHeredocs(sourceOrUnit).text
    : sourceOrUnit.text;
  const blocks = typeof sourceOrUnit === 'string' ? scanTerraformBlocks(text) : sourceOrUnit.blocks;
  for (const { open, close, type } of blocks) {
    if (close < 0 || type) continue;
    const prefix = text.slice(Math.max(0, open - 32), open);
    if (!/(?:^|[\s}])locals\s*$/.test(prefix)) continue;
    const body = text.slice(open + 1, close);
    const attrs = indexAttributes(body);
    for (const [k, v] of attrs.top) {
      const val = quoted(v.raw) ?? v.raw;
      if (!locals.has(k)) locals.set(k, val);
    }
  }
  return resolveTerraformLocals(locals);
}

export function resolveTerraformLocals(rawLocals: ReadonlyMap<string, string>): Map<string, string> {
  const resolved = new Map(rawLocals);
  for (let pass = 0; pass < 4; pass++) {
    let changed = false;
    for (const [k, v] of resolved) {
      const next = resolveLocalText(v, resolved);
      if (next !== v) {
        resolved.set(k, next);
        changed = true;
      }
    }
    if (!changed) break;
  }
  return resolved;
}

/** Mask comments/heredocs first. Skip every top-level block, including non-resources,
 * so all emitted bodies are disjoint and nested declarations cannot be borrowed. */
export function* scanTerraformBlocks(text: string): Generator<{
  offset: number; open: number; close: number; type?: string; name?: string;
}> {
  const bracePairs = buildBraceMap(text, false);
  const identifier = /[A-Za-z_][\w-]*/y;
  const resource = /resource\s+"([^"\\]+)"\s+"([^"\\]+)"\s*\{/y;
  for (let cursor = 0; cursor < text.length;) {
    if (text[cursor] === '"') {
      cursor++;
      while (cursor < text.length) {
        if (text[cursor] === '\\') cursor += 2;
        else if (text[cursor++] === '"') break;
      }
      continue;
    }
    const offset = cursor;
    identifier.lastIndex = cursor;
    const token = identifier.exec(text);
    resource.lastIndex = cursor;
    const header = token?.[0] === 'resource' ? resource.exec(text) : null;
    const open = header ? resource.lastIndex - 1 : text[cursor] === '{' ? cursor : -1;
    if (open >= 0) {
      const close = bracePairs.get(open) ?? -1;
      yield { offset, open, close, type: header?.[1], name: header?.[2] };
      if (close < 0) return;
      cursor = close + 1;
    } else cursor = token ? identifier.lastIndex : cursor + 1;
  }
}

export function parseTerraform(
  source: string,
  file: string,
  moduleLocals?: ReadonlyMap<string, string>,
  preparedUnit?: PreparedTerraformUnit,
): GraphResult {
  const unit = preparedUnit ?? prepareTerraformUnit(source);
  const graph = emptyGraph();
  const module = dirname(file);
  const { text, hasHeredoc, lineIndex, blocks } = unit;
  const fileLocals = extractTerraformLocals(unit);
  const locals = moduleLocals ? resolveTerraformLocals(new Map([...moduleLocals, ...fileLocals])) : fileLocals;
  const resources: Resource[] = [];
  for (const { offset, open, close, type, name } of blocks) {
    if (close < 0) {
      addFinding(graph, file, lineIndex(open), 'scan/invalid-input', 'high',
        'Unbalanced Terraform block', 'The input could not be completely parsed.', 'Unclosed Terraform block');
      break;
    } else if (type && name) {
      const body = text.slice(open + 1, close);
      resources.push({ type, name, body, attributes: indexAttributes(body),
        offset: open + 1, line: lineIndex(offset) });
    }
  }
  if (hasHeredoc) graph.limitations.push(`${file}: Terraform heredocs are not evaluated; resources using them require manual review.`);
  const accounts = new Map<string, string>();
  for (const resource of resources.filter(item => item.type === 'google_service_account')) {
    const account = value(resource.attributes, 'account_id', false, locals), project = value(resource.attributes, 'project', false, locals);
    const ref = `tf:${module}:${resource.type}.${resource.name}`;
    const email = account && project && /^[a-z0-9-]+$/.test(account) && /^[a-z0-9-]+$/.test(project)
      ? identity(`${account}@${project}.iam.gserviceaccount.com`) : `identity:${ref}`;
    accounts.set(ref, email);
    graph.nodes.push({ id: email, kind: 'identity', label: email.replace(/^identity:/, ''), location: { file, line: resource.line } });
    // Retain symbolic aliases so references in other files in this module can join exactly.
    if (email !== `identity:${ref}`) {
      graph.nodes.push({ id: `identity:${ref}`, kind: 'identity', label: `${resource.type}.${resource.name}` });
      for (const [from, to] of [[`identity:${ref}`, email], [email, `identity:${ref}`]]) graph.edges.push({
        id: `${from}->${to}`, from, to, kind: 'declared-identity-alias', findingIds: [], evidence: 'Explicit Terraform account_id and project', confidence: 'confirmed' });
    }
  }
  const privilegedTargets = new Set<string>();
  const projectPrivilegedTargets = new Set<string>();
  let hasPinnedGithubWifProvider = false;
  let hasUnpinnedGithubWifProvider = false;
  for (const resource of resources) {
    if (resource.type === 'google_iam_workload_identity_pool_provider') {
      const issuer = value(resource.attributes, 'issuer_uri', true, locals), condition = value(resource.attributes, 'attribute_condition', false, locals);
      if (issuer === 'https://token.actions.githubusercontent.com') {
        const pinned = !!condition && !/\|\|/.test(condition) && /\b(?:attribute|assertion)\.repository\s*==\s*(['"])[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\1/.test(condition);
        if (pinned) hasPinnedGithubWifProvider = true;
        else hasUnpinnedGithubWifProvider = true;
      }
    } else if (/_iam_(?:member|binding)$/.test(resource.type)) {
      const roleVal = value(resource.attributes, 'role', false, locals);
      if (roleVal && (powerfulRoles.has(roleVal) || (escalationRoles.has(roleVal) && roleVal !== 'roles/iam.workloadIdentityUser'))) {
        const memberVal = value(resource.attributes, 'member', false, locals);
        if (memberVal) {
          const p = serviceIdentity(memberVal, module, accounts, locals);
          if (p) {
            privilegedTargets.add(p);
            if (resource.type.startsWith('google_project_iam_')) {
              projectPrivilegedTargets.add(p);
            }
          }
        }
      }
    }
  }
  for (const resource of resources) {
    const { type, body, attributes, line } = resource;
    const id = `tf:${module}:${type}.${resource.name}`;
    if (/^google_(?:cloud_run(?:_v2)?_service|cloudfunctions2?_function)$/.test(type)) {
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } });
      const account = value(attributes, 'service_account', true, locals) ?? value(attributes, 'service_account_name', true, locals) ?? value(attributes, 'service_account_email', true, locals);
      const principal = account ? serviceIdentity(account, module, accounts, locals) : undefined;
      if (principal) {
        graph.nodes.push({ id: principal, kind: 'identity', label: principal.replace(/^identity:/, '') });
        graph.edges.push({ id: `${id}:runtime`, from: id, to: principal, kind: 'potential-runtime-identity-access', findingIds: [],
          evidence: 'Service declares this runtime identity; exploitation or application behavior is required to access its credentials.', confidence: 'potential' });
      } else graph.limitations.push(`${file}:${line}: Runtime service account is absent or unresolved; no default identity was inferred.`);
      const ingressAttribute = attr(attributes, 'ingress', true) ?? attr(attributes, 'ingress_settings', true);
      const ingress = ingressAttribute ? quoted(ingressAttribute.raw) ?? ingressAttribute.raw : undefined;
      if (ingress === 'INGRESS_TRAFFIC_ALL' || ingress === 'ALLOW_ALL') addFinding(graph, file,
        lineIndex(resource.offset + ingressAttribute!.offset), 'gcp/public-ingress', 'medium',
        'Service permits external ingress', 'External ingress is enabled. Authentication policy must be checked separately; this does not prove public access.', `ingress = ${ingress}`);
      const maxInstancesAttr = attr(attributes, 'max_instance_count', true) ?? attr(attributes, 'max_instances', true);
      const maxInstancesVal = maxInstancesAttr ? Number(quoted(maxInstancesAttr.raw) ?? maxInstancesAttr.raw) : undefined;
      const hasScalingBlock = /\bscaling\s*\{/.test(body);
      if ((maxInstancesVal !== undefined && (!Number.isFinite(maxInstancesVal) || maxInstancesVal <= 0)) || (hasScalingBlock && maxInstancesAttr === undefined)) {
        const scaleLine = maxInstancesAttr ? lineIndex(resource.offset + maxInstancesAttr.offset) : line;
        addFinding(graph, file, scaleLine, 'finops/unbounded-serverless-scaling', 'medium',
          'Serverless workload lacks a bounded max_instance_count guardrail',
          'Unbounded or zero max_instance_count on Cloud Run or Cloud Functions exposes the project to Denial-of-Wallet cost spikes and downstream connection exhaustion; set an explicit upper bound.',
          maxInstancesAttr ? `max_instance_count = ${maxInstancesAttr.raw}` : 'scaling block omits max_instance_count');
      }
      for (const envBlock of extractNamedBlocks(body, 'env')) {
        const envAttrs = indexAttributes(envBlock.body);
        const envName = value(envAttrs, 'name', false, locals);
        const envVal = value(envAttrs, 'value', false, locals);
        const hasSecretRef = /\bsecret_key_ref\s*\{/.test(envBlock.body) || /\bvalue_source\s*\{/.test(envBlock.body);
        if (
          !hasSecretRef &&
          envName &&
          /(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|DB_PASS|JWT_SECRET|SIGNING_KEY)/i.test(envName) &&
          envVal !== undefined &&
          envVal.trim() !== '' &&
          !/^(?:var|local)\./.test(attr(envAttrs, 'value', false)?.raw ?? '')
        ) {
          addFinding(
            graph,
            file,
            lineIndex(resource.offset + envBlock.start),
            'run/plaintext-secret-env',
            'high',
            'Serverless workload embeds a plaintext secret in an environment variable',
            `Environment variable "${envName}" provides a literal secret value instead of referencing Secret Manager via value_source { secret_key_ref { ... } }.`,
            `env name = "${envName}"`,
          );
        }
      }
    }
    if (type === 'google_notebooks_instance' || type === 'google_workbench_instance') {
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } });
      const account = value(attributes, 'service_account', true, locals)
        ?? (/\bservice_accounts\s*\{/.test(body) ? value(attributes, 'email', true, locals) : undefined);
      const principal = account ? serviceIdentity(account, module, accounts, locals) : undefined;
      if (principal) {
        graph.nodes.push({ id: principal, kind: 'identity', label: principal.replace(/^identity:/, '') });
        graph.edges.push({ id: `${id}:runtime`, from: id, to: principal, kind: 'potential-runtime-identity-access', findingIds: [],
          evidence: 'Vertex AI Workbench declares this service account; notebook compromise or interactive execution can access its credentials.', confidence: 'potential' });
      }
      const noPublicIp = attr(attributes, 'no_public_ip', true)?.raw === 'true' || attr(attributes, 'disable_public_ip', true)?.raw === 'true';
      if (!noPublicIp) {
        addFinding(graph, file, line, 'vertex/public-workbench-exposure', 'high',
          'Vertex AI Workbench or Notebook instance allows public IP connectivity',
          'Interactive AI notebook instances without disable_public_ip = true (or no_public_ip = true) expose execution environments and attached service-account credentials to external network reachability; disable public IP and use private VPC access.',
          'disable_public_ip is not true');
      }
    }
    if (type === 'google_bigquery_dataset' || type === 'google_bigquery_dataset_access' || type === 'google_bigquery_dataset_iam_member' || type === 'google_bigquery_dataset_iam_binding') {
      const datasetId = value(attributes, 'dataset_id', true) ?? resource.name;
      const dataId = `data:${id}:BigQuery dataset ${datasetId}`;
      const specialAttr = attr(attributes, 'special_group', true);
      const specialGroup = specialAttr ? quoted(specialAttr.raw) ?? specialAttr.raw : undefined;
      if (specialGroup === 'allUsers' || specialGroup === 'allAuthenticatedUsers') {
        const sgLine = lineIndex(resource.offset + specialAttr!.offset);
        const sev = specialGroup === 'allUsers' ? 'blocker' : 'high';
        const finding = addFinding(graph, file, sgLine, 'bigquery/public-dataset-exposure', sev,
          'BigQuery dataset grants public access via special_group',
          `${specialGroup} is granted access to BigQuery dataset ${datasetId}; restrict dataset access to authorized organizational principals.`,
          `special_group = "${specialGroup}"`);
        const entry = `entry:bigquery:${specialGroup}`;
        graph.nodes.push({ id: entry, kind: 'entry', label: specialGroup, location: { file, line: sgLine } },
          { id: dataId, kind: 'data', label: `BigQuery dataset ${datasetId} in ${type}.${resource.name}`, location: { file, line } });
        graph.edges.push({ id: `${file}:${sgLine}:${entry}:${dataId}`, from: entry, to: dataId,
          kind: 'public-bigquery-dataset', findingIds: [finding.id], evidence: finding.evidence, confidence: 'confirmed' });
      }
    }
    if (type === 'google_container_cluster' || type === 'google_container_node_pool') {
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } });
      const account = value(attributes, 'service_account', true);
      const principal = account && account !== 'default' ? serviceIdentity(account, module, accounts) : undefined;
      if (principal) {
        graph.nodes.push({ id: principal, kind: 'identity', label: principal.replace(/^identity:/, '') });
        graph.edges.push({ id: `${id}:runtime`, from: id, to: principal, kind: 'potential-runtime-identity-access', findingIds: [],
          evidence: 'GKE node pool declares this node service account; pod compromise or metadata access is required to use its credentials.', confidence: 'potential' });
      }
      const scopesRaw = attr(attributes, 'oauth_scopes', true)?.raw ?? '';
      const broadScopes = /cloud-platform/.test(scopesRaw);
      const workloadPool = value(attributes, 'workload_pool', true);
      const missingWi = type === 'google_container_cluster' && !workloadPool && (broadScopes || account === 'default' || /\bnode_config\s*\{/.test(body));
      if (account === 'default' || (!principal && broadScopes) || missingWi) {
        const evidence = account === 'default' ? 'service_account = "default"'
          : broadScopes ? 'oauth_scopes includes cloud-platform without dedicated service_account'
          : 'Missing workload_identity_config.workload_pool';
        addFinding(graph, file, line, 'gke/node-identity-exposure', 'high',
          'GKE nodes use default service account or broad OAuth scopes without Workload Identity',
          'GKE node pools using the default Compute Engine service account or cloud-platform OAuth scope without Workload Identity expose node credentials to workloads; bind pods via Workload Identity and a dedicated least-privilege node service account.',
          evidence);
      }
      if (type === 'google_container_cluster' && /\bbinary_authorization\s*\{[\s\S]*?\bevaluation_mode\s*=\s*"DISABLED"/.test(body)) {
        const binAuthMatch = /\bevaluation_mode\s*=\s*"DISABLED"/.exec(body);
        const binLine = binAuthMatch ? lineIndex(resource.offset + binAuthMatch.index) : line;
        addFinding(graph, file, binLine, 'supplychain/binary-authorization-disabled', 'high',
          'GKE cluster explicitly disables Binary Authorization container attestation',
          'Binary Authorization evaluation_mode = "DISABLED" permits arbitrary unsigned or unattested container images to execute on GKE; set PROJECT_SINGLETON_POLICY_ENFORCE with attested images.',
          'evaluation_mode = "DISABLED"');
      }
    }
    if (type === 'google_sql_database_instance') {
      const dataId = `data:${id}:Cloud SQL database`;
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } },
        { id: dataId, kind: 'data', label: `Cloud SQL database in ${type}.${resource.name}`, location: { file, line } });
      const publicNetMatch = /\bauthorized_networks\s*\{[\s\S]*?\bvalue\s*=\s*"0\.0\.0\.0\/0"/.exec(body);
      if (publicNetMatch) {
        const cidrOffset = body.indexOf('"0.0.0.0/0"', publicNetMatch.index);
        const cidrLine = lineIndex(resource.offset + (cidrOffset >= 0 ? cidrOffset : publicNetMatch.index));
        const finding = addFinding(graph, file, cidrLine, 'sql/public-authorized-network', 'blocker',
          'Cloud SQL instance allows connections from 0.0.0.0/0',
          'authorized_networks includes 0.0.0.0/0, exposing the database endpoint to all IPv4 addresses; use Cloud SQL Auth Proxy or private IP connectivity.',
          'value = "0.0.0.0/0"');
        const entry = 'entry:sql:0.0.0.0/0';
        graph.nodes.push({ id: entry, kind: 'entry', label: '0.0.0.0/0', location: { file, line: cidrLine } });
        graph.edges.push({ id: `${file}:${cidrLine}:${entry}:${dataId}`, from: entry, to: dataId,
          kind: 'public-sql-network', findingIds: [finding.id], evidence: finding.evidence, confidence: 'confirmed' });
      }
      const ipv4Attr = attr(attributes, 'ipv4_enabled', true);
      const requireSsl = attr(attributes, 'require_ssl', true)?.raw === 'true';
      const sslModeAttr = attr(attributes, 'ssl_mode', true);
      const sslMode = sslModeAttr ? quoted(sslModeAttr.raw) ?? sslModeAttr.raw : undefined;
      if (sslMode === 'ALLOW_UNENCRYPTED_AND_ENCRYPTED') {
        addFinding(graph, file, lineIndex(resource.offset + sslModeAttr!.offset), 'sql/unencrypted-public-ip', 'high',
          'Cloud SQL instance permits unencrypted connections (SSL_NOT_ENFORCED)',
          'ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED" permits plaintext database sessions; enforce TRUSTED_CLIENT_CERTIFICATE_REQUIRED or ENCRYPTED_ONLY with cloudsql.iam_authentication = "on".',
          `ssl_mode = "${sslMode}"`);
      } else if (ipv4Attr && ipv4Attr.raw === 'true') {
        if (!requireSsl && sslMode !== 'ENCRYPTED_ONLY' && sslMode !== 'TRUSTED_CLIENT_CERTIFICATE_REQUIRED') {
          addFinding(graph, file, lineIndex(resource.offset + ipv4Attr.offset), 'sql/unencrypted-public-ip', 'high',
            'Cloud SQL instance enables public IPv4 without enforced TLS',
            'Public IPv4 connectivity is enabled without require_ssl = true or an encrypted ssl_mode; enforce TLS and prefer private IP.',
            'ipv4_enabled = true');
        }
      }
      const deletionProtection = attr(attributes, 'deletion_protection', true);
      const backupEnabled = /\bbackup_configuration\s*\{[\s\S]*?\benabled\s*=\s*true\b/.test(body);
      if (deletionProtection?.raw === 'false' || (!backupEnabled && deletionProtection?.raw !== 'true')) {
        const dpLine = deletionProtection ? lineIndex(resource.offset + deletionProtection.offset) : line;
        addFinding(graph, file, dpLine, 'sql/missing-resilience-guardrails', 'medium',
          'Cloud SQL instance lacks deletion_protection or automated backups',
          'Cloud SQL instances without deletion_protection = true and backup_configuration { enabled = true } risk accidental destructive deletion or unrecoverable data loss.',
          deletionProtection?.raw === 'false' ? 'deletion_protection = false' : 'Missing deletion_protection = true or backup_configuration');
      }
      const availAttr = attr(attributes, 'availability_type', true);
      const availVal = availAttr ? quoted(availAttr.raw) ?? availAttr.raw : undefined;
      if (availVal === 'ZONAL') {
        addFinding(graph, file, lineIndex(resource.offset + availAttr!.offset), 'sre/single-zone-database', 'medium',
          'Cloud SQL instance uses single-zone (ZONAL) availability without regional HA failover',
          'Single-zone database instances represent a single point of failure during zone outages or disasters; configure availability_type = "REGIONAL" for mission-critical or municipal BCP workloads.',
          'availability_type = "ZONAL"');
      }
      const sqlRegionAttr = attr(attributes, 'region', true);
      const sqlRegionVal = sqlRegionAttr ? resolveLocalText(quoted(sqlRegionAttr.raw) ?? sqlRegionAttr.raw, locals) : undefined;
      if (sqlRegionVal && /^(?:US|EU|ASIA|us-[a-z0-9-]+|europe-[a-z0-9-]+)$/i.test(sqlRegionVal)) {
        addFinding(graph, file, lineIndex(resource.offset + sqlRegionAttr!.offset), 'gov/data-residency-violation', 'medium',
          'Data resource is placed in a multi-region or foreign jurisdiction outside domestic boundaries',
          `Region "${sqlRegionVal}" places database storage outside domestic sovereign regions (e.g., asia-northeast1 / asia-northeast2 for Japan Government Cloud & municipal standards); pin data residency to approved domestic regions.`,
          `region = "${sqlRegionVal}"`);
      }
    }
    if (type === 'google_storage_bucket') {
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } });
      if (!/\blifecycle_rule\s*\{/.test(body)) {
        addFinding(graph, file, line, 'finops/storage-missing-lifecycle', 'medium',
          'Cloud Storage bucket lacks a lifecycle_rule for automated cost & retention management',
          'Buckets without lifecycle_rule blocks accumulate stale objects indefinitely, increasing monthly storage spend and data-retention exposure; configure age/archive/delete lifecycle rules.',
          'Missing lifecycle_rule block');
      }
      const kmsKey = value(attributes, 'default_kms_key_name', true, locals) ?? value(attributes, 'kms_key_name', true, locals);
      if (!kmsKey) {
        addFinding(graph, file, line, 'data/missing-cmek-encryption', 'medium',
          'Cloud Storage bucket omits customer-managed encryption key (CMEK) configuration',
          'Regulated enterprise, financial, and municipal workloads require customer-managed Cloud KMS keys (encryption { default_kms_key_name = ... }) for cryptographic data sovereignty and key-revocation control.',
          'Missing default_kms_key_name');
      }
      const bucketLocAttr = attr(attributes, 'location', true);
      const bucketLocVal = bucketLocAttr ? resolveLocalText(quoted(bucketLocAttr.raw) ?? bucketLocAttr.raw, locals) : undefined;
      if (bucketLocVal && /^(?:US|EU|ASIA|us-[a-z0-9-]+|europe-[a-z0-9-]+)$/i.test(bucketLocVal)) {
        addFinding(graph, file, lineIndex(resource.offset + bucketLocAttr!.offset), 'gov/data-residency-violation', 'medium',
          'Data resource is placed in a multi-region or foreign jurisdiction outside domestic boundaries',
          `Location "${bucketLocVal}" places object storage outside domestic sovereign regions (e.g., asia-northeast1 / asia-northeast2 for Japan Government Cloud & municipal standards); pin data residency to approved domestic regions.`,
          `location = "${bucketLocVal}"`);
      }
      const ublaAttr = attr(attributes, 'uniform_bucket_level_access', true);
      const papAttr = attr(attributes, 'public_access_prevention', true);
      const papVal = papAttr ? quoted(papAttr.raw) ?? papAttr.raw : undefined;
      if (ublaAttr?.raw === 'false' || papVal === 'inherited') {
        const hitAttr = ublaAttr?.raw === 'false' ? ublaAttr : papAttr!;
        addFinding(graph, file, lineIndex(resource.offset + hitAttr.offset), 'storage/public-access-guardrail-disabled', 'high',
          'Cloud Storage bucket weakens Uniform Bucket-Level Access or Public Access Prevention',
          'Setting uniform_bucket_level_access = false re-enables legacy object ACLs, and public_access_prevention = "inherited" weakens bucket-level exposure protection; enforce uniform_bucket_level_access = true and public_access_prevention = "enforced".',
          ublaAttr?.raw === 'false' ? 'uniform_bucket_level_access = false' : 'public_access_prevention = "inherited"');
      }
    }
    if (type === 'google_service_account_key') {
      const saExpr = value(attributes, 'service_account_id', true, locals);
      const targetPrincipal = saExpr ? serviceIdentity(saExpr, module, accounts, locals) : undefined;
      const finding = addFinding(graph, file, line, 'iam/static-service-account-key', 'high',
        'Exported static service account key persisted in Terraform state',
        'google_service_account_key creates long-lived private key material persisted in Terraform state; migrate to keyless Workload Identity Federation or attached short-lived identities and enforce iam.disableServiceAccountKeyCreation.',
        saExpr ? `service_account_id = ${saExpr}` : 'google_service_account_key');
      const entry = `entry:iam:sa-key:${id}`;
      const targetNodeId = targetPrincipal ?? id;
      graph.nodes.push(
        { id: entry, kind: 'entry', label: 'Exported static service account key', location: { file, line } },
        targetPrincipal
          ? { id: targetNodeId, kind: 'identity', label: targetPrincipal.replace(/^identity:/, ''), location: { file, line } }
          : { id: targetNodeId, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } },
      );
      graph.edges.push({
        id: `${file}:${line}:${entry}:${targetNodeId}`,
        from: entry,
        to: targetNodeId,
        kind: 'exported-service-account-key',
        findingIds: [finding.id],
        evidence: finding.evidence,
        confidence: 'potential',
      });
    }
    if (type === 'google_project_organization_policy' || type === 'google_folder_organization_policy' ||
        type === 'google_organization_policy' || type === 'google_org_policy_policy') {
      const constraintVal = value(attributes, 'constraint', true, locals) ?? value(attributes, 'name', true, locals) ?? '';
      const enforceMatch = /\benforced?\s*=\s*(?:false|"FALSE")\b/.exec(body);
      if (/(?:iam\.disableServiceAccountKeyCreation|iam\.disableServiceAccountKeyUpload|storage\.uniformBucketLevelAccess|storage\.publicAccessPrevention|sql\.restrictPublicIp|compute\.skipDefaultNetworkCreation)/.test(constraintVal) && enforceMatch) {
        const hitLine = lineIndex(resource.offset + enforceMatch.index);
        addFinding(graph, file, hitLine, 'orgpolicy/guardrail-disabled', 'high',
          'Critical Google Cloud Organization Policy security guardrail is disabled',
          `Organization Policy constraint "${constraintVal}" is explicitly disabled in Terraform; enable enforcement across the resource hierarchy to prevent key creation, public buckets, public SQL IPs, or default VPC drift.`,
          enforceMatch[0]);
      }
    }
    if (type === 'google_vertex_ai_endpoint' || type === 'google_vertex_ai_index_endpoint' ||
        type === 'google_vertex_ai_dataset' || type === 'google_vertex_ai_index' || type === 'google_vertex_ai_featurestore') {
      const displayName = value(attributes, 'display_name', true, locals) ?? resource.name;
      if (type === 'google_vertex_ai_endpoint' || type === 'google_vertex_ai_index_endpoint') {
        const pubAttr = attr(attributes, 'public_endpoint_enabled', true);
        if (pubAttr?.raw === 'true') {
          const pubLine = lineIndex(resource.offset + pubAttr.offset);
          const finding = addFinding(graph, file, pubLine, 'vertex/public-ai-endpoint', 'high',
            'Vertex AI Endpoint or Vector Search Index Endpoint exposes a public internet endpoint',
            'public_endpoint_enabled = true exposes Vertex AI inference/vector search endpoints outside the private VPC perimeter; disable public endpoints and connect exclusively over Private Service Connect inside VPC Service Controls.',
            'public_endpoint_enabled = true');
          const dataId = `data:${id}:Vertex AI endpoint ${displayName}`;
          const entry = 'entry:vertex:public';
          graph.nodes.push(
            { id: entry, kind: 'entry', label: 'Public internet (0.0.0.0/0)', location: { file, line: pubLine } },
            { id: dataId, kind: 'data', label: `Vertex AI endpoint ${displayName} in ${type}.${resource.name}`, location: { file, line } },
          );
          graph.edges.push({
            id: `${file}:${pubLine}:${entry}:${dataId}`,
            from: entry,
            to: dataId,
            kind: 'public-vertex-endpoint',
            findingIds: [finding.id],
            evidence: finding.evidence,
            confidence: 'confirmed',
          });
        }
      }
      if (type !== 'google_vertex_ai_index_endpoint' && !value(attributes, 'kms_key_name', true, locals)) {
        addFinding(graph, file, line, 'data/missing-cmek-encryption', 'medium',
          'Vertex AI data/model resource omits customer-managed encryption key (CMEK) configuration',
          'AI training datasets, feature stores, vector indexes, and model endpoints should enforce Cloud KMS CMEK encryption (encryption_spec { kms_key_name = ... }) for data sovereignty and instant crypto-shredding.',
          'Missing encryption_spec.kms_key_name');
      }
    }
    if (type === 'google_model_armor_template') {
      const disabledMatch = /\bfilter_enforcement\s*=\s*"DISABLED"/i.exec(body);
      const missingPiJailbreak = /\bfilter_config\s*\{/.test(body) && !/\bpi_and_jailbreak_filter_settings\s*\{/.test(body);
      if (disabledMatch || missingPiJailbreak) {
        const hitLine = disabledMatch ? lineIndex(resource.offset + disabledMatch.index) : line;
        addFinding(graph, file, hitLine, 'vertex/model-armor-disabled', 'high',
          'Google Cloud Model Armor template disables safety filtering or omits prompt-injection screening',
          'Model Armor screening filters prevent prompt injection, jailbreaks, malicious URIs, and sensitive data exfiltration across Gemini/Vertex AI workloads; set filter_enforcement = "ENABLED" with pi_and_jailbreak_filter_settings.',
          disabledMatch ? disabledMatch[0] : 'Missing pi_and_jailbreak_filter_settings');
      }
    }
    if (type === 'google_access_context_manager_service_perimeter') {
      const wildcardIngress = /\bidentity_type\s*=\s*"ANY_IDENTITY"/.test(body) && /\baccess_level\s*=\s*"\*"/.test(body);
      const emptyRestricted = /\brestricted_services\s*=\s*\[\s*\]/.exec(body);
      if (wildcardIngress || emptyRestricted) {
        const hitLine = emptyRestricted ? lineIndex(resource.offset + emptyRestricted.index) : line;
        addFinding(graph, file, hitLine, 'vpcsc/permissive-perimeter', 'high',
          'VPC Service Controls perimeter has empty restricted_services or wildcard ingress bypass',
          'A VPC-SC service perimeter with restricted_services = [] or identity_type = "ANY_IDENTITY" with access_level = "*" fails to block cross-project data exfiltration; explicitly restrict Vertex AI, Storage, BigQuery, and Secret Manager APIs.',
          emptyRestricted ? 'restricted_services = []' : 'identity_type = "ANY_IDENTITY" with access_level = "*"');
      }
    }
    if (type === 'google_binary_authorization_policy') {
      const alwaysAllow = /\bevaluation_mode\s*=\s*"ALWAYS_ALLOW"/.exec(body);
      if (alwaysAllow) {
        addFinding(graph, file, lineIndex(resource.offset + alwaysAllow.index), 'supplychain/binary-authorization-disabled', 'high',
          'Binary Authorization policy uses ALWAYS_ALLOW without cryptographic image attestation',
          'Setting evaluation_mode = "ALWAYS_ALLOW" bypasses container image signature verification on GKE and Cloud Run; require cryptographic CI/CD attestations (REQUIRE_ATTESTATION).',
          'evaluation_mode = "ALWAYS_ALLOW"');
      }
    }
    if (type === 'google_compute_firewall') {
      const disabled = attr(attributes, 'disabled', false)?.raw === 'true';
      const direction = (value(attributes, 'direction', false, locals) ?? 'INGRESS').toUpperCase();
      const sourceRangesRaw = attr(attributes, 'source_ranges', false)?.raw ?? '';
      const resolvedRanges = resolveLocalText(sourceRangesRaw, locals);
      const hasAnyPublicRange = /"0\.0\.0\.0\/0"|"::\/0"/.test(resolvedRanges);
      if (!disabled && direction === 'INGRESS' && hasAnyPublicRange) {
        const allowBlocks = extractNamedBlocks(body, 'allow');
        const criticalPortsRe = /^(?:22|3389|3306|5432|1433|6379|27017|9200|0-65535|1-65535)$/;
        let exposedSpec: string | undefined;
        for (const allowBlock of allowBlocks) {
          const allowAttrs = indexAttributes(allowBlock.body);
          const protocol = (value(allowAttrs, 'protocol', false, locals) ?? '').toLowerCase();
          if (protocol === 'all' || protocol === '-1') {
            exposedSpec = `protocol = "${protocol}"`;
            break;
          }
          const portsRaw = attr(allowAttrs, 'ports', false)?.raw ?? '';
          const portTokens = [...portsRaw.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
          const matchedPort = portTokens.find((p) => {
            if (criticalPortsRe.test(p)) return true;
            const range = p.match(/^(\d+)-(\d+)$/);
            if (!range) return false;
            const lo = Number(range[1]);
            const hi = Number(range[2]);
            return [22, 3389, 3306, 5432, 1433, 6379, 27017, 9200].some((cp) => cp >= lo && cp <= hi);
          });
          if (matchedPort) {
            exposedSpec = `protocol = "${protocol}", ports = ["${matchedPort}"]`;
            break;
          }
        }
        if (exposedSpec) {
          const srAttr = attr(attributes, 'source_ranges', false);
          const srLine = srAttr ? lineIndex(resource.offset + srAttr.offset) : line;
          const netName = value(attributes, 'network', false, locals) ?? resource.name;
          const finding = addFinding(
            graph,
            file,
            srLine,
            'compute/open-firewall-ingress',
            'blocker',
            'VPC firewall rule exposes management/database ports or all protocols to 0.0.0.0/0 or ::/0',
            `Firewall rule "${resource.name}" exposes ${exposedSpec} from ${resolvedRanges.includes('0.0.0.0/0') ? '0.0.0.0/0' : '::/0'}; restrict source_ranges to Identity-Aware Proxy (35.235.240.0/20) or private CIDR blocks.`,
            `${exposedSpec} from 0.0.0.0/0`,
          );
          const entry = 'entry:compute:0.0.0.0/0';
          const targetNet = `data:${id}:VPC network ${netName}`;
          graph.nodes.push(
            { id: entry, kind: 'entry', label: 'Public internet (0.0.0.0/0)', location: { file, line: srLine } },
            { id: targetNet, kind: 'data', label: `VPC network perimeter (${netName}) in ${type}.${resource.name}`, location: { file, line } },
          );
          graph.edges.push({
            id: `${file}:${srLine}:${entry}:${targetNet}`,
            from: entry,
            to: targetNet,
            kind: 'open-firewall-ingress',
            findingIds: [finding.id],
            evidence: finding.evidence,
            confidence: 'confirmed',
          });
        }
      }
    }
    if (type === 'google_compute_instance') {
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } });
      const saBlocks = extractNamedBlocks(body, 'service_account');
      const saEmail = saBlocks.length > 0
        ? value(indexAttributes(saBlocks[0].body), 'email', false, locals)
        : undefined;
      const saScopes = saBlocks.length > 0
        ? (attr(indexAttributes(saBlocks[0].body), 'scopes', false)?.raw ?? '')
        : '';
      const principal = saEmail ? serviceIdentity(saEmail, module, accounts, locals) : undefined;
      if (principal) {
        graph.nodes.push({ id: principal, kind: 'identity', label: principal.replace(/^identity:/, '') });
        graph.edges.push({
          id: `${id}:runtime`,
          from: id,
          to: principal,
          kind: 'potential-runtime-identity-access',
          findingIds: [],
          evidence: 'Compute Engine VM attaches this service account; instance or SSH compromise can access its OAuth credentials.',
          confidence: 'potential',
        });
      }
      const usesDefaultComputeSa = !saEmail || /-compute@developer\.gserviceaccount\.com$/i.test(saEmail);
      const hasCloudPlatformScope = /cloud-platform/.test(saScopes);
      const serialPortEnabled = /\b["']?serial-port-enable["']?\s*=\s*(?:"?(?:true|1)"?|true)\b/i.test(body);
      const shieldedWeakened = /\b(?:enable_secure_boot|enable_vtpm|enable_integrity_monitoring)\s*=\s*false\b/.test(body);
      if ((usesDefaultComputeSa && hasCloudPlatformScope) || serialPortEnabled || shieldedWeakened) {
        const reason = serialPortEnabled
          ? 'serial-port-enable = true'
          : shieldedWeakened
            ? 'shielded_instance_config control explicitly disabled'
            : 'default Compute service account with cloud-platform OAuth scope';
        addFinding(
          graph,
          file,
          line,
          'compute/exposed-vm-instance',
          'high',
          'Compute Engine VM weakens Shielded VM/serial controls or grants broad cloud-platform scope',
          `VM "${resource.name}" uses ${reason}; attach a dedicated least-privilege service account with scoped permissions, disable serial-port-enable, and keep Shielded VM controls enabled.`,
          reason,
        );
      }
    }
    if (type === 'google_kms_crypto_key') {
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } });
      const purpose = (value(attributes, 'purpose', false, locals) ?? 'ENCRYPT_DECRYPT').toUpperCase();
      if (purpose === 'ENCRYPT_DECRYPT') {
        const rotAttr = attr(attributes, 'rotation_period', false);
        const rotLine = rotAttr ? lineIndex(resource.offset + rotAttr.offset) : line;
        const rotVal = rotAttr ? quoted(rotAttr.raw) ?? rotAttr.raw : undefined;
        const secondsMatch = rotVal?.match(/^(\d+)s$/);
        const rotSeconds = secondsMatch ? Number(secondsMatch[1]) : undefined;
        if (!rotAttr || rotSeconds === undefined || rotSeconds > 7_776_000) {
          addFinding(
            graph,
            file,
            rotLine,
            'kms/missing-key-rotation',
            'medium',
            'Cloud KMS symmetric key lacks automatic <=90-day rotation (KMS_KEY_NOT_ROTATED)',
            'Symmetric ENCRYPT_DECRYPT Cloud KMS keys should set rotation_period = "7776000s" (90 days or less) per CIS Google Cloud Foundations & ISMAP cryptographic lifecycle requirements.',
            rotVal ? `rotation_period = "${rotVal}"` : 'Missing rotation_period',
          );
        }
      }
    }
    if (type === 'google_logging_project_bucket_config' || type === 'google_logging_organization_bucket_config' || type === 'google_logging_folder_bucket_config') {
      const lockedAttr = attr(attributes, 'locked', false);
      if (lockedAttr?.raw === 'false') {
        addFinding(
          graph,
          file,
          lineIndex(resource.offset + lockedAttr.offset),
          'logging/unlocked-audit-bucket',
          'medium',
          'Cloud Logging audit log bucket explicitly sets locked = false',
          'Audit log buckets without locked = true allow retention periods or log buckets to be shortened or deleted during post-compromise cover-up; lock audit log buckets for WORM immutability.',
          'locked = false',
        );
      }
    }
    if (type === 'google_compute_backend_service') {
      const scheme = (value(attributes, 'load_balancing_scheme', false, locals) ?? 'EXTERNAL').toUpperCase();
      const hasSecurityPolicy = attr(attributes, 'security_policy', false) !== undefined;
      const hasIap = /\biap\s*\{/.test(body);
      if ((scheme === 'EXTERNAL' || scheme === 'EXTERNAL_MANAGED') && !hasSecurityPolicy && !hasIap) {
        addFinding(
          graph,
          file,
          line,
          'network/missing-cloud-armor-waf',
          'medium',
          'External Load Balancer Backend Service lacks Cloud Armor WAF security_policy or IAP',
          'Externally facing google_compute_backend_service workloads should attach a Cloud Armor WAF security_policy (and/or IAP for internal admin apps) to block L7 DDoS, OWASP Top 10 exploits, and credential brute force.',
          `load_balancing_scheme = "${scheme}" without security_policy`,
        );
      }
    }
    if (type === 'google_iam_workload_identity_pool_provider') {
      const issuer = value(attributes, 'issuer_uri', true), condition = value(attributes, 'attribute_condition');
      if (issuer === 'https://token.actions.githubusercontent.com') {
        const pinned = !!condition && !/\|\|/.test(condition) && /\b(?:attribute|assertion)\.repository\s*==\s*(['"])[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\1/.test(condition);
        if (!pinned) {
          const finding = addFinding(graph, file, line, 'wif/unpinned-provider', 'high', 'GitHub WIF provider lacks a recognized repository restriction',
            'No mandatory literal attribute.repository or assertion.repository equality was recognized. Review the provider condition and IAM principal bindings before trusting external GitHub identities.', condition ? `attribute_condition = ${condition}` : 'Missing attribute_condition');
          const entry = `entry:wif:${id}`;
          graph.nodes.push({ id: entry, kind: 'entry', label: 'GitHub OIDC identities' },
            { id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } });
          graph.edges.push({ id: finding.id, from: entry, to: id, kind: 'unrestricted-provider-candidate', findingIds: [finding.id],
            evidence: finding.evidence, confidence: 'potential' });
        }
      }
    }
    if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_acl' || type === 'aws_s3_bucket_public_access_block') {
      const bucketName = value(attributes, 'bucket', true, locals) ?? resource.name;
      const dataId = `data:${id}:AWS S3 bucket ${bucketName}`;
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } },
        { id: dataId, kind: 'data', label: `AWS S3 bucket ${bucketName} in ${type}.${resource.name}`, location: { file, line } });
      const aclAttr = attr(attributes, 'acl', true);
      const aclVal = aclAttr ? quoted(aclAttr.raw) ?? aclAttr.raw : undefined;
      const blockAclsAttr = attr(attributes, 'block_public_acls', true);
      const blockPolicyAttr = attr(attributes, 'block_public_policy', true);
      if (aclVal === 'public-read' || aclVal === 'public-read-write' || blockAclsAttr?.raw === 'false' || blockPolicyAttr?.raw === 'false') {
        const hitAttr = (aclVal === 'public-read' || aclVal === 'public-read-write') ? aclAttr! : (blockAclsAttr?.raw === 'false' ? blockAclsAttr! : blockPolicyAttr!);
        const hitLine = lineIndex(resource.offset + hitAttr.offset);
        const sev = aclVal === 'public-read-write' ? 'blocker' : 'high';
        const finding = addFinding(graph, file, hitLine, 'aws/public-s3-bucket', sev,
          'AWS S3 bucket permits public ACL or disables public access block',
          `S3 resource ${resource.name} exposes bucket objects via public ACL or disabled public access block; enforce acl = "private" and block_public_acls = true / block_public_policy = true.`,
          aclVal ? `acl = "${aclVal}"` : 'block_public_acls = false');
        const entry = 'entry:aws:public-s3';
        graph.nodes.push({ id: entry, kind: 'entry', label: 'Public internet (0.0.0.0/0)', location: { file, line: hitLine } });
        graph.edges.push({ id: `${file}:${hitLine}:${entry}:${dataId}`, from: entry, to: dataId,
          kind: 'public-s3-bucket', findingIds: [finding.id], evidence: finding.evidence, confidence: 'confirmed' });
      }
    }
    if (type === 'aws_db_instance') {
      const dataId = `data:${id}:AWS RDS database`;
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } },
        { id: dataId, kind: 'data', label: `AWS RDS database in ${type}.${resource.name}`, location: { file, line } });
      const pubAttr = attr(attributes, 'publicly_accessible', true);
      if (pubAttr?.raw === 'true') {
        const pubLine = lineIndex(resource.offset + pubAttr.offset);
        const finding = addFinding(graph, file, pubLine, 'aws/public-rds-instance', 'high',
          'AWS RDS database instance is publicly accessible from the internet',
          'publicly_accessible = true exposes the RDS database endpoint outside the VPC; set publicly_accessible = false and place the instance in private subnets.',
          'publicly_accessible = true');
        const entry = 'entry:aws:0.0.0.0/0';
        graph.nodes.push({ id: entry, kind: 'entry', label: 'Public internet (0.0.0.0/0)', location: { file, line: pubLine } });
        graph.edges.push({ id: `${file}:${pubLine}:${entry}:${dataId}`, from: entry, to: dataId,
          kind: 'public-rds-network', findingIds: [finding.id], evidence: finding.evidence, confidence: 'confirmed' });
      }
      const multiAzAttr = attr(attributes, 'multi_az', true);
      if (multiAzAttr?.raw === 'false') {
        addFinding(graph, file, lineIndex(resource.offset + multiAzAttr.offset), 'sre/single-zone-database', 'medium',
          'AWS RDS instance uses single-AZ deployment without Multi-AZ failover',
          'multi_az = false leaves the RDS instance vulnerable to Availability Zone outages; enable multi_az = true for production resilience.',
          'multi_az = false');
      }
    }
    if (type === 'aws_iam_role') {
      const policyRaw = value(attributes, 'assume_role_policy', true, locals) ?? body;
      if (/token\.actions\.githubusercontent\.com/.test(policyRaw) && !/token\.actions\.githubusercontent\.com:sub\s*["']?\s*[:=]\s*["']repo:[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+/.test(policyRaw)) {
        const finding = addFinding(graph, file, line, 'aws/unpinned-github-oidc', 'high',
          'AWS IAM role trusts GitHub Actions OIDC without a repository sub restriction',
          'assume_role_policy trusts token.actions.githubusercontent.com without pinning token.actions.githubusercontent.com:sub to a specific repo:owner/name claim.',
          'Missing token.actions.githubusercontent.com:sub repo pin');
        const entry = `entry:wif:${id}`;
        graph.nodes.push({ id: entry, kind: 'entry', label: 'GitHub OIDC identities', location: { file, line } },
          { id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } });
        graph.edges.push({ id: finding.id, from: entry, to: id, kind: 'unrestricted-provider-candidate', findingIds: [finding.id],
          evidence: finding.evidence, confidence: 'potential' });
      }
    }
    if (type === 'azurerm_storage_account') {
      const dataId = `data:${id}:Azure Storage Account ${resource.name}`;
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } },
        { id: dataId, kind: 'data', label: `Azure Storage Account in ${type}.${resource.name}`, location: { file, line } });
      const pubBlobAttr = attr(attributes, 'allow_nested_items_to_be_public', true) ?? attr(attributes, 'allow_blob_public_access', true);
      if (pubBlobAttr?.raw === 'true') {
        const hitLine = lineIndex(resource.offset + pubBlobAttr.offset);
        const finding = addFinding(graph, file, hitLine, 'azure/public-storage-blob', 'high',
          'Azure Storage Account allows anonymous public blob access',
          'Enabling allow_nested_items_to_be_public (or allow_blob_public_access) exposes blob containers to anonymous enumeration and read access; set it to false.',
          'allow_nested_items_to_be_public = true');
        const entry = 'entry:azure:public-blob';
        graph.nodes.push({ id: entry, kind: 'entry', label: 'Public internet (0.0.0.0/0)', location: { file, line: hitLine } });
        graph.edges.push({ id: `${file}:${hitLine}:${entry}:${dataId}`, from: entry, to: dataId,
          kind: 'public-azure-blob', findingIds: [finding.id], evidence: finding.evidence, confidence: 'confirmed' });
      }
    }
    if (type === 'azurerm_postgresql_flexible_server' || type === 'azurerm_mssql_server' || type === 'azurerm_mysql_flexible_server') {
      const dataId = `data:${id}:Azure Database ${resource.name}`;
      graph.nodes.push({ id, kind: 'resource', label: `${type}.${resource.name}`, location: { file, line } },
        { id: dataId, kind: 'data', label: `Azure Database in ${type}.${resource.name}`, location: { file, line } });
      const pubNetAttr = attr(attributes, 'public_network_access_enabled', true);
      if (pubNetAttr?.raw === 'true') {
        const hitLine = lineIndex(resource.offset + pubNetAttr.offset);
        const finding = addFinding(graph, file, hitLine, 'azure/public-database-network', 'high',
          'Azure Database server enables public network access',
          'public_network_access_enabled = true exposes the managed database endpoint to public network reachability; disable public network access and use Azure Private Endpoint.',
          'public_network_access_enabled = true');
        const entry = 'entry:azure:0.0.0.0/0';
        graph.nodes.push({ id: entry, kind: 'entry', label: 'Public internet (0.0.0.0/0)', location: { file, line: hitLine } });
        graph.edges.push({ id: `${file}:${hitLine}:${entry}:${dataId}`, from: entry, to: dataId,
          kind: 'public-azure-db', findingIds: [finding.id], evidence: finding.evidence, confidence: 'confirmed' });
      }
    }
    if (!/_iam_(?:member|binding|policy)$/.test(type)) continue;
    if (type.endsWith('_iam_policy')) {
      graph.limitations.push(`${file}:${line}: Embedded Terraform policy_data is not evaluated; provide the exported IAM JSON policy.`);
      continue;
    }
    const roleRaw = attr(attributes, 'role')?.raw, role = roleRaw ? quoted(roleRaw) : undefined;
    const membersRaw = attr(attributes, 'members')?.raw, memberRaw = attr(attributes, 'member')?.raw;
    const resolvedSingleMember = memberRaw ? (quoted(memberRaw) ? resolveLocalText(quoted(memberRaw)!, locals) : (memberRaw.startsWith('local.') ? resolveLocalText(memberRaw, locals) : undefined)) : undefined;
    const members = membersRaw ? [...membersRaw.matchAll(/"(?:\\.|[^"\\])*"/g)].map(match => resolveLocalText(quoted(match[0])!, locals)).filter(Boolean)
      : resolvedSingleMember && !resolvedSingleMember.startsWith('local.') ? [resolvedSingleMember] : [];
    if (!role || members.length === 0) {
      graph.limitations.push(`${file}:${line}: IAM role or members are dynamic or unsupported; this grant was not resolved.`);
      continue;
    }
    const service = value(attributes, 'service', false, locals) ?? value(attributes, 'cloud_run_service', false, locals) ?? value(attributes, 'cloud_function', false, locals)
      ?? (type.startsWith('google_cloud_run_v2_service_iam_') ? value(attributes, 'name', false, locals) : undefined);
    const targetService = service ? referenceId(service, module) : undefined;
    const targetAccount = value(attributes, 'service_account_id', false, locals);
    const targetAccountRef = targetAccount ? referenceId(targetAccount, module) : undefined;
    const target = targetAccount ? serviceIdentity(targetAccount, module, accounts, locals) : undefined;
    const project = value(attributes, 'project', false, locals);
    const serviceFamily = type.startsWith('google_cloud_run') ? 'run' : type.startsWith('google_cloudfunctions') ? 'cloudfunctions' : undefined;
    let scope: string;
    if (serviceFamily && !targetService) {
      const region = value(attributes, 'location', false, locals) ?? value(attributes, 'region', false, locals);
      scope = service && !/\$\{|%\{/.test(service) && project && /^[a-z0-9-]+$/.test(project) && region && /^[a-z0-9-]+$/.test(region)
        ? `projects/${project}/locations/${region}/${serviceFamily === 'run' ? 'services' : 'functions'}/${service}`
        : `${id}:unresolved-resource`;
    } else scope = target ? target.replace(/^identity:/, '') : targetService ?? (project && /^[a-z0-9-]+$/.test(project) ? `project:${project}` : `${id}:unresolved-resource`);
    const conditional = /\bcondition\s*\{/.test(body);
    for (const member of members) {
      if (role === 'roles/iam.workloadIdentityUser' && hasPinnedGithubWifProvider && !hasUnpinnedGithubWifProvider &&
        /^principalSet:\/\/[^*\s]+\/attribute\.repository\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(member) &&
        target && !privilegedTargets.has(target)) {
        continue;
      }
      if (type.startsWith('google_service_account_iam_') &&
        role === 'roles/iam.serviceAccountUser' &&
        targetAccountRef && accounts.has(targetAccountRef) &&
        target && !projectPrivilegedTargets.has(target) &&
        /^serviceAccount:/i.test(member)) {
        continue;
      }
      const principal = serviceIdentity(member, module, accounts, locals);
      const resolved = principal ? principal.replace(/^identity:/, '') : member;
      const before = graph.edges.length;
      addGrant(graph, file, line, resolved, role, scope, target, conditional);
      if (targetService) {
        const grant = graph.edges[before];
        grant.to = targetService;
        graph.nodes.push({ id: targetService, kind: 'resource', label: service! });
      }
    }
  }
  graph.limitations.push(`${file}: Terraform analysis covers literal resources and direct references within one module; variables, provider defaults, modules, count/for_each, custom roles and dynamic expressions are not evaluated.`);
  return graph;
}

function isYamlBlockScalar(content: string): boolean {
  let quote = '', start = 0;
  for (let i = 0; i < content.length; i++) {
    const c = content[i];
    if (quote) {
      if (quote === '"' && c === '\\') i++;
      else if (quote === "'" && c === "'" && content[i + 1] === "'") i++;
      else if (c === quote) quote = '';
    } else if (c === '"' || c === "'") quote = c;
    else if (c === ':') { start = i + 1; break; }
  }
  return /^[ \t]*[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(?:#.*)?$/.test(content.slice(start));
}

export function parseWifWorkflow(source: string, file: string): GraphResult {
  const graph = emptyGraph();
  const lines: Array<{ lineNumber: number; indent: number; content: string; keyIndent?: number }> = [];
  let scalarIndent: number | undefined, lineNumber = 0;
  // Blank/comment/scalar lines never affect structural boundaries or get copied
  // into every enclosing step. Indents consistently count spaces and tabs once.
  for (let offset = 0; offset < source.length;) {
    const newline = source.indexOf('\n', offset), end = newline < 0 ? source.length : newline;
    const raw = source.slice(offset, end).replace(/\r$/, '');
    offset = newline < 0 ? source.length : newline + 1;
    lineNumber++;
    let indent = 0;
    while (raw[indent] === ' ' || raw[indent] === '\t') indent++;
    let content = raw.slice(indent);
    const isBlankOrComment = !content || content[0] === '#';
    if (isBlankOrComment) continue;
    if (scalarIndent !== undefined && indent > scalarIndent) continue;
    scalarIndent = undefined;
    const step = /^-[ \t]+/.exec(content);
    const keyIndent = step ? indent + step[0].length : undefined;
    if (step) content = content.slice(step[0].length);
    lines.push({ lineNumber, indent, content, keyIndent });
    if (isYamlBlockScalar(content)) {
      scalarIndent = step && /^[|>]/.test(content) ? indent : keyIndent ?? indent;
    }
  }
  interface Step {
    keyIndent: number; line?: number; withSeen: boolean; withActive: boolean;
    childIndent?: number; provider?: string; account?: string;
  }
  const steps: Step[] = [], active: Step[] = [];
  const peer = (step: Step, content: string, line: number): void => {
    step.withActive = false;
    if (step.line === undefined && /^uses\s*:\s*['"]?google-github-actions\/auth@[^\s'"#]+/.test(content)) step.line = line;
    if (!step.withSeen && /^with\s*:\s*(?:#.*)?$/.test(content)) {
      step.withSeen = true;
      step.withActive = true;
    }
  };
  // Each frame is pushed and popped once. Only the innermost frame can own a
  // line, so nested steps/mappings never lend keys to their ancestors.
  for (const row of lines) {
    if (row.indent === 0 && /^permissions\s*:\s*['"]?write-all['"]?(?:\s*#.*)?$/i.test(row.content)) {
      addFinding(graph, file, row.lineNumber, 'cicd/unpinned-workflow-action', 'medium',
        'GitHub Actions workflow grants write-all GITHUB_TOKEN permissions or uses unpinned mutable branch refs',
        'Workflows using permissions: write-all or mutable branch references (@main/@master/@latest) expose CI/CD pipelines to supply-chain compromise; pin actions to full commit SHAs or immutable release tags and scope permissions to read-only by default.',
        row.content.trim());
    }
    const unpinnedUse = /^uses\s*:\s*['"]?([A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@(?:main|master|HEAD|latest|dev|develop))['"]?(?:\s*#.*)?$/.exec(row.content);
    if (unpinnedUse && scalarIndent === undefined) {
      addFinding(graph, file, row.lineNumber, 'cicd/unpinned-workflow-action', 'medium',
        'GitHub Actions workflow grants write-all GITHUB_TOKEN permissions or uses unpinned mutable branch refs',
        'Workflows using permissions: write-all or mutable branch references (@main/@master/@latest) expose CI/CD pipelines to supply-chain compromise; pin actions to full commit SHAs or immutable release tags and scope permissions to read-only by default.',
        `uses: ${unpinnedUse[1]}`);
    }
    while (active.length && row.indent < active.at(-1)!.keyIndent) active.pop();
    const parent = active.at(-1);
    if (parent?.withActive && row.indent > parent.keyIndent && parent.childIndent === undefined) parent.childIndent = row.indent;
    if (row.keyIndent !== undefined) {
      const step: Step = { keyIndent: row.keyIndent, withSeen: false, withActive: false };
      steps.push(step);
      active.push(step);
      peer(step, row.content, row.lineNumber);
    } else if (parent && row.indent === parent.keyIndent) peer(parent, row.content, row.lineNumber);
    else if (parent?.withActive && row.indent === parent.childIndent) {
      const input = /^(workload_identity_provider|service_account)[ \t]*:[ \t]*['"]?([^'"#\n]+)/.exec(row.content);
      if (input) {
        if (input[1] === 'workload_identity_provider') parent.provider ??= input[2].trim();
        else parent.account ??= input[2].trim();
      }
    }
  }
  for (const { line, provider, account } of steps) {
    if (line === undefined) continue;
    if (!provider && !account) continue;
    if (!provider || !/^projects\/\d+\/locations\/global\/workloadIdentityPools\/[^/]+\/providers\/[^/]+$/.test(provider) ||
      !account || !/^[\w.+-]+@[\w.-]+\.gserviceaccount\.com$/.test(account)) {
      graph.limitations.push(`${file}:${line}: GitHub auth inputs are dynamic, incomplete or unsupported; no identity connection was inferred.`);
      continue;
    }
    const entry = `entry:workflow:${file}:${line}`, target = identity(account);
    graph.nodes.push({ id: entry, kind: 'entry', label: `GitHub workflow using ${provider}`, location: { file, line } },
      { id: target, kind: 'identity', label: account });
    graph.edges.push({ id: `${entry}:identity`, from: entry, to: target, kind: 'declared-wif-authentication', findingIds: [],
      evidence: `The workflow requests ${account} through ${provider}; provider policy, IAM trust, triggers and id-token permissions are not proven.`, confidence: 'potential' });
  }
  if (/google-github-actions\/auth@/.test(source)) graph.limitations.push(`${file}: Workflow analysis reads literal auth-step inputs only; YAML aliases, expressions, triggers, repository restrictions and live IAM trust require review.`);
  return graph;
}
