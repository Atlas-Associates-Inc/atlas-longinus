import { isAbsolute } from 'node:path';
import type { Finding, Remediation } from '../types.ts';
import { sanitizeTelemetry } from '../airlock/sanitizer.ts';
import { scanAllowClauses, stripComments } from '../graph/firebase-rules-parser.ts';
import { readSafeSource } from '../graph/attack-graph.ts';

const advice: Record<string, string> = {
  'firebase/public-read': 'Deny public access until an application-specific authorization rule is reviewed. This proposal may interrupt intended public reads.',
  'firebase/public-write': 'Deny public writes until ownership and field validation are defined. Review availability impact before applying.',
  'firebase/recursive-wildcard': 'Restrict recursive matches to intended collections or object prefixes and enforce ownership at every matching allow clause.',
  'firebase/privilege-fields': 'Use keys().hasOnly(approvedFields) for creates and diff(resource.data).affectedKeys().hasOnly(approvedFields) for updates. Choose allowed fields from the application schema.',
  'gcp/public-service': 'Remove allUsers/allAuthenticatedUsers invoker grants and grant invocation to the required identities only.',
  'gcp/public-ingress': 'Restrict ingress to internal traffic; verify that required callers still have a supported route.',
  'iam/default-service-account': 'Use a dedicated runtime service account with resource-scoped permissions required by this workload.',
  'iam/privilege-escalation': 'Remove unnecessary impersonation or policy-administration grants; scope necessary grants to named service accounts.',
  'wif/unpinned-provider': 'Bind the provider to an exact trusted repository and owner using a restrictive attribute condition; validate subject and branch claims.',
  'wif/unpinned-workflow': 'Pin the workload identity provider and service account, restrict token permissions to the deployment job, and constrain repository claims on the provider.',
  'audit/logging-tampering': 'Review the recorded logging change, restore required audit collection and sink routing through an approved change, and restrict logging administration to designated responders.',
  'audit/iam-persistence': 'Investigate the recorded identity or IAM policy change; revoke unapproved credentials and grants through incident response, and constrain workload identity providers to trusted subjects.',
  'audit/impersonation-chain': 'Review the observed caller and service account delegation chain, remove unnecessary impersonation grants, and scope approved delegation to named identities and resources.',
  'audit/sensitive-data-access': 'Validate the observed data access against workload requirements, investigate unapproved access, and restrict resource permissions to the intended identities.',
  'scc/active-finding': 'Review the active Security Command Center finding and affected resource configuration, confirm the exposure, and apply a resource-specific remediation through the approved change process.',
  'gke/node-identity-exposure': 'Configure workload_identity_config on the cluster and assign a dedicated, least-privilege service_account to every node pool instead of the default Compute Engine account.',
  'sql/public-authorized-network': 'Remove 0.0.0.0/0 from authorized_networks and connect through Cloud SQL Auth Proxy, Private Service Connect, or private IP.',
  'sql/unencrypted-public-ip': 'Set ssl_mode = "ENCRYPTED_ONLY" (or require_ssl = true) and disable public IPv4 (ipv4_enabled = false) where private connectivity is available.',
  'sql/missing-resilience-guardrails': 'Set deletion_protection = true and enable automated backups (backup_configuration { enabled = true }) on production Cloud SQL instances.',
  'vertex/public-workbench-exposure': 'Set disable_public_ip = true (or no_public_ip = true) on Vertex AI Workbench / Notebook instances and attach a dedicated least-privilege service account.',
  'bigquery/public-dataset-exposure': 'Remove allUsers and allAuthenticatedUsers from BigQuery dataset access blocks and grant access only to specific organizational principals.',
  'finops/unbounded-serverless-scaling': 'Configure an explicit scaling { max_instance_count = ... } upper bound on Cloud Run and Cloud Functions to prevent Denial-of-Wallet cost spikes.',
  'gov/data-residency-violation': 'Pin resource location/region to approved domestic regions (such as asia-northeast1 Tokyo or asia-northeast2 Osaka for Japan Government Cloud & municipal workloads) instead of multi-region or foreign regions.',
  'sre/single-zone-database': 'Upgrade Cloud SQL availability_type from "ZONAL" to "REGIONAL" to ensure automatic multi-zone failover for disaster recovery (BCP) and high availability.',
  'finops/storage-missing-lifecycle': 'Add a lifecycle_rule block to transition or expire stale objects automatically and prevent unbounded monthly storage cost growth.',
  'data/missing-cmek-encryption': 'Configure encryption { default_kms_key_name = ... } using a customer-managed Cloud KMS key (CMEK) to enforce cryptographic data sovereignty.',
  'cicd/unpinned-workflow-action': 'Pin GitHub Actions uses: steps to immutable commit SHAs (or verified release tags) and replace permissions: write-all with least-privilege read permissions.',
  'aws/public-s3-bucket': 'Set S3 bucket ACL to "private" and enforce block_public_acls = true and block_public_policy = true on aws_s3_bucket_public_access_block.',
  'aws/public-rds-instance': 'Set publicly_accessible = false on aws_db_instance and place the database in isolated private VPC subnets.',
  'aws/unpinned-github-oidc': 'Constrain token.actions.githubusercontent.com:sub in assume_role_policy to a specific trusted repository (repo:owner/name:ref:refs/heads/main).',
  'azure/public-storage-blob': 'Set allow_nested_items_to_be_public = false (and allow_blob_public_access = false) on azurerm_storage_account.',
  'azure/public-database-network': 'Set public_network_access_enabled = false on Azure Database servers and route traffic through Azure Private Endpoint.',
  'iam/static-service-account-key': 'Remove google_service_account_key from Terraform state, revoke the exported key in IAM, migrate workloads to Workload Identity Federation, and enforce constraints/iam.disableServiceAccountKeyCreation.',
  'orgpolicy/guardrail-disabled': 'Enforce the Organization Policy guardrail (enforced = true / enforce = "TRUE") to block key creation, public storage ACLs, public Cloud SQL IPs, or default VPC networks.',
  'storage/public-access-guardrail-disabled': 'Enable uniform_bucket_level_access = true and public_access_prevention = "enforced" on Cloud Storage buckets.',
  'vertex/public-ai-endpoint': 'Set public_endpoint_enabled = false on Vertex AI endpoints and route inference/vector traffic privately via Private Service Connect inside VPC Service Controls.',
  'vertex/model-armor-disabled': 'Set filter_enforcement = "ENABLED" on Model Armor prompt injection/jailbreak, malicious URI, and SDP inspection filters.',
  'vpcsc/permissive-perimeter': 'Specify restricted_services (aiplatform, storage, bigquery, secretmanager) and remove ANY_IDENTITY wildcard ingress rules from the VPC Service Controls perimeter.',
  'supplychain/binary-authorization-disabled': 'Require cryptographic container image attestations in Binary Authorization (REQUIRE_ATTESTATION / PROJECT_SINGLETON_POLICY_ENFORCE) instead of ALWAYS_ALLOW or DISABLED.',
  'compute/open-firewall-ingress': 'Remove 0.0.0.0/0 and ::/0 from ingress firewall rules exposing management/DB ports or protocol "all"; restrict source_ranges to IAP (35.235.240.0/20) or private VPC CIDRs.',
  'compute/exposed-vm-instance': 'Attach a dedicated least-privilege service account, disable serial-port-enable, and keep Shielded VM integrity controls (enable_secure_boot, enable_vtpm, enable_integrity_monitoring) enabled.',
  'kms/missing-key-rotation': 'Set rotation_period = "7776000s" (90 days or shorter) on ENCRYPT_DECRYPT Cloud KMS crypto keys.',
  'run/plaintext-secret-env': 'Replace literal secret env { value = "..." } definitions with Secret Manager references via value_source { secret_key_ref { ... } }.',
  'logging/unlocked-audit-bucket': 'Set locked = true on Cloud Logging audit log buckets (note: locking a bucket permanently prevents deleting the bucket or shortening retention).',
  'network/missing-cloud-armor-waf': 'Attach a Cloud Armor WAF security_policy (and IAP where applicable) to externally facing google_compute_backend_service resources.',
};

function readSource(root: string, file: string): string | undefined {
  if (isAbsolute(file) || file.split(/[\\/]/).some(part => part === '..') || /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(file)) return;
  const result = readSafeSource(root, file);
  if ('reason' in result) throw new Error(result.reason);
  return result.source;
}

export function proposeRemediations(findings: Finding[], directory: string): Remediation[] {
  const proposals: Remediation[] = [];
  const seenEdits = new Set<string>();
  const sources = new Map<string, { source: string | undefined; lines: string[]; strippedLines: string[] } | Error>();
  for (const finding of findings) {
    const description = advice[finding.ruleId];
    if (!description) continue;
    const proposal: Remediation = { findingId: finding.id, file: finding.location.file, description, diff: '', automatic: false };
    // Application-specific policy cannot safely be invented. Emit only exact, reviewable edits.
    if (['firebase/public-read', 'firebase/public-write', 'gcp/public-ingress', 'sql/public-authorized-network', 'sql/unencrypted-public-ip', 'bigquery/public-dataset-exposure', 'sre/single-zone-database', 'aws/public-s3-bucket', 'aws/public-rds-instance', 'azure/public-storage-blob', 'azure/public-database-network', 'orgpolicy/guardrail-disabled', 'storage/public-access-guardrail-disabled', 'vertex/public-ai-endpoint', 'vertex/model-armor-disabled', 'supplychain/binary-authorization-disabled', 'compute/open-firewall-ingress', 'kms/missing-key-rotation', 'logging/unlocked-audit-bucket'].includes(finding.ruleId)) {
      try {
        const file = finding.location.file;
        if (!sources.has(file)) {
          try {
            const source = readSource(directory, file);
            sources.set(file, { source, lines: source?.split('\n') ?? [],
              strippedLines: source === undefined ? [] : stripComments(source).split('\n') });
          } catch {
            // Cache failures too, so many findings cannot repeatedly retry an unsafe path.
            sources.set(file, new Error('Source could not be read safely'));
          }
        }
        const cached = sources.get(file)!;
        if (cached instanceof Error) throw cached;
        const { source, lines, strippedLines } = cached;
        const line = lines[finding.location.line - 1];
        if (line !== undefined && line.length < 4096 && !/[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(line) && sanitizeTelemetry(line).redactions === 0) {
          let updated = line;
          if (finding.ruleId === 'gcp/public-ingress') {
            updated = line.replace(/\bINGRESS_TRAFFIC_ALL\b/g, 'INGRESS_TRAFFIC_INTERNAL_ONLY')
              .replace(/\bALLOW_ALL\b/g, 'ALLOW_INTERNAL_ONLY');
          } else if (finding.ruleId === 'sql/public-authorized-network') {
            updated = line.replace(/"0\.0\.0\.0\/0"/g, '"127.0.0.1/32"');
          } else if (finding.ruleId === 'sql/unencrypted-public-ip') {
            updated = line.replace(/"ALLOW_UNENCRYPTED_AND_ENCRYPTED"/g, '"TRUSTED_CLIENT_CERTIFICATE_REQUIRED"');
          } else if (finding.ruleId === 'compute/open-firewall-ingress') {
            updated = line.replace(/"0\.0\.0\.0\/0"/g, '"10.0.0.0/8"').replace(/"::\/0"/g, '"fd00::/8"');
          } else if (finding.ruleId === 'kms/missing-key-rotation') {
            updated = line.replace(/(\brotation_period\s*=\s*)"\d+s"/, '$1"7776000s"');
          } else if (finding.ruleId === 'logging/unlocked-audit-bucket') {
            updated = line.replace(/(\blocked\s*=\s*)false\b/, '$1true');
          } else if (finding.ruleId === 'bigquery/public-dataset-exposure') {
            updated = line.replace(/"all(?:Authenticated)?Users"/g, '"projectReaders"');
          } else if (finding.ruleId === 'sre/single-zone-database') {
            updated = line.replace(/"ZONAL"/g, '"REGIONAL"').replace(/\b(multi_az\s*=\s*)false\b/g, '$1true');
          } else if (finding.ruleId === 'aws/public-s3-bucket') {
            updated = line.replace(/"public-read(?:-write)?"/g, '"private"')
              .replace(/\b(block_public_(?:acls|policy)\s*=\s*)false\b/g, '$1true');
          } else if (finding.ruleId === 'aws/public-rds-instance') {
            updated = line.replace(/\b(publicly_accessible\s*=\s*)true\b/g, '$1false');
          } else if (finding.ruleId === 'azure/public-storage-blob') {
            updated = line.replace(/\b(allow_(?:nested_items_to_be_public|blob_public_access)\s*=\s*)true\b/g, '$1false');
          } else if (finding.ruleId === 'azure/public-database-network') {
            updated = line.replace(/\b(public_network_access_enabled\s*=\s*)true\b/g, '$1false');
          } else if (finding.ruleId === 'orgpolicy/guardrail-disabled') {
            updated = line.replace(/\b(enforced?\s*=\s*)false\b/g, '$1true').replace(/\b(enforce\s*=\s*)"FALSE"/g, '$1"TRUE"');
          } else if (finding.ruleId === 'storage/public-access-guardrail-disabled') {
            updated = line.replace(/\b(uniform_bucket_level_access\s*=\s*)false\b/g, '$1true').replace(/\b(public_access_prevention\s*=\s*)"inherited"/g, '$1"enforced"');
          } else if (finding.ruleId === 'vertex/public-ai-endpoint') {
            updated = line.replace(/\b(public_endpoint_enabled\s*=\s*)true\b/g, '$1false');
          } else if (finding.ruleId === 'vertex/model-armor-disabled') {
            updated = line.replace(/\b(filter_enforcement\s*=\s*)"DISABLED"/gi, '$1"ENABLED"');
          } else if (finding.ruleId === 'supplychain/binary-authorization-disabled') {
            updated = line.replace(/\b(evaluation_mode\s*=\s*)"ALWAYS_ALLOW"/g, '$1"REQUIRE_ATTESTATION"').replace(/\b(evaluation_mode\s*=\s*)"DISABLED"/g, '$1"PROJECT_SINGLETON_POLICY_ENFORCE"');
          } else {
            // Use source offsets so comments and quoted values on the line stay untouched.
            const code = strippedLines[finding.location.line - 1]
              .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, value => ' '.repeat(value.length));
            const grants = [...scanAllowClauses(code)].filter(grant =>
              /^\(*\s*true\s*\)*$/.test(grant.condition));
            for (const grant of grants.reverse()) {
              const conditional = grant.evidence.includes(':');
              const offset = grant.offset + (conditional ? grant.evidence.lastIndexOf('true') : grant.evidence.length - 1);
              updated = updated.slice(0, offset) + (conditional ? 'false' : ': if false')
                + updated.slice(offset + (conditional ? 4 : 0));
            }
          }
          const key = `${finding.location.file}:${finding.location.line}`;
          if (updated !== line && !seenEdits.has(key)) {
            const path = (prefix: string) => JSON.stringify(`${prefix}/${finding.location.file}`);
            const noNewline = source !== undefined && !source.endsWith('\n') && finding.location.line === lines.length;
            const marker = noNewline ? '\n\\ No newline at end of file' : '';
            proposal.diff = `--- ${path('a')}\n+++ ${path('b')}\n@@ -${finding.location.line},1 +${finding.location.line},1 @@\n-${line}${marker}\n+${updated}${marker}\n`;
            seenEdits.add(key);
          }
        }
      } catch {
        proposal.description += ' Source could not be read safely; no diff was produced.';
      }
    }
    proposals.push(proposal);
  }
  return proposals;
}
