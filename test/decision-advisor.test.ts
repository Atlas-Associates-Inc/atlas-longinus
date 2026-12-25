import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildCloudDecisionBrief,
  buildShieldDecisionBrief,
  buildUpdateDecisionBrief,
  classifyFindingDecision,
  inferDecisionDomain,
  mergeCloudAndShieldDecisionBriefs,
  parseBaselineScoreData,
  parseScopedBaseline,
} from '../src/shield/decision-advisor.ts';
import type { GraphResult } from '../src/types.ts';
import type { SecurityFinding, StackPostureSummary, StrideScoreItem } from '../src/shield/types.ts';

function sampleStacks(): StackPostureSummary[] {
  return [
    {
      stack: 'ts-web-api',
      label: 'TypeScript / Next.js / Node',
      detectedFiles: 3,
      evaluated: true,
      defenseScore: 97,
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 1,
      verifiedControls: [],
    },
  ];
}

function sampleStride(): StrideScoreItem[] {
  return [
    { category: 'Spoofing', exposureScore: 6, readinessScore: 94, topRiskSummary: '', primaryDefense: '' },
    { category: 'Tampering', exposureScore: 11, readinessScore: 89, topRiskSummary: '', primaryDefense: '' },
    { category: 'Repudiation', exposureScore: 6, readinessScore: 94, topRiskSummary: '', primaryDefense: '' },
    { category: 'Information Disclosure', exposureScore: 6, readinessScore: 94, topRiskSummary: '', primaryDefense: '' },
    { category: 'Denial of Service', exposureScore: 6, readinessScore: 94, topRiskSummary: '', primaryDefense: '' },
    { category: 'Elevation of Privilege', exposureScore: 6, readinessScore: 94, topRiskSummary: '', primaryDefense: '' },
  ];
}

describe('v0.12.0 decision-advisor unit suite', () => {
  it('classifies severity and orphan assets into 3 clear temperature tiers', () => {
    const crit = classifyFindingDecision({ ruleId: 'LNG-SEC-001', severity: 'critical', title: 'Hardcoded secret' });
    assert.equal(crit.temperature, 'must-fix');
    assert.match(crit.temperatureLabelJa, /即時改修必須/);

    const activeHigh = classifyFindingDecision({ ruleId: 'LNG-TS-001', severity: 'high', title: 'DOM XSS' });
    assert.equal(activeHigh.temperature, 'must-fix');

    const orphanHigh = classifyFindingDecision({
      ruleId: 'LNG-PY-001',
      severity: 'high',
      title: 'Unused Dockerfile',
      orphanAsset: true,
    });
    assert.equal(orphanHigh.temperature, 'recommended');
    assert.match(orphanHigh.temperatureLabelJa, /余裕があれば改修推奨/);

    const low = classifyFindingDecision({ ruleId: 'LNG-TS-007', severity: 'low', title: 'Non-crypto hash' });
    assert.equal(low.temperature, 'optional-keep');
    assert.match(low.temperatureLabelJa, /無理して改修不要/);
    assert.match(low.consJa, /無理に改修/);
  });

  it('infers all 10 concrete domain pros/cons categories', () => {
    assert.equal(inferDecisionDomain('LNG-SEC-001'), 'secrets');
    assert.equal(inferDecisionDomain('firebase/public-read'), 'authz-rules');
    assert.equal(inferDecisionDomain('LNG-TS-001', 'innerHTML xss'), 'xss-csp-dom');
    assert.equal(inferDecisionDomain('LNG-TS-003', 'cors wildcard'), 'cors-csrf');
    assert.equal(inferDecisionDomain('LNG-SH-001', 'shell exec'), 'injection-rce');
    assert.equal(inferDecisionDomain('sql/public-authorized-network'), 'cloud-network-db');
    assert.equal(inferDecisionDomain('cicd/unpinned-workflow-action'), 'iam-wif-supplychain');
    assert.equal(inferDecisionDomain('finops/unbounded-serverless-scaling'), 'finops-resilience');
    assert.equal(inferDecisionDomain('vertex/public-workbench-exposure'), 'ai-model-armor-audit');
    assert.equal(inferDecisionDomain('LNG-TLS-001', 'weak tls'), 'crypto-tls-mobile');
  });

  it('recommends keeping as-is for low-only Shield findings', () => {
    const lowFinding: SecurityFinding = {
      id: 'f-low',
      ruleId: 'LNG-TS-007',
      title: 'Weak checksum',
      stack: 'ts-web-api',
      severity: 'low',
      stride: 'Tampering',
      cwe: 'CWE-328',
      owaspAsvs: 'V6.2',
      filePath: 'src/hash.ts',
      line: 10,
      snippetRedacted: 'md5',
      rootCause: 'Checksum only',
      defensivePatch: 'Use sha256',
      verificationHint: 'Run tests',
      source: 'static-rule',
    };
    const brief = buildShieldDecisionBrief({
      scannedFiles: 3,
      overallDefenseScore: 95,
      stackSummaries: sampleStacks(),
      strideMatrix: sampleStride(),
      findings: [lowFinding],
    });
    assert.equal(brief.overallTemperature, 'optional-keep');
    assert.equal(brief.counts.optionalKeep, 1);
    assert.match(brief.bottomLineJa, /無理して改修する必要はなく/);
  });

  it('computes cloud and update decision briefs and parses baseline JSON variants', () => {
    const emptyGraph: GraphResult = { nodes: [], edges: [], findings: [], paths: [], limitations: [] };
    const unscopedBrief = buildCloudDecisionBrief({
      graph: emptyGraph,
      computeMetricsFn: () => ({ overallScore: 0, incomplete: false, unscoped: true }),
    });
    assert.equal(unscopedBrief.beforeScore, null);
    assert.equal(unscopedBrief.overallTemperature, 'unevaluated');
    assert.match(unscopedBrief.bottomLineJa, /UNSCOPED/);
    assert.equal(/無理に改修/.test(unscopedBrief.bottomLineJa), false);

    const codeOnlyCloudBrief = buildCloudDecisionBrief({
      graph: emptyGraph,
      computeMetricsFn: () => ({ overallScore: 0, incomplete: false, unscoped: true }),
      codeFilesDetected: 5,
    });
    assert.equal(codeOnlyCloudBrief.overallTemperature, 'unevaluated');
    assert.match(codeOnlyCloudBrief.bottomLineJa, /longinus --audit/);

    const updateHealthy = buildUpdateDecisionBrief({
      osvVulnerableCount: 0,
      tier1Count: 0,
      tier2Count: 1,
      unpinnedActionsCount: 0,
      safeJunkCount: 0,
      reclaimableCachesCount: 0,
      osvStatus: 'ok',
      scannedPackages: 10,
      baseline: { score: 65, findingsCount: 2 },
    });
    assert.equal(updateHealthy.hygieneScore, 97);
    assert.equal(updateHealthy.decisionBrief.projectedAfterScore, 97);
    assert.equal(updateHealthy.decisionBrief.projectedGain, 0);
    assert.equal(updateHealthy.decisionBrief.overallTemperature, 'optional-keep');
    assert.equal(updateHealthy.decisionBrief.measuredDelta?.delta, 32);

    const updateOfflineUnverified = buildUpdateDecisionBrief({
      osvVulnerableCount: 0,
      tier1Count: 0,
      tier2Count: 0,
      unpinnedActionsCount: 0,
      safeJunkCount: 0,
      reclaimableCachesCount: 0,
      osvStatus: 'offline-skipped',
      scannedPackages: 12,
    });
    assert.equal(updateOfflineUnverified.decisionBrief.overallTemperature, 'unevaluated');
    assert.match(updateOfflineUnverified.decisionBrief.bottomLineJa, /update --live/);

    const cleanCloud = buildCloudDecisionBrief({
      graph: {
        nodes: [{ id: 'n1', kind: 'resource', label: 'bucket' }],
        edges: [],
        findings: [],
        paths: [],
        limitations: [],
      },
      computeMetricsFn: () => ({ overallScore: 100, incomplete: false, unscoped: false }),
    });
    const vulnShield = buildShieldDecisionBrief({
      scannedFiles: 3,
      overallDefenseScore: 68,
      stackSummaries: sampleStacks(),
      strideMatrix: sampleStride(),
      findings: [
        {
          id: 'f-crit',
          ruleId: 'LNG-SEC-001',
          title: 'Leaked key',
          stack: 'supply-chain-secrets',
          severity: 'critical',
          stride: 'Information Disclosure',
          cwe: 'CWE-798',
          owaspAsvs: 'V2',
          filePath: 'src/key.ts',
          line: 1,
          snippetRedacted: '[REDACTED]',
          rootCause: 'Hardcoded secret',
          defensivePatch: 'Use Secret Manager',
          verificationHint: 'Re-run audit',
          source: 'static-rule',
        },
      ],
    });
    const merged = mergeCloudAndShieldDecisionBriefs(cleanCloud, vulnShield);
    assert.equal(merged.scope, 'unified');
    assert.equal(merged.overallTemperature, 'must-fix');
    assert.match(merged.bottomLineJa, /クラウド層 100→100\/100・コード層 68→/);

    assert.deepEqual(parseBaselineScoreData({ overallDefenseScore: 72, findings: [1, 2] }), {
      score: 72,
      findingsCount: 2,
    });
    assert.deepEqual(
      parseBaselineScoreData({
        hygieneScore: 80,
        osvAudit: { vulnerablePackageCount: 1 },
        optimalActions: [{}],
        githubActions: { unpinnedReferences: ['a'] },
      }),
      { score: 80, findingsCount: 3 },
    );
    assert.deepEqual(
      parseBaselineScoreData({ decisionBrief: { beforeScore: 60 }, findings: [{}, {}] }),
      { score: 60, findingsCount: 2 },
    );
    assert.equal(parseBaselineScoreData({ findings: [{ severity: 'high' }] }), undefined);
    assert.equal(parseBaselineScoreData('invalid'), undefined);

    assert.throws(
      () => parseScopedBaseline({ foo: 1 }, { expectedScopes: ['shield'] }),
      /Invalid --baseline JSON/,
    );
    assert.throws(
      () =>
        parseScopedBaseline(
          { overallDefenseScore: 80, stackSummaries: [], findings: [] },
          { expectedScopes: ['update'] },
        ),
      /Baseline scope mismatch/,
    );
  });
});
