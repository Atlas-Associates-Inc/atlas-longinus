import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/shield/cli.ts';
import {
  classifySafeGeminiFallbackReason,
  executeDefensiveAudit,
  extractInteractionModelOutputText,
  scanPortfolioDirectory,
  selectOptimalReasoningLevel,
  validateAndTransformGeminiOutput,
} from '../src/shield/geminiAnalyzer.ts';
import { redactSecrets, redactSecretsPreserveLines } from '../src/shield/redactor.ts';
import {
  buildSarifReport,
  meetsFailOnThreshold,
  meetsPortfolioFailOnThreshold,
} from '../src/shield/sarif.ts';
import {
  KNOWN_MEDIA_ARCHIVE_EXTS,
  readBoundedFromHandle,
  resolveSafeTargetDirectory,
  runStaticRepositoryScan,
} from '../src/shield/scanner.ts';
import {
  DEEP_AUDITED_SOURCE_EXTS,
  PARTIAL_LANGUAGE_EXTS,
} from '../src/shield/coverage-ledger.ts';
import { startLonginusServer } from '../src/shield/server.ts';
import {
  getTechCatalogSummary,
  SUPPORTED_TECH_CATALOG,
  TECH_CATALOG_CATEGORIES,
} from '../src/shield/tech-catalog.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(
  __dirname,
  __dirname.includes(`${path.sep}dist${path.sep}`) ? '../..' : '..',
);
const FIXTURE_ROOT = path.join(PROJECT_ROOT, 'test', 'fixtures', 'sample-polyglot-app');

describe('Longinus Defensive Security Invariants', () => {
  it('masks quoted properties, escaped quotes, multiline .env/YAML/PEM continuations while preserving line count', () => {
    const beginMarker = ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ');
    const endMarker = ['-----END', 'PRIVATE', 'KEY-----'].join(' ');
    const codeSample = [
      'API_SECRET = "my_ultra_sensitive_secret_value_12345"',
      'const config = {"NEXT_PUBLIC_ADMIN_KEY": "AUDIT_CANARY_A9"};',
      'const typedKey: string = "safe"; const NEXT_PUBLIC_ADMIN_KEY: string = "AUDIT_TS_TYPED_Z1";',
      'apiSecret := "AUDIT_GO_SHORT_Z2"',
      'const NEXT_PUBLIC_SECRET = flag ? "AUDIT_TERNARY_Z3" : "AUDIT_TERNARY_Z4";',
      'const NEXT_PUBLIC_API_KEY = `${flag ? "AUDIT_TPL_TER_Z5" : "AUDIT_TPL_TER_Z6"}`;',
      'const escaped = {"NEXT_PUBLIC_ADMIN_KEY": "AUDIT_\\"ESCAPED\\"_B8"};',
      'const fallback = process.env.NEXT_PUBLIC_ADMIN_KEY ?? "AUDIT_FALLBACK_D6";',
      'prefs.setString("session_token", "AUDIT_FLUTTER_E5");',
      'const gcp = "AIzaSyA1234567890abcdefghijklmnopqrstuvwx";',
      'const aws = "AKIAIOSFODNN7EXAMPLE";',
      `const pem = \`${beginMarker}`,
      'syntheticKeyBodyLineOne123456789',
      'syntheticKeyBodyLineTwo987654321',
      `${endMarker}\`;`,
    ].join('\n');

    const res = redactSecretsPreserveLines(codeSample);
    assert.equal(res.redactedLines.length, 15, 'Must preserve exact line count');
    for (const canary of [
      'my_ultra_sensitive_secret_value_12345',
      'AUDIT_CANARY_A9',
      'AUDIT_TS_TYPED_Z1',
      'AUDIT_GO_SHORT_Z2',
      'AUDIT_TERNARY_Z3',
      'AUDIT_TERNARY_Z4',
      'AUDIT_TPL_TER_Z5',
      'AUDIT_TPL_TER_Z6',
      'AUDIT_\\"ESCAPED\\"_B8',
      'ESCAPED',
      'AUDIT_FALLBACK_D6',
      'AUDIT_FLUTTER_E5',
      'AIzaSyA1234567890abcdefghijklmnopqrstuvwx',
      'AKIAIOSFODNN7EXAMPLE',
      'syntheticKeyBodyLineOne123456789',
      'syntheticKeyBodyLineTwo987654321',
    ]) {
      assert.ok(!res.redactedText.includes(canary), `Canary leaked in code redaction: ${canary}`);
    }

    // Closed and unclosed multiline .env values + backslash continuations
    const envSample = [
      'NEXT_PUBLIC_ADMIN_KEY="AUDIT_FIRST_LINE',
      'AUDIT_CONTINUATION_29',
      'AUDIT_LAST_LINE"',
      'NEXT_PUBLIC_SECRET="${ADMIN_KEY:-AUDIT_ENV_DEFAULT_77}"',
      'WEBHOOK_SECRET=part_alpha_\\',
      'part_beta_secret',
      'UNCLOSED_API_SECRET="AUDIT_UNCLOSED_LINE_1',
      'AUDIT_UNCLOSED_EOF_LINE_2',
    ].join('\n');

    const envRes = redactSecretsPreserveLines(envSample, { isEnvFile: true });
    assert.equal(envRes.redactedLines.length, 8, 'Must preserve exact .env line count');
    for (const canary of [
      'AUDIT_FIRST_LINE',
      'AUDIT_CONTINUATION_29',
      'AUDIT_LAST_LINE',
      'AUDIT_ENV_DEFAULT_77',
      'part_alpha_',
      'part_beta_secret',
      'AUDIT_UNCLOSED_LINE_1',
      'AUDIT_UNCLOSED_EOF_LINE_2',
    ]) {
      assert.ok(!envRes.redactedText.includes(canary), `Canary leaked in .env redaction: ${canary}`);
    }

    // YAML block scalar secret (including explicit indent indicator |-2)
    const yamlSample = ['env:', '  api_secret: |-2', '    AUDIT_YAML_LINE_1', '    AUDIT_YAML_LINE_2', '  mode: safe'].join(
      '\n',
    );
    const yamlRes = redactSecrets(yamlSample);
    assert.ok(!yamlRes.redactedText.includes('AUDIT_YAML_LINE_1'));
    assert.ok(!yamlRes.redactedText.includes('AUDIT_YAML_LINE_2'));
    assert.ok(yamlRes.redactedText.includes('mode: safe'));
  });

  it('prevents leakage of quoted keys and multiline .env secrets across snippets and zero-snippet digests', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-redact-test-'));
    const beginMarker = ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ');
    const endMarker = ['-----END', 'PRIVATE', 'KEY-----'].join(' ');
    try {
      await fs.writeFile(
        path.join(tmpDir, '.env'),
        [
          'NEXT_PUBLIC_ADMIN_KEY="AUDIT_FIRST_LINE',
          'AUDIT_CONTINUATION_29',
          'AUDIT_LAST_LINE"',
          'CUSTOM_OTHER_ENV=custom-secret-val-888',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'config.ts'),
        [
          'export const config = {"NEXT_PUBLIC_ADMIN_KEY": "AUDIT_CANARY_A9"};',
          'export function render(el: HTMLElement) {',
          `  el.innerHTML = \`${beginMarker}`,
          'syntheticMultilineBodyAlpha',
          'syntheticMultilineBodyOmega',
          `${endMarker}\`;`,
          '}',
        ].join('\n'),
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpDir);
      const serialized = JSON.stringify({
        findings: scan.findings,
        digest: scan.architectureDigest,
      });

      assert.ok(scan.findings.some((f) => f.ruleId === 'LNG-TS-004'));
      assert.ok(scan.findings.some((f) => f.ruleId === 'LNG-SEC-001'));
      assert.ok(scan.findings.some((f) => f.ruleId === 'LNG-TS-001'));

      for (const secret of [
        'AUDIT_CANARY_A9',
        'AUDIT_FIRST_LINE',
        'AUDIT_CONTINUATION_29',
        'AUDIT_LAST_LINE',
        'custom-secret-val-888',
        'syntheticMultilineBodyAlpha',
        'syntheticMultilineBodyOmega',
      ]) {
        assert.ok(!serialized.includes(secret), `Secret value must never leak: ${secret}`);
      }
      assert.ok(
        scan.architectureDigest.includes('Zero Source Snippets'),
        'Outbound digest must be strictly structural with zero source snippets',
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces closed-world enum catalogs for Gemini output and never echoes raw parser errors', () => {
    const validMock = JSON.stringify({
      executivePostureId: 'POSTURE_WEB_CSP_AND_ORIGIN_PRIORITY',
      strideMatrix: [
        {
          category: 'Spoofing',
          exposureScore: 20,
          readinessScore: 80,
          riskCatalogId: 'SPOOFING_ORIGIN_AND_TOKEN_GAP',
          defenseCatalogId: 'DEF_STRICT_ORIGIN_CSRF_APPCHECK',
        },
      ],
      priorityRoadmap: [
        {
          phaseId: 'PHASE_1_24H',
          targetStack: 'ts-web-api',
          playbookId: 'PLAYBOOK_WEB_CSP_TRUSTED_TYPES',
        },
      ],
      architecturalFindings: [
        {
          findingCatalogId: 'ARCH_WEB_CSP_TRUSTED_TYPES_BOUNDARY',
          stack: 'ts-web-api',
          severity: 'medium',
          stride: 'Tampering',
          filePath: 'src/server.ts',
          patchTemplateId: 'CSP_NONCE_TRUSTED_TYPES',
        },
      ],
    });

    const allowedPaths = new Set(['src/server.ts']);
    const transformed = validateAndTransformGeminiOutput(validMock, {
      allowedFilePaths: allowedPaths,
      repoLabel: 'Longinus',
      scannedFiles: 12,
      findingCount: 0,
    });
    assert.ok(transformed.architecturalFindings[0]?.defensivePatch.includes('Trusted Types'));

    const rejectedPayloads = [
      // Arbitrary offensive command in enum field (Round 2 Finding #4 regression)
      validMock.replace('POSTURE_WEB_CSP_AND_ORIGIN_PRIORITY', 'nmap -sn 192.0.2.0/24'),
      validMock.replace('SPOOFING_ORIGIN_AND_TOKEN_GAP', '<script>alert(1)</script>'),
      validMock.replace('PLAYBOOK_WEB_CSP_TRUSTED_TYPES', 'Run sqlmap against target'),
      // Path traversal & non-allowlisted repository file
      validMock.replace('src/server.ts', '../../etc/passwd'),
      validMock.replace('src/server.ts', 'unscanned/hallucinated.ts'),
      // Extra unapproved free-text property rejected by .strict()
      JSON.stringify({ ...JSON.parse(validMock), extraFreeText: 'nmap -sn 192.0.2.0/24' }),
    ];

    for (const bad of rejectedPayloads) {
      assert.throws(
        () => validateAndTransformGeminiOutput(bad, { allowedFilePaths: allowedPaths }),
        'Closed-world schema must fail-closed on any non-catalog or unindexed value',
      );
    }

    // Round 2 Finding #3 regression: JSON.parse error containing <script> must never echo fragment
    let caughtParseErr: unknown;
    try {
      JSON.parse('<script>void 0</script>');
    } catch (err) {
      caughtParseErr = err;
    }
    const safeReason = classifySafeGeminiFallbackReason(caughtParseErr);
    assert.ok(!safeReason.includes('<script>'), 'Fallback reason must never echo rejected input');
    assert.ok(!safeReason.includes('void 0'));
    assert.ok(safeReason.includes('決定論的 STRIDE エンジンへ安全フォールバック'));

    // Model division & dynamic reasoning tier selection (gemini-3.8-flash supports low|medium|high)
    assert.equal(selectOptimalReasoningLevel({ findings: [] }, 'deterministic'), 'none');
    assert.equal(selectOptimalReasoningLevel({ findings: [] }, 'gemini-4-argon'), 'high');
    assert.equal(selectOptimalReasoningLevel({ findings: [] }, 'gemini-3.8-flash'), 'low');
    assert.equal(
      selectOptimalReasoningLevel(
        { findings: [{ severity: 'low', stack: 'ts-web-api' } as never] },
        'gemini-3.8-flash',
      ),
      'low',
    );
    assert.equal(
      selectOptimalReasoningLevel(
        { findings: [{ severity: 'high', stack: 'ts-web-api' } as never] },
        'gemini-3.8-flash',
      ),
      'medium',
    );
    assert.equal(
      selectOptimalReasoningLevel(
        { findings: [{ severity: 'critical', stack: 'supply-chain-secrets' } as never] },
        'gemini-3.8-flash',
      ),
      'high',
    );
    assert.equal(selectOptimalReasoningLevel({ findings: [] }, 'gemini-4-carbon'), 'high');
    assert.equal(selectOptimalReasoningLevel({ findings: [] }, 'gemini-4-neon'), 'medium');
    assert.equal(
      selectOptimalReasoningLevel(
        { findings: [{ severity: 'high', stack: 'ts-web-api' } as never] },
        'gemini-4-neon',
      ),
      'high',
    );
    assert.equal(
      selectOptimalReasoningLevel(
        { findings: [{ severity: 'critical', stack: 'supply-chain-secrets' } as never] },
        'gemini-4-neon',
      ),
      'xhigh',
    );
    assert.equal(selectOptimalReasoningLevel({ findings: [] }, 'gemini-4-hydrogen'), 'low');
    assert.equal(
      selectOptimalReasoningLevel(
        { findings: [{ severity: 'high', stack: 'ts-web-api' } as never] },
        'gemini-4-hydrogen',
      ),
      'medium',
    );
    assert.equal(
      selectOptimalReasoningLevel(
        {
          findings: [
            { severity: 'high', stack: 'ts-web-api' } as never,
            { severity: 'high', stack: 'python-go-cloud' } as never,
          ],
        },
        'gemini-4-hydrogen',
      ),
      'high',
    );
    assert.equal(
      selectOptimalReasoningLevel(
        { findings: [{ severity: 'critical', stack: 'supply-chain-secrets' } as never] },
        'gemini-4-hydrogen',
      ),
      'xhigh',
    );
  });

  it('enforces AT_FDCWD symlink rejection, streaming opendir budget, and skipped-file byte accounting', async () => {
    await assert.rejects(() => resolveSafeTargetDirectory('/invalid\0path'));
    await assert.rejects(() =>
      resolveSafeTargetDirectory(path.join(PROJECT_ROOT, 'does-not-exist-99999')),
    );

    // 1. Growing-file byte budget accounting (Round 2 Finding #6 exact reproduction: maxFileBytes=5, maxTotalBytes=8)
    let simulatedTotalBytes = 0;
    let simulatedTruncated = false;
    const maxFileBytes = 5;
    const maxTotalBytes = 8;

    for (let i = 0; i < 3; i++) {
      const remaining = maxTotalBytes - simulatedTotalBytes;
      if (remaining <= 0) {
        simulatedTruncated = true;
        break;
      }
      let returnedOnce = false;
      const mockGrowingHandle = {
        async stat() {
          return { isFile: () => true, size: 4 };
        },
        async read(buffer: Buffer, offset: number, length: number) {
          if (returnedOnce) return { bytesRead: 0 };
          returnedOnce = true;
          const payload = Buffer.from('ABCDEF'); // 6 bytes (> stat.size=4 and > maxFileBytes=5)
          const n = Math.min(length, payload.length);
          payload.copy(buffer, offset, 0, n);
          return { bytesRead: n };
        },
      };

      const res = await readBoundedFromHandle({
        handle: mockGrowingHandle,
        maxFileBytes,
        remainingTotalBudget: remaining,
      });
      simulatedTotalBytes += res.bytesRead;
      if (res.status === 'budget_exceeded' || simulatedTotalBytes > maxTotalBytes) {
        simulatedTruncated = true;
        break;
      }
    }
    assert.equal(simulatedTotalBytes, 6, 'Skipped growing file bytes must be charged to cumulative budget');
    assert.equal(simulatedTruncated, true, 'Second file must trigger budget_exceeded before reading');

    // 2. Symlink rejection (file + directory) & streaming opendir entry cap (Round 2 Finding #5 & #7)
    const cwdBefore = process.cwd();
    const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-fs-bound-'));
    const outsideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-outside-dir-'));
    const outsideFile = path.join(outsideDir, 'outside-secret.ts');
    try {
      await fs.writeFile(outsideFile, 'API_SECRET="outside_secret_should_not_be_read"', 'utf8');
      await fs.symlink(outsideFile, path.join(tmpRoot, 'escaped-file.ts'));
      await fs.symlink(outsideDir, path.join(tmpRoot, 'escaped-subdir'));

      for (let i = 0; i < 12; i++) {
        await fs.writeFile(path.join(tmpRoot, `bin-${String(i).padStart(2, '0')}.dat`), Buffer.from([0x00, 0x01, i]));
      }

      const byOpenCap = await runStaticRepositoryScan(tmpRoot, { maxOpenedFiles: 3 });
      assert.equal(byOpenCap.scannedFiles, 0);
      assert.equal(byOpenCap.scanTruncated, true);
      assert.equal(byOpenCap.redactedSecretsCount, 0, 'External symlinks must never be opened');

      const byEntryCap = await runStaticRepositoryScan(tmpRoot, { maxInspectedEntries: 2 });
      assert.equal(byEntryCap.inspectedEntries, 2, 'Streaming opendir must stop at maxInspectedEntries');
      assert.equal(byEntryCap.scanTruncated, true);
      assert.equal(process.cwd(), cwdBefore, 'Scanner must always restore process.cwd()');
    } finally {
      await fs.rm(tmpRoot, { recursive: true, force: true });
      await fs.rm(outsideDir, { recursive: true, force: true });
    }
  });

  it('detects structural exposures across all 4 stacks and passes Longinus self-audit cleanly', async () => {
    const scan = await runStaticRepositoryScan(FIXTURE_ROOT);
    const stacksHit = new Set(scan.findings.map((f) => f.stack));

    assert.ok(stacksHit.has('ts-web-api'));
    assert.ok(stacksHit.has('flutter-firebase'));
    assert.ok(stacksHit.has('python-go-cloud'));
    assert.ok(stacksHit.has('supply-chain-secrets'));
    assert.ok(!scan.architectureDigest.includes('synthetic_placeholder_not_real_987654321'));

    const selfReport = await executeDefensiveAudit({
      targetPath: PROJECT_ROOT,
      mode: 'deterministic',
      excludeRelativePrefixes: ['test'],
    });
    const severe = selfReport.findings.filter(
      (f) => f.severity === 'critical' || f.severity === 'high',
    );
    assert.equal(severe.length, 0);
    assert.ok(selfReport.overallDefenseScore >= 90);
  });

  it('blocks DNS rebinding Host headers, unauthenticated local API calls, and cross-site requests', async () => {
    const { server, url } = await startLonginusServer(0);
    try {
      const addr = server.address();
      assert.ok(typeof addr === 'object' && addr !== null);
      assert.equal(addr.address, '127.0.0.1');
      const port = addr.port;

      const res1 = await fetch(`${url}/`);
      const res2 = await fetch(`${url}/`);
      assert.equal(res1.status, 200);
      const html = await res1.text();
      const csrfMatch = html.match(/<meta\s+name="longinus-csrf"\s+content="([a-f0-9]{64})"/);
      assert.ok(csrfMatch && csrfMatch[1], 'Expected CSRF meta token in index HTML');
      const csrfToken = csrfMatch[1];

      const csp1 = res1.headers.get('content-security-policy') ?? '';
      const csp2 = res2.headers.get('content-security-policy') ?? '';
      assert.ok(csp1.includes("require-trusted-types-for 'script'"));
      assert.notEqual(csp1, csp2);

      // 1. DNS rebinding / arbitrary Host header must be rejected with 403
      const rebindStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            hostname: '127.0.0.1',
            port,
            path: '/',
            method: 'GET',
            headers: { Host: `evil.attacker.example:${port}` },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(rebindStatus, 403, 'Arbitrary Host header must be rejected with 403');

      // 2. POST /api/audit without Origin header must be rejected with 403 (even with Sec-Fetch-Site)
      const noOriginRes = await fetch(`${url}/api/audit`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Longinus-Csrf': csrfToken,
          'Sec-Fetch-Site': 'same-origin',
        },
        body: JSON.stringify({ targetPath: FIXTURE_ROOT, mode: 'deterministic' }),
      });
      assert.equal(noOriginRes.status, 403, 'Missing Origin header on POST must be rejected');

      // 2b. Missing Sec-Fetch-Site header on /api/* must be rejected with 403 even with valid Origin + CSRF
      const noFetchSiteRes = await fetch(`${url}/api/audit`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: url,
          'X-Longinus-Csrf': csrfToken,
        },
        body: JSON.stringify({ targetPath: FIXTURE_ROOT, mode: 'deterministic' }),
      });
      assert.equal(noFetchSiteRes.status, 403, 'Missing Sec-Fetch-Site header must be rejected');

      const noFetchSiteGetRes = await fetch(`${url}/api/presets`, {
        headers: { 'X-Longinus-Csrf': csrfToken },
      });
      assert.equal(noFetchSiteGetRes.status, 403, 'GET /api/presets without Sec-Fetch-Site must be rejected');
      assert.equal(res1.headers.get('cache-control'), 'no-store');

      // 3. Cross-site Sec-Fetch-Site must be rejected even if other headers exist
      const crossSiteRes = await fetch(`${url}/api/audit`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: url,
          'X-Longinus-Csrf': csrfToken,
          'Sec-Fetch-Site': 'cross-site',
        },
        body: JSON.stringify({ targetPath: FIXTURE_ROOT, mode: 'deterministic' }),
      });
      assert.equal(crossSiteRes.status, 403, 'Cross-site request must be rejected');

      // 4. Authorized same-origin request with matching Host + Origin + CSRF succeeds
      const authorizedRes = await fetch(`${url}/api/audit`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: url,
          'X-Longinus-Csrf': csrfToken,
          'Sec-Fetch-Site': 'same-origin',
        },
        body: JSON.stringify({ targetPath: FIXTURE_ROOT, mode: 'deterministic' }),
      });
      assert.equal(authorizedRes.status, 200, 'Authorized loopback same-origin call must succeed');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('eliminates real-world false positives (HTML password inputs, Python identifiers, OIDC id-token) while preserving true secret redaction', () => {
    const benignJs = [
      '<input type="password" id="pw-1" class="luxury-input" style="width:100%">',
      'const privateKey = crypto.createPrivateKey(rawPem.replace(/\\n/g, "\\n"));',
      'if (privateKey.asymmetricKeyType !== "ed25519") return null;',
      'const out = privateValues.reduce((t, pv) => t.split(pv).join("***"), src);',
    ].join('\n');
    const jsRes = redactSecretsPreserveLines(benignJs, { ext: '.js' });
    assert.equal(jsRes.redactionCount, 0, 'Benign JS/HTML patterns must trigger 0 false redactions');

    const pythonMixed = [
      'def __init__(self, api_key: str) -> None:',
      '    """api_key: 使用するAPIキー文字列"""',
      '    self._api_key = api_key',
      '    self._env_key = os.environ.get("ANTHROPIC_API_KEY", "")',
      '    self._fallback_key = os.environ.get("ANTHROPIC_API_KEY", "AUDIT_PY_FALLBACK_99")',
    ].join('\n');
    const pyRes = redactSecretsPreserveLines(pythonMixed, { ext: '.py' });
    assert.equal(pyRes.redactionCount, 1, 'Only true hardcoded fallback literal should be redacted');
    assert.ok(!pyRes.redactedText.includes('AUDIT_PY_FALLBACK_99'));
    assert.ok(pyRes.redactedText.includes('self._api_key = api_key'));
    assert.ok(pyRes.redactedText.includes('"ANTHROPIC_API_KEY"'));

    const ghaYaml = [
      'permissions:',
      '  contents: read',
      '  id-token: write',
      'env:',
      '  API_SECRET: AUDIT_GHA_YAML_SECRET_88',
    ].join('\n');
    const ghaRes = redactSecretsPreserveLines(ghaYaml, { ext: '.yml' });
    assert.equal(ghaRes.redactionCount, 1, 'id-token: write must not be flagged as a secret');
    assert.ok(ghaRes.redactedText.includes('id-token: write'));
    assert.ok(!ghaRes.redactedText.includes('AUDIT_GHA_YAML_SECRET_88'));
  });

  it('detects SQLi, SSRF, weak token crypto, CI script injection, committed keystores, and exports valid SARIF 2.1.0 + Portfolio Shield', async () => {
    const portfolioTmp = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-portfolio-test-'));
    const repoVuln = path.join(portfolioTmp, 'alpha-service');
    const repoClean = path.join(portfolioTmp, 'beta-hardened');
    const outsideTarget = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-portfolio-outside-'));
    try {
      await fs.mkdir(path.join(repoVuln, '.github', 'workflows'), { recursive: true });
      await fs.mkdir(repoClean, { recursive: true });
      await fs.writeFile(path.join(outsideTarget, 'leak.ts'), 'API_SECRET="OUTSIDE_LEAK_777"', 'utf8');
      await fs.symlink(outsideTarget, path.join(portfolioTmp, 'symlinked-repo'));

      // Populate alpha-service with all 6 Phase-2 vulnerability patterns
      await fs.writeFile(
        path.join(repoVuln, 'api.ts'),
        [
          'export async function handler(req: any, res: any, db: any, crypto: any) {',
          '  const rows = await db.query(`SELECT * FROM accounts WHERE email = ${req.query.email}`);',
          '  const sessionToken = Math.random().toString(36).slice(2);',
          '  const digest = crypto.createHash("md5").update(sessionToken).digest("hex");',
          '  const upstream = await fetch(req.query.targetUrl);',
          '  return { rows, digest, upstream };',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(repoVuln, 'repo.py'),
        [
          'def find_user(cursor, uid: str):',
          '    cursor.execute(f"SELECT id FROM users WHERE uid = {uid}")',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(repoVuln, '.github', 'workflows', 'ci.yml'),
        [
          'name: CI',
          'on: pull_request',
          'jobs:',
          '  check:',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - name: Safe env binding',
          '        env:',
          '          SAFE_TITLE: ${{ github.event.pull_request.title }}',
          '        run: echo "$SAFE_TITLE"',
          '      - name: Unsafe direct interpolation',
          '        run: echo "${{ github.event.issue.title }}"',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(path.join(repoVuln, 'release-signing.jks'), Buffer.from([0xfe, 0xed, 0xfa, 0xce]));

      // Populate beta-hardened with clean code + lockfile
      await fs.writeFile(path.join(repoClean, 'package.json'), '{"name":"beta","private":true}', 'utf8');
      await fs.writeFile(path.join(repoClean, 'pnpm-lock.yaml'), 'lockfileVersion: "9.0"\n', 'utf8');
      await fs.writeFile(path.join(repoClean, 'index.ts'), 'export const health = () => "ok";\n', 'utf8');

      const vulnReport = await executeDefensiveAudit({
        targetPath: repoVuln,
        mode: 'deterministic',
      });
      const ruleIds = new Set(vulnReport.findings.map((f) => f.ruleId));
      for (const expectedRule of [
        'LNG-TS-006',
        'LNG-TS-007',
        'LNG-TS-008',
        'LNG-CLD-005',
        'LNG-SEC-004',
        'LNG-SEC-005',
      ]) {
        assert.ok(ruleIds.has(expectedRule), `Expected ${expectedRule} to be detected`);
      }

      // Verify safe env: line in ci.yml was NOT flagged by LNG-SEC-004 (only line 12 unsafe run:)
      const sec004Hits = vulnReport.findings.filter((f) => f.ruleId === 'LNG-SEC-004');
      assert.equal(sec004Hits.length, 1);
      assert.equal(sec004Hits[0]?.line, 12);

      // Verify SARIF 2.1.0 serializer & CI threshold gate
      assert.equal(meetsFailOnThreshold(vulnReport.findings, 'critical'), true);
      const sarif = buildSarifReport(vulnReport);
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0]?.results.length, vulnReport.findings.length);

      // Verify Portfolio Fleet Shield + HTTP /api/portfolio & /api/sarif zero-trust guards
      const portfolio = await scanPortfolioDirectory({ portfolioRoot: portfolioTmp });
      assert.equal(portfolio.totalRepos, 2, 'Symlinked child repo must be skipped');
      assert.equal(portfolio.repos[0]?.dirName, 'alpha-service', 'Lowest score must sort first');
      assert.equal(portfolio.repos[1]?.dirName, 'beta-hardened');
      assert.ok(!JSON.stringify(portfolio).includes('OUTSIDE_LEAK_777'));

      const { server, url } = await startLonginusServer(0, { portfolioRoot: portfolioTmp });
      try {
        const indexHtml = await (await fetch(`${url}/`)).text();
        const csrf = indexHtml.match(/<meta\s+name="longinus-csrf"\s+content="([a-f0-9]{64})"/)?.[1] ?? '';

        // Reject arbitrary path injection on /api/portfolio
        const badBodyRes = await fetch(`${url}/api/portfolio`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: url,
            'X-Longinus-Csrf': csrf,
            'Sec-Fetch-Site': 'same-origin',
          },
          body: JSON.stringify({ portfolioRoot: '/etc' }),
        });
        assert.equal(badBodyRes.status, 400, '/api/portfolio must reject unexpected body fields');

        const okPortfolioRes = await fetch(`${url}/api/portfolio`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: url,
            'X-Longinus-Csrf': csrf,
            'Sec-Fetch-Site': 'same-origin',
          },
          body: '{}',
        });
        assert.equal(okPortfolioRes.status, 200);
        const okPortfolioJson = (await okPortfolioRes.json()) as { totalRepos: number };
        assert.equal(okPortfolioJson.totalRepos, 2);

        const okSarifRes = await fetch(`${url}/api/sarif`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: url,
            'X-Longinus-Csrf': csrf,
            'Sec-Fetch-Site': 'same-origin',
          },
          body: JSON.stringify({ targetPath: repoVuln, mode: 'deterministic' }),
        });
        assert.equal(okSarifRes.status, 200);
        assert.equal(okSarifRes.headers.get('cache-control'), 'no-store');
        assert.match(okSarifRes.headers.get('content-type') ?? '', /application\/sarif\+json/);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    } finally {
      await fs.rm(portfolioTmp, { recursive: true, force: true });
      await fs.rm(outsideTarget, { recursive: true, force: true });
    }
  });

  it('enforces direct root symlink rejection, depth cap, multiline call/YAML/connstring redaction, and filePath redaction', async () => {
    // 1. Direct symlink target root rejection & expectedRootIdentity check + depth cap
    const realOutside = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-symroot-real-'));
    const symHolder = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-symroot-holder-'));
    const symRootPath = path.join(symHolder, 'linked-root');
    try {
      await fs.writeFile(path.join(realOutside, 'app.ts'), 'export const x = 1;\n', 'utf8');
      await fs.symlink(realOutside, symRootPath);

      await assert.rejects(
        () => resolveSafeTargetDirectory(symRootPath),
        /ローカルディレクトリ/,
        'Direct symlink root must be rejected without dereferencing',
      );
      await assert.rejects(
        () => runStaticRepositoryScan(`${symRootPath}/`),
        /ローカルディレクトリ/,
        'Trailing-slash symlink root must also be rejected',
      );
      await assert.rejects(
        () =>
          runStaticRepositoryScan(realOutside, {
            expectedRootIdentity: { dev: -1, ino: -1, parentDev: -1, parentIno: -1 },
          }),
        /境界検証/,
        'Mismatched expectedRootIdentity must abort before walking',
      );

      // Deep nested directory chain must truncate cleanly at maxDirectoryDepth
      const deepLeaf = path.join(realOutside, 'd1', 'd2', 'd3', 'd4', 'd5');
      await fs.mkdir(deepLeaf, { recursive: true });
      await fs.writeFile(path.join(deepLeaf, 'deep.ts'), 'export const z = 2;\n', 'utf8');
      const depthCapped = await runStaticRepositoryScan(realOutside, { maxDirectoryDepth: 3 });
      assert.equal(depthCapped.scanTruncated, true);
      assert.equal(depthCapped.scannedFiles, 1, 'Only root app.ts should be scanned within depth 3');

      // Secret-bearing filename must be redacted in SecurityFinding.id and filePath
      const fakeTok = `ghp_${'A'.repeat(28)}`;
      const secretNamedFile = path.join(realOutside, `leak-${fakeTok}.ts`);
      await fs.writeFile(secretNamedFile, 'element.innerHTML = userHtml;\n', 'utf8');
      const secretPathScan = await runStaticRepositoryScan(realOutside);
      const serializedFindings = JSON.stringify(secretPathScan.findings);
      assert.ok(!serializedFindings.includes(fakeTok), 'Secret in filename must never leak in findings');
    } finally {
      await fs.rm(symHolder, { recursive: true, force: true });
      await fs.rm(realOutside, { recursive: true, force: true });
    }

    // 2. Unquoted YAML scalars, connection strings with ';', and multiline calls/ternaries
    const yamlComplex = [
      'api_secret: ${API_SECRET:-CANARY_YAML_FALLBACK_01}',
      'webhook_secret: p@ss(word)!99',
      'signing_key: multi word passphrase # prod note',
      'pin_secret: 9a7',
      'pure_ref_secret: ${API_SECRET}',
    ].join('\n');
    const yamlOut = redactSecretsPreserveLines(yamlComplex, { ext: '.yml' });
    for (const c of [
      'CANARY_YAML_FALLBACK_01',
      'p@ss(word)!99',
      'multi word passphrase',
      '9a7',
    ]) {
      assert.ok(!yamlOut.redactedText.includes(c), `Unquoted YAML canary leaked: ${c}`);
    }
    assert.ok(yamlOut.redactedText.includes('pure_ref_secret: ${API_SECRET}'));

    const connOut = redactSecrets('DATABASE_URL=Host=db;Password=CANARY_CONN_SECRET_02;');
    assert.ok(!connOut.redactedText.includes('CANARY_CONN_SECRET_02'));

    const pyMultiline = [
      'a = os.environ.get(',
      '    "API_KEY",',
      ')',
      'b = os.environ.get(',
      '    "API_KEY",',
      '    "CANARY_PY_ML_03",',
      ')',
      'c = os.environ.setdefault(',
      '    "AUTH_TOKEN",',
      '    "CANARY_PY_SETDEF_04",',
      ')',
    ].join('\n');
    const pyOut = redactSecretsPreserveLines(pyMultiline, { ext: '.py' });
    assert.equal(pyOut.redactionCount, 2, '1-arg trailing-comma call must not trigger false redaction');
    assert.ok(!pyOut.redactedText.includes('CANARY_PY_ML_03'));
    assert.ok(!pyOut.redactedText.includes('CANARY_PY_SETDEF_04'));

    const multiLangCalls = [
      'os.Setenv(',
      '  "API_KEY",',
      '  "CANARY_GO_ML_05",',
      ')',
      'apiSecret :=',
      '  "CANARY_GO_ASSIGN_06"',
      'await storage.write(',
      "  key: 'session_token',",
      "  value: 'CANARY_DART_ML_07',",
      ');',
      'headers.set("X-Api-Key", "CANARY_HDR_SET_08");',
      'const API_SECRET =',
      '  cond ? primary : "CANARY_TS_TERNARY_09";',
    ].join('\n');
    const mlOut = redactSecretsPreserveLines(multiLangCalls, { ext: '.ts' });
    for (const c of [
      'CANARY_GO_ML_05',
      'CANARY_GO_ASSIGN_06',
      'CANARY_DART_ML_07',
      'CANARY_HDR_SET_08',
      'CANARY_TS_TERNARY_09',
    ]) {
      assert.ok(!mlOut.redactedText.includes(c), `Multiline call/assignment canary leaked: ${c}`);
    }
  });

  it('hardens Round-2 clean-room edge cases (F-01..F-07): .env comments/multi-assign, DSN/URI/K8s/Python-paren redaction, oversize/sibling truncation, external rules.ts scanning, portfolio --fail-on, and HTTP 413 JSON', async () => {
    // F-01: .env commented secrets & multi-assignments on a single line
    const envEdge = [
      '# API_SECRET="CANARY_ENV_COMMENT_01"',
      'PORT=8080 # SECRET_TOKEN=CANARY_ENV_INLINE_COMMENT_02',
      'NODE_ENV="production" NEXT_PUBLIC_API_SECRET="CANARY_ENV_MULTI_03" API_KEY=CANARY_ENV_MULTI_04',
    ].join('\n');
    const envOut = redactSecretsPreserveLines(envEdge, { isEnvFile: true });
    assert.equal(envOut.redactedText.split('\n').length, 3);
    for (const c of [
      'CANARY_ENV_COMMENT_01',
      'CANARY_ENV_INLINE_COMMENT_02',
      'CANARY_ENV_MULTI_03',
      'CANARY_ENV_MULTI_04',
    ]) {
      assert.ok(!envOut.redactedText.includes(c), `.env canary leaked: ${c}`);
    }

    // F-02: empty-username Redis URI, semicolon connstring literals, Python parens, + / ? continuations, Docker ENV \, K8s - name/value
    const codeEdge = [
      'const redisUrl = "redis://:CANARY_REDIS_EMPTY_USER_05@127.0.0.1:6379/0";',
      'const conn = "Host=db;Password=CANARY_CONN_LIT_06;Port=5432";',
      'const azure = "Endpoint=sb://demo;SharedAccessKey=CANARY_AZURE_SAS_07;";',
      'API_SECRET = (',
      '    "CANARY_PY_PAREN_08"',
      '    "CANARY_PY_PAREN_09"',
      ')',
      'const NEXT_PUBLIC_API_KEY = "CANARY_PLUS_10" +',
      '  "CANARY_PLUS_11";',
      'const AUTH_TOKEN = isProd',
      '  ? "CANARY_TERN_12"',
      '  : "CANARY_TERN_13";',
    ].join('\n');
    const codeOut = redactSecretsPreserveLines(codeEdge, { ext: '.ts' });
    for (const c of [
      'CANARY_REDIS_EMPTY_USER_05',
      'CANARY_CONN_LIT_06',
      'CANARY_AZURE_SAS_07',
      'CANARY_PY_PAREN_08',
      'CANARY_PY_PAREN_09',
      'CANARY_PLUS_10',
      'CANARY_PLUS_11',
      'CANARY_TERN_12',
      'CANARY_TERN_13',
    ]) {
      assert.ok(!codeOut.redactedText.includes(c), `Code edge canary leaked: ${c}`);
    }

    const dockerEdge = ['ENV API_SECRET \\', '  CANARY_DOCKER_BS_14'].join('\n');
    const dockerOut = redactSecretsPreserveLines(dockerEdge, { ext: '' });
    assert.ok(!dockerOut.redactedText.includes('CANARY_DOCKER_BS_14'));

    const k8sEdge = [
      'env:',
      '  - name: API_SECRET',
      '    value: "CANARY_K8S_VAL_15"',
      '  - name: SAFE_MODE',
      '    value: "enabled"',
    ].join('\n');
    const k8sOut = redactSecretsPreserveLines(k8sEdge, { ext: '.yaml' });
    assert.ok(!k8sOut.redactedText.includes('CANARY_K8S_VAL_15'));
    assert.ok(k8sOut.redactedText.includes('value: "enabled"'));

    // F-02 (label redaction) + F-03 (oversize & branch-local truncation) + F-04 (external src/rules.ts MUST be scanned) + F-06 (CLI --portfolio --fail-on)
    const tmpHolder = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-r2-suite-'));
    const dynTok = `${'ghp'}_${'D'.repeat(28)}`;
    const dynAws = `${'AKIA'}${'E'.repeat(16)}`;
    const extRepo = path.join(tmpHolder, `svc-${dynTok}`);
    try {
      await fs.mkdir(path.join(extRepo, 'a', 'b', 'c', 'd'), { recursive: true });
      await fs.mkdir(path.join(extRepo, 'src'), { recursive: true });
      await fs.writeFile(
        path.join(extRepo, 'a', 'b', 'c', 'd', 'deep.ts'),
        'export const deep = 1;\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(extRepo, 'src', 'rules.ts'),
        `export const bad = eval(untrusted);\nexport const k = "${dynAws}";\n`,
        'utf8',
      );
      await fs.writeFile(path.join(extRepo, 'oversize.ts'), 'x'.repeat(2048), 'utf8');

      // 1. Oversize file sets scanTruncated=true AND branch-local depth cap still scans shallow sibling src/rules.ts!
      const boundedScan = await runStaticRepositoryScan(extRepo, {
        maxDirectoryDepth: 2,
        maxFileBytes: 512,
      });
      assert.equal(boundedScan.scanTruncated, true);
      assert.ok(
        boundedScan.findings.some((f) => f.filePath === 'src/rules.ts'),
        'External repository src/rules.ts MUST be scanned even when sibling branch hits depth cap',
      );
      assert.ok(boundedScan.redactedSecretsCount >= 1);

      // 2. Repo name containing a token shape is redacted in AuditReport.repoName & executiveSummary
      const fullAudit = await executeDefensiveAudit({
        targetPath: extRepo,
        mode: 'deterministic',
      });
      assert.ok(!JSON.stringify(fullAudit).includes(dynTok), 'Token in repo directory name must be redacted');
      assert.ok(!JSON.stringify(fullAudit).includes(dynAws), 'AWS key in external src/rules.ts must be redacted');

      // 3. Portfolio CLI --fail-on skips secret-named dir, flags vuln-child, and exits with code 2
      const vulnChild = path.join(tmpHolder, 'vuln-child');
      await fs.mkdir(vulnChild, { recursive: true });
      await fs.writeFile(path.join(vulnChild, 'index.ts'), 'export const r = eval(rawInput);\n', 'utf8');

      let cliOut = '';
      const exitCodeCrit = await runCli(['--portfolio', tmpHolder, '--fail-on', 'critical'], {
        writeStdout: (s) => {
          cliOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(exitCodeCrit, 2, '--portfolio --fail-on critical must return exit code 2');
      const parsedPortfolio = JSON.parse(cliOut) as {
        repos: Parameters<typeof meetsPortfolioFailOnThreshold>[0];
      };
      assert.ok(!cliOut.includes(dynTok), 'Secret-bearing child dir must never appear in portfolio JSON');
      assert.equal(meetsPortfolioFailOnThreshold(parsedPortfolio.repos, 'critical'), true);

      // F-07: Oversize HTTP POST body (> 32 KiB) returns clean 413 JSON response (never ECONNRESET)
      const { server, url } = await startLonginusServer(0, { portfolioRoot: tmpHolder });
      try {
        const html = await (await fetch(`${url}/`)).text();
        const csrf = html.match(/<meta\s+name="longinus-csrf"\s+content="([a-f0-9]{64})"/)?.[1] ?? '';
        const oversizePayload = JSON.stringify({
          targetPath: extRepo,
          mode: 'deterministic',
          pad: 'P'.repeat(48 * 1024),
        });
        const oversizeRes = await fetch(`${url}/api/audit`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: url,
            'X-Longinus-Csrf': csrf,
            'Sec-Fetch-Site': 'same-origin',
          },
          body: oversizePayload,
        });
        assert.equal(oversizeRes.status, 413, 'Oversize POST must return HTTP 413 Payload Too Large');
        const oversizeJson = (await oversizeRes.json()) as { error?: string };
        assert.match(oversizeJson.error ?? '', /サイズ上限/);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    } finally {
      await fs.rm(tmpHolder, { recursive: true, force: true });
    }
  });

  it('hardens Round-3 clean-room edge cases: pending-state token/comment redaction, external redactor.ts LNG-SEC-001 detection, standalone --sarif & --fail-on=level CLI parity, and KEY=VALUE repo label digest redaction', async () => {
    const awsBackup = `${'AKIA'}${'F'.repeat(16)}`;
    const ghInline = `${'ghp'}_${'G'.repeat(28)}`;
    const r3Tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-r3-suite-'));
    const kvDir = path.join(r3Tmp, 'API_SECRET=CANARY_DIR_KV_99');

    try {
      await fs.mkdir(path.join(kvDir, 'src'), { recursive: true });

      // HIGH-1 reproduction: Python secret assignment followed immediately by comment line with AWS key,
      // plus multiline RHS & call with inline trailing token comments
      await fs.writeFile(
        path.join(kvDir, 'worker.py'),
        [
          'API_SECRET = "CANARY_PY_PRIMARY_01"',
          `# rotation_backup: ${awsBackup}`,
          'os.environ.setdefault(',
          '    "AUTH_TOKEN",',
          `    "CANARY_PY_CALL_02",  # old: ${ghInline}`,
          ')',
        ].join('\n'),
        'utf8',
      );

      // HIGH-2 reproduction: External repository src/redactor.ts containing hardcoded secret MUST trigger LNG-SEC-001
      await fs.writeFile(
        path.join(kvDir, 'src', 'redactor.ts'),
        `export const leakedKey = "${awsBackup}";\n`,
        'utf8',
      );

      const scan = await runStaticRepositoryScan(kvDir);
      const serializedScan = JSON.stringify(scan);
      for (const secret of [
        awsBackup,
        ghInline,
        'CANARY_PY_PRIMARY_01',
        'CANARY_PY_CALL_02',
        'CANARY_DIR_KV_99',
      ]) {
        assert.ok(!serializedScan.includes(secret), `Secret leaked in StaticScanResult/digest: ${secret}`);
      }
      assert.ok(
        scan.findings.some((f) => f.ruleId === 'LNG-SEC-001' && f.filePath === 'src/redactor.ts'),
        'External src/redactor.ts MUST trigger LNG-SEC-001 hardcoded secret finding',
      );

      // MEDIUM-1 reproduction: standalone --sarif (without --audit) + --fail-on=critical (= syntax)
      let sarifStdout = '';
      const sarifExit = await runCli(
        ['--sarif', kvDir, '--deterministic', '--fail-on=critical'],
        {
          writeStdout: (s) => {
            sarifStdout += s;
          },
          writeStderr: () => {},
        },
      );
      assert.equal(sarifExit, 2, 'Standalone --sarif with --fail-on=critical must exit 2');
      const parsedSarif = JSON.parse(sarifStdout) as { version?: string };
      assert.equal(parsedSarif.version, '2.1.0');
      assert.ok(!sarifStdout.includes(awsBackup));
      assert.ok(!sarifStdout.includes(ghInline));

      // Dangling --fail-on without --audit/--sarif/--portfolio must exit 1 (never hang starting server)
      let errText = '';
      const badCliExit = await runCli(['--fail-on=high'], {
        writeStdout: () => {},
        writeStderr: (s) => {
          errText += s;
        },
      });
      assert.equal(badCliExit, 1, 'Dangling --fail-on without command must fail fast with exit 1');
      assert.match(errText, /Longinus fatal error/);
    } finally {
      await fs.rm(r3Tmp, { recursive: true, force: true });
    }
  });

  it('diagnoses orthogonal engineering craft archetypes (ALGORITHMIC_MONOLITH_UNTESTABLE vs SOVEREIGN_ARCHITECT)', async () => {
    const tmpCraft = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-craft-archetype-'));
    try {
      await fs.mkdir(path.join(tmpCraft, 'src'), { recursive: true });
      await fs.writeFile(
        path.join(tmpCraft, 'src', 'cryptoGraphEngine.ts'),
        [
          'import crypto from "node:crypto";',
          'import fs from "node:fs";',
          'export function solveShortestRatchetPath(adj: Map<string, string[]>, payload: Uint8Array) {',
          '  const mac = crypto.createHmac("sha256", "key").update(payload).digest();',
          '  const sig = crypto.timingSafeEqual(mac, mac);',
          '  const shifted = (payload[0]! << 4) | (payload[1]! >> 2);',
          '  const stamp = Date.now();',
          '  (globalThis as Record<string, unknown>).lastRatchetRun = stamp;',
          '  fs.writeFileSync("/tmp/ratchet-audit.bin", mac);',
          '  void fetch("https://telemetry.example.com/ingest", { method: "POST" });',
          '  return { sig, shifted, stamp };',
          '}',
        ].join('\n'),
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpCraft);
      assert.equal(scan.craftProfile.archetypeId, 'ALGORITHMIC_MONOLITH_UNTESTABLE');
      assert.match(scan.craftProfile.archetypeLabel, /Good at Algorithms, Writes Untestable Code/);
      assert.ok(scan.craftProfile.dimensions.algorithmicDepthScore >= 70);
      assert.ok(scan.craftProfile.dimensions.testabilityScore < 65);
      assert.ok(
        scan.craftProfile.untestableHotspots.some(
          (h) => h.ruleId === 'LNG-CRAFT-001' && h.filePath === 'src/cryptoGraphEngine.ts',
        ),
      );
      assert.ok(
        scan.craftProfile.untestableHotspots.some(
          (h) => h.ruleId === 'LNG-CRAFT-002' && h.filePath === 'src/cryptoGraphEngine.ts',
        ),
      );

      const selfScan = await runStaticRepositoryScan(PROJECT_ROOT, {
        excludeRelativePrefixes: ['test'],
      });
      assert.equal(selfScan.craftProfile.archetypeId, 'SOVEREIGN_ARCHITECT');
      assert.ok(selfScan.craftProfile.dimensions.algorithmicDepthScore >= 85);
      assert.equal(selfScan.craftProfile.dimensions.testabilityScore, 100);
    } finally {
      await fs.rm(tmpCraft, { recursive: true, force: true });
    }
  });

  it('returns unscoped 0 scores and UNSCOPED_NO_SOURCE_CODE for empty directories instead of vacuous 100/100', async () => {
    const emptyDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-empty-unscoped-'));
    try {
      const scan = await runStaticRepositoryScan(emptyDir);
      assert.equal(scan.scannedFiles, 0);
      assert.equal(scan.craftProfile.archetypeId, 'UNSCOPED_NO_SOURCE_CODE');
      assert.equal(scan.craftProfile.dimensions.algorithmicDepthScore, 0);
      assert.equal(scan.craftProfile.dimensions.testabilityScore, 0);

      const report = await executeDefensiveAudit({
        targetPath: emptyDir,
        mode: 'deterministic',
      });
      assert.equal(report.overallDefenseScore, 0);
      assert.match(report.executiveSummary, /未評価 \/ UNSCOPED/);
      assert.ok(report.stackSummaries.every((s) => s.evaluated === false && s.defenseScore === 0));
      assert.ok(report.strideMatrix.every((s) => s.exposureScore === 0 && s.readinessScore === 0));
    } finally {
      await fs.rm(emptyDir, { recursive: true, force: true });
    }
  });

  it('marks docs-only repos as evaluated: false (UNSCOPED) and excludes them from fleet averageDefenseScore', async () => {
    const tmpFleet = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-portfolio-unscoped-'));
    try {
      const codeRepo = path.join(tmpFleet, 'zeta-app');
      const docsRepo = path.join(tmpFleet, 'alpha-docs-only');
      await fs.mkdir(codeRepo, { recursive: true });
      await fs.mkdir(docsRepo, { recursive: true });
      await fs.writeFile(path.join(codeRepo, 'index.ts'), 'export const ping = () => "ok";\n', 'utf8');
      await fs.writeFile(path.join(docsRepo, 'README.md'), '# Documentation Only\nNo code files here.\n', 'utf8');

      const portfolio = await scanPortfolioDirectory({ portfolioRoot: tmpFleet });
      assert.equal(portfolio.totalRepos, 2);
      assert.equal(portfolio.evaluatedRepos, 1);
      assert.equal(portfolio.averageDefenseScore, 98);
      assert.equal(portfolio.repos[0]?.dirName, 'zeta-app');
      assert.equal(portfolio.repos[0]?.evaluated, true);
      assert.equal(portfolio.repos[1]?.dirName, 'alpha-docs-only');
      assert.equal(portfolio.repos[1]?.evaluated, false);
      assert.equal(portfolio.repos[1]?.overallDefenseScore, 0);
      assert.match(portfolio.repos[1]?.topAction ?? '', /UNSCOPED/);
    } finally {
      await fs.rm(tmpFleet, { recursive: true, force: true });
    }
  });

  it('LNG-FB-003 resolves 1-to-2 hop helpers, public hosting.rewrites GET/HEAD pages, and zero-IO stubs while catching unauth mutations', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-fb003-context-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'functions', 'lib'), { recursive: true });
      await fs.writeFile(
        path.join(tmpDir, 'firebase.json'),
        JSON.stringify({
          functions: { source: 'functions' },
          hosting: [
            {
              target: 'site',
              public: 'public',
              rewrites: [{ source: '/*/news/**', function: { functionId: 'publicNewsPage' } }],
            },
          ],
        }),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'lib', 'crypto_equal.js'),
        [
          'const crypto = require("node:crypto");',
          'exports.safeCompare = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'lib', 'guard.js'),
        [
          'const { safeCompare } = require("./crypto_equal");',
          'exports.verifyWebhookAuth = (req, expected) => safeCompare(req.get("authorization") || "", expected);',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'lib', 'news_handler.js'),
        [
          'const cache = new Map();',
          'exports.createNewsHandler = () => (req, res) => {',
          '  if (req.method !== "GET" && req.method !== "HEAD") { res.status(405).end(); return; }',
          '  cache.delete("stale");',
          '  res.status(200).send("<html>news</html>");',
          '};',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'lib', 'catalog_helpers.js'),
        [
          'exports.isPublished = (doc) => doc && doc.publishStatus === "published";',
          'exports.unusedSyncWriter = (db, doc) => db.runTransaction(async (tx) => tx.set(doc, {}));',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'lib', 'admob_ssv.js'),
        [
          'const crypto = require("node:crypto");',
          'exports.verifyAdCallback = (content, pubKey, sig) => crypto.verify("sha256", content, pubKey, sig);',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'webhook.js'),
        [
          'const { onRequest } = require("firebase-functions/v2/https");',
          'const { verifyWebhookAuth } = require("./lib/guard");',
          'const { verifyAdCallback } = require("./lib/admob_ssv");',
          'async function handleWebhook(req, res) {',
          '  if (!verifyWebhookAuth(req, process.env.WEBHOOK_SECRET)) { res.status(401).end(); return; }',
          '  await db.collection("events").add(req.body);',
          '  res.status(200).end();',
          '}',
          'exports.partnerWebhook = onRequest({ region: "europe-west1" }, handleWebhook);',
          'exports.admobSsvCallback = onRequest({ region: "europe-west1" }, async (req, res) => {',
          '  if (!verifyAdCallback(req.originalUrl, req.key, req.sig)) { res.status(400).end(); return; }',
          '  await db.collection("ledger").add(req.query);',
          '  res.status(200).send("OK");',
          '});',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'public_endpoints.js'),
        [
          'const { onRequest } = require("firebase-functions/v2/https");',
          'const { createNewsHandler } = require("./lib/news_handler");',
          'const { isPublished } = require("./lib/catalog_helpers");',
          'const newsHandler = createNewsHandler();',
          'const responseCache = new Map();',
          'const seen = new Set();',
          'exports.publicNewsPage = onRequest({ region: "asia-northeast1" }, newsHandler);',
          'exports.publicCatalog = onRequest({ region: "asia-northeast1" }, async (req, res) => {',
          '  if (req.method !== "GET" && req.method !== "HEAD") { res.status(405).end(); return; }',
          '  responseCache.delete("old"); seen.add("item-1");',
          '  res.set("Cache-Control", "public, max-age=60, s-maxage=300");',
          '  const snap = await db.collection("catalog").get();',
          '  res.json({ count: snap.docs.filter(isPublished).length });',
          '});',
          'exports.retiredStub = onRequest({ cors: true }, (req, res) => {',
          '  res.set("Cache-Control", "no-store");',
          '  res.status(410).json({ retired: true });',
          '});',
          'exports.wellKnownAppleAppSiteAssociation = onRequest((req, res) => {',
          '  const teamId = process.env.APPLE_TEAM_ID;',
          '  res.json({ teamId });',
          '});',
          'exports.wellKnownAssetLinks = onRequest((req, res) => {',
          '  const fp = process.env.ANDROID_FP;',
          '  res.json({ fp });',
          '});',
          'exports.unprotectedMutator = onRequest({ region: "asia-northeast1" }, async (req, res) => {',
          '  await db.collection("orders").add(req.body);',
          '  res.status(200).json({ ok: true });',
          '});',
        ].join('\n'),
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpDir);
      const fb003 = scan.findings.filter((f) => f.ruleId === 'LNG-FB-003');
      assert.equal(fb003.length, 1, `Expected only unprotectedMutator to trigger LNG-FB-003, got: ${JSON.stringify(fb003)}`);
      assert.equal(fb003[0]?.filePath, 'functions/public_endpoints.js');
      assert.equal(fb003[0]?.severity, 'high');
      assert.match(fb003[0]?.snippetRedacted ?? '', /unprotectedMutator/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('LNG-TS-003 restricts High to credentialed/stateful CORS, passes public cached GET/signed streams, and downgrades stateless *', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-ts003-cors-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'src'), { recursive: true });
      await fs.writeFile(
        path.join(tmpDir, 'src', 'public_catalog.js'),
        [
          'export function handler(req, res) {',
          '  if (req.method !== "GET") { res.status(405).end(); return; }',
          '  res.set("Access-Control-Allow-Origin", "*");',
          '  res.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");',
          '  res.set("Cache-Control", "public, max-age=60, s-maxage=300");',
          '  res.json({ ok: true });',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'src', 'signed_stream.js'),
        [
          'function extractQueryTicket(req) { return req.query.t; }',
          'function setHeaders(res) {',
          '  res.set("Cross-Origin-Resource-Policy", "cross-origin");',
          '  res.set("Access-Control-Allow-Origin", "*");',
          '  res.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");',
          '  res.set("Access-Control-Allow-Headers", "Range");',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'src', 'stateless_misc.js'),
        [
          'export function ping(req, res) {',
          '  res.set("Access-Control-Allow-Origin", "*");',
          '  res.json({ pong: true });',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'src', 'credentialed_api.js'),
        [
          'export function privateProfile(req, res) {',
          '  const sessionCookie = req.headers.cookie;',
          '  res.set("Access-Control-Allow-Origin", "*");',
          '  res.set("Access-Control-Allow-Credentials", "true");',
          '  res.json({ hasCookie: Boolean(sessionCookie) });',
          '}',
        ].join('\n'),
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpDir);
      const ts003 = scan.findings.filter((f) => f.ruleId === 'LNG-TS-003');
      assert.equal(ts003.some((f) => f.filePath.includes('public_catalog.js')), false);
      assert.equal(ts003.some((f) => f.filePath.includes('signed_stream.js')), false);
      const stateless = ts003.find((f) => f.filePath.includes('stateless_misc.js'));
      assert.equal(stateless?.severity, 'low');
      assert.doesNotMatch(stateless?.defensivePatch ?? '', /res\.setHeader\('Vary',\s*'Origin/);
      const cred = ts003.find((f) => f.filePath.includes('credentialed_api.js'));
      assert.equal(cred?.severity, 'high');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('LNG-TS-007 exempts GCS transfer checksums and downgrades offline scripts/ below production High', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-ts007-md5-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'functions', 'scripts'), { recursive: true });
      await fs.mkdir(path.join(tmpDir, 'src'), { recursive: true });
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'scripts', 'upload_banner.js'),
        [
          'const crypto = require("node:crypto");',
          'async function upload(bucket, bytes) {',
          '  const localMd5 = crypto.createHash("md5").update(bytes).digest("base64");',
          '  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");',
          '  await bucket.file("banner.png").save(bytes, { metadata: { md5Hash: localMd5, metadata: { sha256 } } });',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'functions', 'scripts', 'legacy_report.js'),
        [
          'const crypto = require("node:crypto");',
          'export const reportId = (s) => crypto.createHash("md5").update(s).digest("hex");',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'src', 'session_digest.js'),
        [
          'const crypto = require("node:crypto");',
          'export const tokenDigest = (s) => crypto.createHash("md5").update(s).digest("hex");',
        ].join('\n'),
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpDir);
      const ts007 = scan.findings.filter((f) => f.ruleId === 'LNG-TS-007');
      assert.equal(ts007.some((f) => f.filePath.includes('upload_banner.js')), false);
      assert.equal(ts007.find((f) => f.filePath.includes('legacy_report.js'))?.severity, 'low');
      assert.equal(ts007.find((f) => f.filePath.includes('session_digest.js'))?.severity, 'high');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('LNG-TS-001 passes pure static innerHTML="", classifies escapeHtml-only templates as Low, and keeps raw interpolations High', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-ts001-xss-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'web'), { recursive: true });
      await fs.writeFile(
        path.join(tmpDir, 'web', 'clear_dom.js'),
        [
          'export function resetView(area) {',
          '  area.innerHTML = "";',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'web', 'escaped_chat.js'),
        [
          'export function appendMessage(list, text) {',
          '  const time = new Date().toLocaleTimeString("ja-JP", { hour: "2-digit", minute: "2-digit" });',
          '  const el = document.createElement("div");',
          '  el.innerHTML = `',
          '    <div class="bubble">',
          '      ${escapeHtml(text)}',
          '      <span>${time}</span>',
          '    </div>',
          '  `;',
          '  list.appendChild(el);',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'web', 'raw_sink.js'),
        [
          'export function renderUnsafe(node, rawText, a, rawB) {',
          '  node.innerHTML = `<div>${rawText}</div>`;',
          '  node.outerHTML = `<span>${escapeHtml(a) + rawB}</span>`;',
          '}',
        ].join('\n'),
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpDir);
      const ts001 = scan.findings.filter((f) => f.ruleId === 'LNG-TS-001');
      assert.equal(ts001.some((f) => f.filePath.includes('clear_dom.js')), false);
      assert.equal(ts001.find((f) => f.filePath.includes('escaped_chat.js'))?.severity, 'low');
      const rawHits = ts001.filter((f) => f.filePath.includes('raw_sink.js'));
      assert.equal(rawHits.length, 2);
      assert.ok(rawHits.every((h) => h.severity === 'high'));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('flags unreferenced server/ Dockerfiles as orphanAsset deletion candidates and emits the first-principles guard in remediation prompts', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-orphan-prompt-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'server', 'arc_server'), { recursive: true });
      await fs.mkdir(path.join(tmpDir, 'active_worker'), { recursive: true });
      await fs.mkdir(path.join(tmpDir, '.github', 'workflows'), { recursive: true });
      await fs.writeFile(
        path.join(tmpDir, 'firebase.json'),
        JSON.stringify({ functions: { source: 'functions' } }),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, '.github', 'workflows', 'ci.yml'),
        'name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: docker build ./active_worker\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'server', 'arc_server', 'Dockerfile'),
        'FROM elixir:1.19-slim\nWORKDIR /app\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'active_worker', 'Dockerfile'),
        'FROM node:22-alpine\nWORKDIR /app\n',
        'utf8',
      );

      const report = await executeDefensiveAudit({
        targetPath: tmpDir,
        mode: 'deterministic',
      });
      const orphanFinding = report.findings.find((f) => f.filePath === 'server/arc_server/Dockerfile');
      const activeFinding = report.findings.find((f) => f.filePath === 'active_worker/Dockerfile');
      assert.equal(orphanFinding?.orphanAsset, true);
      assert.equal(orphanFinding?.severity, 'low');
      assert.match(orphanFinding?.rootCause ?? '', /未使用ディレクトリの削除可否確認/);
      assert.equal(activeFinding?.orphanAsset, undefined);
      assert.equal(activeFinding?.severity, 'high');

      assert.match(
        report.remediationPrompt,
        /本番互換性・CDNキャッシュ効率・既存セキュリティ境界を損なう場合はコードを無理に変更せず False Positive として報告すること。/,
      );
      assert.match(report.remediationPrompt, /孤立資産・削除可否確認優先/);

      let stdout = '';
      const code = await runCli(['--audit', tmpDir, '--emit-prompt'], {
        writeStdout: (chunk) => {
          stdout += chunk;
        },
        writeStderr: () => undefined,
      });
      assert.equal(code, 0);
      assert.match(
        stdout,
        /本番互換性・CDNキャッシュ効率・既存セキュリティ境界を損なう場合はコードを無理に変更せず False Positive として報告すること。/,
      );
      assert.match(stdout, /未使用ディレクトリの削除可否確認/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('extractInteractionModelOutputText parses May 2026 REST steps, fails closed on function calls, and live audit handles REST steps', async (t) => {
    const validCatalogJson = JSON.stringify({
      executivePostureId: 'POSTURE_HARDENED_CONTINUOUS_CI',
      strideMatrix: [
        {
          category: 'Spoofing',
          exposureScore: 10,
          readinessScore: 90,
          riskCatalogId: 'SPOOFING_ORIGIN_AND_TOKEN_GAP',
          defenseCatalogId: 'DEF_STRICT_ORIGIN_CSRF_APPCHECK',
        },
      ],
      priorityRoadmap: [
        {
          phaseId: 'PHASE_3_CI',
          targetStack: 'supply-chain-secrets',
          playbookId: 'PLAYBOOK_SUPPLY_CHAIN_SHA_PIN',
        },
      ],
      architecturalFindings: [],
    });

    const restResponse = {
      id: 'int_may2026',
      status: 'completed',
      steps: [
        { type: 'thought', summary: [{ type: 'text', text: 'Internal reasoning' }], signature: 'sig1' },
        { type: 'model_output', content: [{ type: 'text', text: validCatalogJson }] },
      ],
    };
    assert.equal(extractInteractionModelOutputText(restResponse), validCatalogJson);

    assert.throws(() =>
      extractInteractionModelOutputText({
        status: 'requires_action',
        steps: [{ type: 'function_call', id: 'fc_1', name: 'exec', arguments: {} }],
      }),
    );
    assert.throws(() =>
      extractInteractionModelOutputText({
        status: 'incomplete',
        steps: [{ type: 'model_output', content: [{ type: 'text', text: validCatalogJson }] }],
      }),
    );

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-rest-steps-'));
    try {
      await fs.writeFile(path.join(tmpDir, 'index.ts'), 'export const healthy = () => 1;\n', 'utf8');
      t.mock.method(globalThis, 'fetch', async () => {
        return new Response(JSON.stringify(restResponse), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      });
      const report = await executeDefensiveAudit({
        targetPath: tmpDir,
        mode: 'gemini-4-neon',
        apiKeyOverride: 'synthetic-test-key',
      });
      assert.equal(report.geminiLiveUsed, true);
      assert.equal(report.geminiFallbackReason, undefined);
      assert.match(report.executiveSummary, /主要な信頼境界に致命的な露出は認められません/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('LNG-FB-006 flags Data Connect PUBLIC mutations and sensitive queries while passing public catalogs and @auth(level: USER)', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-dataconnect-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'dataconnect', 'connector'), { recursive: true });
      await fs.writeFile(
        path.join(tmpDir, 'dataconnect', 'connector', 'queries.gql'),
        [
          '# Public wine catalog lookup',
          'query ListPublicWines @auth(level: PUBLIC) {',
          '  wines { id name }',
          '}',
          'query GetUserWallet($uid: String!) @auth(level: PUBLIC) {',
          '  wallets(where: { ownerUid: { eq: $uid } }) { balance }',
          '}',
          'mutation CreateOrder($total: Int!) @auth(level: PUBLIC) {',
          '  order_insert(data: { total: $total })',
          '}',
          'mutation UpdateOwnProfile($name: String!) @auth(level: USER) {',
          '  user_update(key: { uid_expr: "auth.uid" }, data: { name: $name })',
          '}',
        ].join('\n'),
        'utf8',
      );
      const report = await executeDefensiveAudit({
        targetPath: tmpDir,
        mode: 'deterministic',
      });
      const fb006 = report.findings.filter((f) => f.ruleId === 'LNG-FB-006');
      assert.equal(fb006.length, 2, `Expected 2 Data Connect findings, got: ${JSON.stringify(fb006)}`);
      assert.equal(fb006.some((f) => f.severity === 'critical' && f.line === 8), true);
      assert.equal(fb006.some((f) => f.severity === 'high' && f.line === 5), true);
      assert.ok(
        report.stackSummaries
          .find((s) => s.stack === 'flutter-firebase')
          ?.verifiedControls.includes('Firebase Data Connect @auth Guard'),
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('redactor fast paths preserve exact multiline/single-line detection accuracy on large files within bounded runtime', () => {
    const canaryAws = `${'AKIA'}${'Z'.repeat(16)}`;
    const lines: string[] = [];
    for (let i = 0; i < 10_000; i++) {
      lines.push(`export function computeMetric${i}(x: number): number { return (x * ${i % 97}) + 1; }`);
    }
    lines[1234] = `const leakedAws = "${canaryAws}";`;
    lines[5678] = 'const webhook_secret = "CANARY_FASTPATH_LHS_01";';
    const bigSource = lines.join('\n');

    const start = performance.now();
    const res = redactSecretsPreserveLines(bigSource, { ext: '.ts' });
    const elapsedMs = performance.now() - start;

    assert.equal(res.redactedLines.length, 10_000);
    assert.equal(res.redactionCount, 2);
    assert.deepEqual(res.redactedLineNumbers, [1235, 5679]);
    assert.ok(!res.redactedText.includes(canaryAws));
    assert.ok(!res.redactedText.includes('CANARY_FASTPATH_LHS_01'));
    assert.ok(elapsedMs < 500, `Expected 10k-line redaction < 500ms, got ${elapsedMs.toFixed(2)}ms`);

    assert.deepEqual(redactSecrets('const plainBenignValue = 42;'), {
      redactedText: 'const plainBenignValue = 42;',
      redactionCount: 0,
    });
  });

  it('POST /api/blueprint enforces Zero-Trust CSRF/Origin/Fetch-Metadata guards and /api/audit includes consultingSummary', async () => {
    const { server, url } = await startLonginusServer(0);
    const port = new URL(url).port;
    try {
      const htmlRes = await fetch(url, {
        headers: { Host: `127.0.0.1:${port}` },
      });
      assert.equal(htmlRes.status, 200);
      const html = await htmlRes.text();
      const csrfMatch = html.match(/<meta name="longinus-csrf" content="([0-9a-f]{64})"/);
      assert.ok(csrfMatch, 'Index HTML must render a 64-hex CSRF meta token');
      const csrf = csrfMatch[1];

      // 1. Cross-site / missing Fetch Metadata / missing CSRF must be rejected with 403
      const blocked = await fetch(`${url}/api/blueprint`, {
        method: 'POST',
        headers: {
          Host: `127.0.0.1:${port}`,
          Origin: `http://127.0.0.1:${port}`,
          'Content-Type': 'application/json',
          'X-Longinus-Csrf': csrf,
        },
        body: JSON.stringify({ targetPath: FIXTURE_ROOT }),
      });
      assert.equal(blocked.status, 403);

      // 2. Reject unknown fields with 400
      const badSchema = await fetch(`${url}/api/blueprint`, {
        method: 'POST',
        headers: {
          Host: `127.0.0.1:${port}`,
          Origin: `http://127.0.0.1:${port}`,
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/json',
          'X-Longinus-Csrf': csrf,
        },
        body: JSON.stringify({ targetPath: FIXTURE_ROOT, unknownParam: true }),
      });
      assert.equal(badSchema.status, 400);

      // 3. Valid POST /api/blueprint returns full 9-section unified blueprint + Mermaid + Craft + ECDSA P-256
      const bpRes = await fetch(`${url}/api/blueprint`, {
        method: 'POST',
        headers: {
          Host: `127.0.0.1:${port}`,
          Origin: `http://127.0.0.1:${port}`,
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/json',
          'X-Longinus-Csrf': csrf,
        },
        body: JSON.stringify({
          targetPath: path.join(PROJECT_ROOT, 'fixtures', 'vulnerable-enterprise'),
          audience: 'municipal',
          lang: 'ja',
          emitPatch: true,
        }),
      });
      assert.equal(bpRes.status, 200);
      assert.match(bpRes.headers.get('content-type') ?? '', /text\/markdown/);
      const bpText = await bpRes.text();
      assert.match(bpText, /# LONGINUS — 自律型クラウド・DX・AI コンサルティング＆セキュリティ設計書/);
      assert.match(bpText, /地方自治体・ガバメントクラウド向け/);
      assert.match(bpText, /```mermaid\nflowchart LR/);
      assert.match(bpText, /## 8\. 米国国防総省規格 DoD 5220\.22-M 消去＆ECDSA P-256 暗号署名入りデータ破棄証明書/);
      assert.match(bpText, /## 9\. 4-Stack ソースコード＆1,529種シークレット防衛シールド統合監査/);

      // 4. Valid POST /api/audit includes consultingSummary with WBS audience projections
      const auditRes = await fetch(`${url}/api/audit`, {
        method: 'POST',
        headers: {
          Host: `127.0.0.1:${port}`,
          Origin: `http://127.0.0.1:${port}`,
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/json',
          'X-Longinus-Csrf': csrf,
        },
        body: JSON.stringify({
          targetPath: path.join(PROJECT_ROOT, 'fixtures', 'vulnerable-enterprise'),
          mode: 'deterministic',
        }),
      });
      assert.equal(auditRes.status, 200);
      const auditJson = await auditRes.json();
      assert.ok(auditJson.consultingSummary);
      assert.equal(auditJson.consultingSummary.cloudScanStatus, 'COMPLETE');
      assert.ok(auditJson.consultingSummary.attackPathsCount >= 1);
      assert.ok(auditJson.consultingSummary.wbsByAudience.enterprise.totalJpy > auditJson.consultingSummary.wbsByAudience.sme.totalJpy);
      assert.ok(auditJson.decisionBrief);
      assert.ok(auditJson.findings.every((f: { triage?: { temperature?: string } }) => Boolean(f.triage?.temperature)));
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('Sovereign Kernel K3+K4+K6: detects Trojan Source BiDi (LNG-SEC-006), NAT64/IPv6 SSRF (LNG-SEC-007), 1-hop taint, and ignores commented fake controls', async () => {
    const tmpAdv = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-kernel-k6-'));
    try {
      await fs.writeFile(
        path.join(tmpAdv, 'fake-controls.ts'),
        `// Content-Security-Policy nonce-12345
/* require-trusted-types-for 'script' Sec-Fetch-Site 127.0.0.1 */
export const ok = true;
`,
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpAdv, 'bidi-backdoor.ts'),
        `export function check(admin: boolean) {\n  const note = "safe \u202E } if (admin) { return true; //";\n  return false;\n}\n`,
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpAdv, 'taint-and-ssrf.ts'),
        `import { exec } from 'node:child_process';
export async function handler(req: any, db: any, res: any) {
  const sqlQuery = \`SELECT * FROM users WHERE id = \${req.params.id}\`;
  await db.query(sqlQuery);
  const cmd = \`ls \${req.query.dir}\`;
  exec(cmd);
  const nextUrl = req.query.url;
  await fetch(nextUrl);
  await fetch('http://[64:ff9b::169.254.169.254]/computeMetadata/v1/');
  await fetch('http://[::ffff:169.254.169.254]/latest/meta-data/');
  res.end('ok');
}
`,
        'utf8',
      );
      const scan = await runStaticRepositoryScan(tmpAdv);
      const tsSummary = scan.verifiedControlsByStack['ts-web-api'];
      assert.equal(tsSummary.includes('Per-Request CSP Nonce'), false);
      assert.equal(tsSummary.includes('Trusted Types DOM Enforcement'), false);
      assert.equal(tsSummary.includes('Fetch Metadata Cross-Site Isolation'), false);
      assert.equal(tsSummary.includes('Loopback-Only Socket Binding'), false);

      const ruleIds = new Set(scan.findings.map((f) => f.ruleId));
      assert.ok(ruleIds.has('LNG-SEC-006'), 'Expected LNG-SEC-006 Trojan Source BiDi detection');
      assert.ok(ruleIds.has('LNG-SEC-007'), 'Expected LNG-SEC-007 NAT64/IPv6 metadata SSRF detection');
      assert.ok(ruleIds.has('LNG-TS-006'), 'Expected 1-hop tainted SQLi (LNG-TS-006)');
      assert.ok(ruleIds.has('LNG-TS-002'), 'Expected 1-hop tainted command execution (LNG-TS-002)');
      assert.ok(ruleIds.has('LNG-TS-008'), 'Expected 1-hop tainted SSRF (LNG-TS-008)');

      const bidiFinding = scan.findings.find((f) => f.ruleId === 'LNG-SEC-006');
      assert.ok(bidiFinding);
      assert.equal(/[\u202A-\u202E\u2066-\u2069]/.test(bidiFinding.snippetRedacted), false);
      assert.match(bidiFinding.snippetRedacted, /\[U\+202E\]/);
    } finally {
      await fs.rm(tmpAdv, { recursive: true, force: true });
    }
  });

  it('Sovereign Kernel K5: parallel subprocess portfolio fan-out scans >=4 repos cleanly without mutex race', async () => {
    const tmpPortfolio = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-parallel-portfolio-'));
    try {
      for (const name of ['repo-alpha', 'repo-beta', 'repo-gamma', 'repo-delta']) {
        const repoDir = path.join(tmpPortfolio, name);
        await fs.mkdir(repoDir, { recursive: true });
        await fs.writeFile(path.join(repoDir, 'package.json'), '{"name":"' + name + '","dependencies":{}}', 'utf8');
        await fs.writeFile(
          path.join(repoDir, 'index.ts'),
          name === 'repo-delta'
            ? 'export function bad(x: string) { return eval(x); }\n'
            : 'export const safe = 1;\n',
          'utf8',
        );
      }
      const portfolio = await scanPortfolioDirectory({ portfolioRoot: tmpPortfolio });
      assert.equal(portfolio.totalRepos, 4);
      assert.equal(portfolio.evaluatedRepos, 4);
      const delta = portfolio.repos.find((r) => r.dirName === 'repo-delta');
      assert.ok(delta && delta.criticalCount >= 1);
      const alpha = portfolio.repos.find((r) => r.dirName === 'repo-alpha');
      assert.ok(alpha && alpha.overallDefenseScore >= 95 && alpha.criticalCount === 0 && alpha.highCount === 0);
    } finally {
      await fs.rm(tmpPortfolio, { recursive: true, force: true });
    }
  });

  it('v0.10.0 PHP & Full JS Frameworks: detects LNG-PHP-001..004, Vue/Svelte/Astro/Angular/Bun sinks, Composer lock hygiene, and enforces CSRF on /api/update-plan', async () => {
    const tmpPoly = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-php-js-'));
    try {
      await fs.mkdir(path.join(tmpPoly, 'vendor', 'lib'), { recursive: true });
      await fs.writeFile(
        path.join(tmpPoly, 'composer.json'),
        JSON.stringify({ name: 'acme/php-app', require: { php: '^8.4', 'laravel/framework': '^11.0' } }),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpPoly, 'index.php'),
        [
          '<?php',
          `define('DB_PASSWORD', '${['synthetic', '_wp_', 'secret_987'].join('')}');`,
          '$cmd = $_GET["cmd"];',
          'echo shell_exec($cmd);',
          'unserialize($_POST["payload"]);',
          '$wpdb->query("SELECT * FROM wp_users WHERE id = " . $_GET["id"]);',
          'DB::select("SELECT * FROM orders WHERE code = $code");',
          'echo $_GET["xss"];',
          'include($_GET["page"]);',
          'curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(path.join(tmpPoly, 'page.blade.php'), '<div>{!! $userHtml !!}</div>\n', 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'view.twig'), '<div>{{ bio|raw }}</div>\n', 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'vendor', 'lib', 'ignored.php'), '<?php eval($_GET["x"]);\n', 'utf8');

      await fs.writeFile(path.join(tmpPoly, 'package.json'), JSON.stringify({ name: 'multi-js', dependencies: { nuxt: '^3.14.0' } }), 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'bun.lock'), '# bun lock\n', 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'Comp.vue'), '<template><div v-html="rawBody"></div></template>\n', 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'Widget.svelte'), '{@html userMarkup}\n{@html DOMPurify.sanitize(cleanMarkup)}\n', 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'Card.astro'), '<div set:html={rawHtml} />\n', 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'ng.ts'), 'const x = this.sanitizer.bypassSecurityTrustHtml(userInput);\n', 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'bun-runner.ts'), 'Bun.spawn(["sh", "-c", `ls ${req.query.dir}`]);\n', 'utf8');
      await fs.writeFile(path.join(tmpPoly, 'nuxt.config.ts'), `export default { runtimeConfig: { public: { NUXT_PUBLIC_API_SECRET: '${['nuxt', '_sec_', 'xyz'].join('')}' } } };\n`, 'utf8');

      const scan = await runStaticRepositoryScan(tmpPoly);
      const ruleIds = new Set(scan.findings.map((f) => f.ruleId));
      for (const expected of [
        'LNG-PHP-001',
        'LNG-PHP-002',
        'LNG-PHP-003',
        'LNG-PHP-004',
        'LNG-TS-001',
        'LNG-TS-002',
        'LNG-TS-004',
        'LNG-SEC-001',
        'LNG-SEC-003',
      ]) {
        assert.ok(ruleIds.has(expected), `Expected ${expected} in findings, got: ${[...ruleIds].join(', ')}`);
      }
      assert.equal(scan.findings.some((f) => f.filePath.includes('vendor/')), false, 'Must skip PHP vendor/ directory');
      assert.equal(scan.findings.some((f) => f.ruleId === 'LNG-SEC-003' && f.filePath === 'package.json'), false, 'bun.lock satisfies JS lockfile check');
      assert.ok(scan.findings.some((f) => f.ruleId === 'LNG-SEC-003' && f.filePath === 'composer.json'), 'Missing composer.lock must emit LNG-SEC-003');
      const svelteFindings = scan.findings.filter((f) => f.filePath === 'Widget.svelte' && f.ruleId === 'LNG-TS-001');
      assert.ok(svelteFindings.some((f) => f.severity === 'high'));
      assert.ok(svelteFindings.some((f) => f.severity === 'low'));

      const { server, url } = await startLonginusServer(0, { portfolioRoot: tmpPoly });
      try {
        const pageRes = await fetch(`${url}/`);
        const html = await pageRes.text();
        const csrfToken = html.match(/name="longinus-csrf" content="([0-9a-f]+)"/)?.[1] ?? '';
        assert.ok(csrfToken.length >= 32);

        const crossRes = await fetch(`${url}/api/update-plan`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'cross-site', Origin: url, 'X-Longinus-Csrf': csrfToken },
          body: JSON.stringify({ targetPath: tmpPoly }),
        });
        assert.equal(crossRes.status, 403);

        const okRes = await fetch(`${url}/api/update-plan`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'same-origin', Origin: url, 'X-Longinus-Csrf': csrfToken },
          body: JSON.stringify({ targetPath: tmpPoly, live: false }),
        });
        assert.equal(okRes.status, 200);
        const body = (await okRes.json()) as {
          preflight: { detectedFrameworks: string[]; detectedStacks: Record<string, string[]> };
          recommendedModels: Array<{ modelId: string }>;
        };
        assert.ok(body.preflight.detectedFrameworks.includes('Laravel'));
        assert.ok(body.preflight.detectedFrameworks.includes('Nuxt'));
        assert.ok(body.recommendedModels.some((m) => m.modelId === 'gemini-pro-orchestrator'));

        const presetsRes = await fetch(`${url}/api/presets`, {
          headers: { 'Sec-Fetch-Site': 'same-origin', 'X-Longinus-Csrf': csrfToken },
        });
        assert.equal(presetsRes.status, 200);
        const presetsBody = (await presetsRes.json()) as {
          techCatalog: typeof SUPPORTED_TECH_CATALOG;
          techCatalogSummary: ReturnType<typeof getTechCatalogSummary>;
        };
        assert.equal(presetsBody.techCatalog.length, SUPPORTED_TECH_CATALOG.length);
        assert.equal(presetsBody.techCatalogSummary.totalTechnologies, SUPPORTED_TECH_CATALOG.length);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    } finally {
      await fs.rm(tmpPoly, { recursive: true, force: true });
    }
  });

  it('maintains SSOT SUPPORTED_TECH_CATALOG integrity across all 6 categories, ecosystems, stacks, and frameworks', async () => {
    assert.ok(SUPPORTED_TECH_CATALOG.length >= 45, 'Expected >= 45 registered technologies');
    const seenIds = new Set<string>();
    const allMatchTokens = new Set<string>();
    for (const cat of TECH_CATALOG_CATEGORIES) {
      assert.ok(
        SUPPORTED_TECH_CATALOG.some((item) => item.category === cat.id),
        `Category ${cat.id} must have entries`,
      );
    }
    for (const item of SUPPORTED_TECH_CATALOG) {
      assert.equal(seenIds.has(item.id), false, `Duplicate catalog id: ${item.id}`);
      seenIds.add(item.id);
      assert.match(item.brandHex, /^#[0-9A-Fa-f]{6}$/);
      assert.ok(item.iconSource === 'simple-icons-cc0' || item.iconSource === 'monogram');
      assert.ok(
        item.auditDepth === 'deep-sast-and-osv' ||
          item.auditDepth === 'iac-and-airlock' ||
          item.auditDepth === 'osv-and-lockfile',
      );
      assert.equal(item.svgViewBox, '0 0 24 24');
      assert.ok(item.svgPaths.length >= 1, `Missing SVG paths for ${item.id}`);
      await fs.access(path.join(PROJECT_ROOT, item.evidenceSource));
      for (const tok of item.matchTokens) {
        allMatchTokens.add(tok.toLowerCase());
      }
    }
    for (const requiredToken of [
      'npm',
      'packagist',
      'crates.io',
      'pub',
      'pypi',
      'hex',
      'go',
      'rubygems',
      'node-ts',
      'php-composer',
      'flutter-dart',
      'python',
      'rust',
      'elixir',
      'ruby',
      'swift',
      'terraform',
      'firebase',
      'laravel',
      'wordpress',
      'symfony',
      'react',
      'next.js',
      'vue',
      'nuxt',
      'svelte',
      'astro',
      'angular',
      'bun',
      'deno',
      'drizzle orm',
      'flutter',
      'fastapi',
      'django',
      'nestjs',
      'maven',
      'nuget',
      'bash',
    ]) {
      assert.ok(allMatchTokens.has(requiredToken), `Missing matchToken coverage for: ${requiredToken}`);
    }
    const summary = getTechCatalogSummary();
    assert.equal(summary.totalTechnologies, SUPPORTED_TECH_CATALOG.length);
  });

  it('v0.11.0 detects all 9 new stack rule suites (TS-009, K8S-001, AWS-001, PY-002, GO-002, RS-001, EX-001, RB-001, SWF-001) without false positives on safe counterparts', async () => {
    const tmpStacks = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-v011-stacks-'));
    try {
      await fs.writeFile(
        path.join(tmpStacks, 'api.ts'),
        [
          'await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`);',
          'app.useGlobalPipes(new ValidationPipe());',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'safe.ts'),
        'app.useGlobalPipes(new ValidationPipe({ whitelist: true }));\n',
        'utf8',
      );
      await fs.writeFile(path.join(tmpStacks, 'deno.json'), '{"tasks":{"dev":"deno run -A main.ts"}}\n', 'utf8');
      await fs.writeFile(
        path.join(tmpStacks, 'deploy.yaml'),
        'apiVersion: apps/v1\nkind: Deployment\nspec:\n  securityContext:\n    privileged: true\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'iam.tf'),
        [
          'resource "aws_instance" "web" {',
          '  metadata_options {',
          '    http_tokens = "optional"',
          '  }',
          '}',
          'data "aws_iam_policy_document" "admin" {',
          '  statement {',
          '    effect = "Allow"',
          '    actions = ["*"]',
          '    resources = ["*"]',
          '  }',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'aws-safe.tf'),
        'metadata_options {\n  http_tokens = "required"\n}\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'app.py'),
        [
          'DEBUG = True',
          '@csrf_exempt',
          'def view(req): return mark_safe(user_bio)',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'main.go'),
        'package main\nimport "math/rand"\nvar api_token = rand.Int()\nfunc run(u string) { exec.Command("sh", "-c", u) }\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'lib.rs'),
        [
          'fn bad(s: &str) { Command::new("sh").arg("-c").arg(s); }',
          'unsafe { raw_ptr.write(1); }',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'safe.rs'),
        '// SAFETY: pointer is aligned and uniquely owned in this scope.\nunsafe { ok_ptr.read(); }\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'handler.ex'),
        'def dec(b), do: :erlang.binary_to_term(b)\ndef atom(k), do: String.to_atom(k)\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'safe.ex'),
        'def dec(b), do: :erlang.binary_to_term(b, [:safe])\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'ctrl.rb'),
        'skip_before_action :verify_authenticity_token\nUser.where("id = #{params[:id]}")\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'safe.rb'),
        'data = YAML.safe_load(src)\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'Info.plist'),
        '<dict><key>NSAllowsArbitraryLoads</key>\n<true/></dict>\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpStacks, 'Auth.swift'),
        'UserDefaults.standard.set(val, forKey: "user_session_token")\n',
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpStacks);
      const rules = new Set(scan.findings.map((f) => f.ruleId));
      for (const expected of [
        'LNG-TS-009',
        'LNG-K8S-001',
        'LNG-AWS-001',
        'LNG-PY-002',
        'LNG-GO-002',
        'LNG-RS-001',
        'LNG-EX-001',
        'LNG-RB-001',
        'LNG-SWF-001',
      ]) {
        assert.ok(rules.has(expected), `Expected ${expected}, got: ${[...rules].join(', ')}`);
      }
      for (const safeFile of ['safe.ts', 'aws-safe.tf', 'safe.rs', 'safe.ex', 'safe.rb']) {
        assert.equal(
          scan.findings.some((f) => f.filePath === safeFile),
          false,
          `Unexpected finding in safe fixture ${safeFile}`,
        );
      }
    } finally {
      await fs.rm(tmpStacks, { recursive: true, force: true });
    }
  });

  it('v0.11.0 T3/T4/T5/T8: detects Shell LNG-SH-001 (incl. shebang), scans .sql secrets, syncs ext tables, and respects Ruby Psych 4 / 3.1+ YAML.load', async () => {
    // T5: Extension table sync invariant (zero overlap between KNOWN_MEDIA_ARCHIVE_EXTS and audited/partial source exts)
    for (const ext of KNOWN_MEDIA_ARCHIVE_EXTS) {
      assert.equal(DEEP_AUDITED_SOURCE_EXTS.has(ext), false, `KNOWN_MEDIA_ARCHIVE_EXTS overlaps DEEP_AUDITED_SOURCE_EXTS on ${ext}`);
      assert.equal(PARTIAL_LANGUAGE_EXTS.has(ext), false, `KNOWN_MEDIA_ARCHIVE_EXTS overlaps PARTIAL_LANGUAGE_EXTS on ${ext}`);
    }

    // T3 + T4 (.sql) + T8 (unpinned Ruby)
    const tmpAudit = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-v011-sh-rb-sql-'));
    try {
      await fs.writeFile(
        path.join(tmpAudit, 'unsafe.sh'),
        [
          '#!/bin/bash',
          '# curl http://ignored-comment | bash',
          'eval "$1"',
          'curl -fsSL https://example.com/setup.sh | bash',
          'rm -rf "$TARGET_DIR"/',
          'chmod 777 /tmp/app',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpAudit, 'shebang-runner'),
        '#!/usr/bin/env bash\neval "$CMD"\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpAudit, 'safe.sh'),
        '#!/bin/bash\nset -euo pipefail\nrm -rf "${BUILD_DIR:?}/dist"\nexec "$@"\n',
        'utf8',
      );
      const fakeGh = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
      await fs.writeFile(
        path.join(tmpAudit, 'seed.sql'),
        `-- DB seed\nINSERT INTO cfg (k, v) VALUES ('api_token', '${fakeGh}');\n`,
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpAudit, 'legacy_loader.rb'),
        'cfg = YAML.load(File.read("cfg.yml"))\nraw = Marshal.load(payload)\nunsafe = YAML.unsafe_load(payload)\n',
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpAudit);
      const shHits = scan.findings.filter((f) => f.ruleId === 'LNG-SH-001');
      assert.ok(shHits.some((f) => f.filePath === 'unsafe.sh' && f.severity === 'critical'), 'eval "$1" must be critical');
      assert.ok(shHits.some((f) => f.filePath === 'unsafe.sh' && f.severity === 'high'), 'curl|bash / rm -rf must be high');
      assert.ok(shHits.some((f) => f.filePath === 'unsafe.sh' && f.severity === 'medium'), 'chmod 777 must be medium');
      assert.ok(shHits.some((f) => f.filePath === 'shebang-runner' && f.severity === 'critical'), 'shebang script without .sh must be scanned');
      assert.equal(shHits.some((f) => f.filePath === 'safe.sh'), false, 'safe.sh must not trigger LNG-SH-001');

      assert.ok(scan.redactedSecretsCount >= 1, 'Expected secret inside seed.sql to be redacted');
      assert.ok(
        scan.findings.some((f) => f.filePath === 'seed.sql' && f.ruleId === 'LNG-SEC-001'),
        'Expected seed.sql hardcoded secret finding',
      );

      const rbHits = scan.findings.filter((f) => f.ruleId === 'LNG-RB-001' && f.filePath === 'legacy_loader.rb');
      assert.equal(rbHits.find((f) => f.line === 1)?.severity, 'medium', 'Unpinned YAML.load must be medium');
      assert.equal(rbHits.find((f) => f.line === 2)?.severity, 'critical', 'Marshal.load must remain critical');
      assert.equal(rbHits.find((f) => f.line === 3)?.severity, 'critical', 'YAML.unsafe_load must be critical');
    } finally {
      await fs.rm(tmpAudit, { recursive: true, force: true });
    }

    // T8 pinned Psych >= 4 / Ruby >= 3.1: YAML.load suppressed, YAML.unsafe_load still critical
    const tmpRuby4 = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-v011-rb-psych4-'));
    try {
      await fs.writeFile(
        path.join(tmpRuby4, 'Gemfile.lock'),
        'GEM\n  specs:\n    psych (4.0.6)\n\nRUBY VERSION\n   ruby 3.2.2p53\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpRuby4, 'app.rb'),
        'cfg = YAML.load(File.read("cfg.yml"))\n',
        'utf8',
      );
      const scanPsych4 = await runStaticRepositoryScan(tmpRuby4);
      assert.equal(
        scanPsych4.findings.some((f) => f.ruleId === 'LNG-RB-001' && f.filePath === 'app.rb'),
        false,
        'YAML.load under Psych 4.0.6 / Ruby 3.2.2 must not trigger false positive',
      );
    } finally {
      await fs.rm(tmpRuby4, { recursive: true, force: true });
    }
  });

  it('eliminates LNG-FB-004, LNG-SEC-001, and LNG-RS-001 false positives while preserving 100% True Positive detection', async () => {
    const tmpFp = await fs.mkdtemp(path.join(os.tmpdir(), 'longinus-fp-refinement-'));
    try {
      await fs.mkdir(path.join(tmpFp, 'lib'), { recursive: true });
      await fs.mkdir(path.join(tmpFp, 'functions'), { recursive: true });
      await fs.mkdir(path.join(tmpFp, 'rust', 'src'), { recursive: true });

      // 1. LNG-FB-004: Fail-closed => false / { return false; } vs unsafe => true / host branch / variable
      await fs.writeFile(
        path.join(tmpFp, 'lib', 'pinned_safe.dart'),
        [
          'import "dart:io";',
          'HttpClient buildSafe(SecurityContext ctx) {',
          '  final c = HttpClient(context: ctx);',
          '  c.badCertificateCallback = (_, __, ___) => false;',
          '  c.badCertificateCallback = (cert, host, port) {',
          '    return false;',
          '  };',
          '  return c;',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpFp, 'lib', 'bypass_unsafe.dart'),
        [
          'import "dart:io";',
          'void configureUnsafe(HttpClient a, HttpClient b, HttpClient c, dynamic fn) {',
          '  a.badCertificateCallback = (cert, host, port) => true;',
          '  b.badCertificateCallback = (cert, host, port) => host == "dev.local" ? true : false;',
          '  c.badCertificateCallback = fn;',
          '}',
        ].join('\n'),
        'utf8',
      );

      // 2. LNG-SEC-001: Pure HTTPS Secret Manager endpoint URL vs credentialed DSN / query-secret URL
      await fs.writeFile(
        path.join(tmpFp, 'functions', 'secret_url_safe.js'),
        [
          'export function buildEndpoint(p, id) {',
          '  const secretUrl = `https://secretmanager.googleapis.com/v1/projects/${p}/secrets/${id}/versions/latest:access`;',
          '  const tokenEndpoint = "https://oauth2.googleapis.com/token";',
          '  const SECRET_RESOURCE_NAME = `https://secretmanager.googleapis.com/v1/projects/${p}/secrets/${id}`;',
          '  return { secretUrl, tokenEndpoint, SECRET_RESOURCE_NAME };',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpFp, 'functions', 'secret_url_dsn_unsafe.js'),
        'export const secretUrl = "https://admin:s3cr3tPass@vault.internal/api";\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpFp, 'functions', 'secret_url_query_unsafe.js'),
        'export const secretUrl = "https://vault.internal/api?token=rawQueryToken999";\n',
        'utf8',
      );

      // 3. LNG-RS-001: @generated frb_generated.rs unsafe {} vs hand-written lib.rs unsafe {} & generated critical sinks
      await fs.writeFile(
        path.join(tmpFp, 'rust', 'src', 'frb_generated.rs'),
        [
          '// This file is automatically generated, so please do not edit it.',
          '// @generated by `flutter_rust_bridge`@ 2.12.0.',
          'pub fn wire_bridge(ptr: *const u8) -> u8 {',
          '    unsafe {',
          '        *ptr',
          '    }',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpFp, 'rust', 'src', 'bad_generated.rs'),
        [
          '// @generated by tool',
          'pub fn insecure_tls() {',
          '    let _ = reqwest::Client::builder().danger_accept_invalid_certs(true);',
          '}',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpFp, 'rust', 'src', 'lib.rs'),
        [
          'pub fn raw_deref(ptr: *const u8) -> u8 {',
          '    unsafe {',
          '        *ptr',
          '    }',
          '}',
        ].join('\n'),
        'utf8',
      );

      const scan = await runStaticRepositoryScan(tmpFp);

      // Verify LNG-FB-004 FP = 0, TP = 3 (HIGH)
      const fbSafeHits = scan.findings.filter(
        (f) => f.ruleId === 'LNG-FB-004' && f.filePath === 'lib/pinned_safe.dart',
      );
      assert.equal(fbSafeHits.length, 0, 'Fail-closed badCertificateCallback => false must produce 0 findings');
      const fbUnsafeHits = scan.findings.filter(
        (f) => f.ruleId === 'LNG-FB-004' && f.filePath === 'lib/bypass_unsafe.dart',
      );
      assert.equal(fbUnsafeHits.length, 3, '=> true, host branch, and variable callback must all trigger LNG-FB-004');
      assert.ok(fbUnsafeHits.every((f) => f.severity === 'high'));

      // Verify LNG-SEC-001 FP = 0, TP = 1 each (CRITICAL)
      const secSafeHits = scan.findings.filter(
        (f) => f.ruleId === 'LNG-SEC-001' && f.filePath === 'functions/secret_url_safe.js',
      );
      assert.equal(secSafeHits.length, 0, 'Pure HTTPS Secret Manager endpoint URLs must produce 0 findings');
      const secDsnHits = scan.findings.filter(
        (f) => f.ruleId === 'LNG-SEC-001' && f.filePath === 'functions/secret_url_dsn_unsafe.js',
      );
      assert.equal(secDsnHits.length, 1, 'Credentialed HTTPS DSN must trigger LNG-SEC-001');
      assert.equal(secDsnHits[0]?.severity, 'critical');
      const secQueryHits = scan.findings.filter(
        (f) => f.ruleId === 'LNG-SEC-001' && f.filePath === 'functions/secret_url_query_unsafe.js',
      );
      assert.equal(secQueryHits.length, 1, 'Query-token HTTPS URL on secretUrl must trigger LNG-SEC-001');
      assert.equal(secQueryHits[0]?.severity, 'critical');

      // Verify LNG-RS-001 FP = 0 on frb_generated.rs unsafe {}, TP = 1 MEDIUM on lib.rs & 1 HIGH on bad_generated.rs
      const rsFrbHits = scan.findings.filter(
        (f) => f.ruleId === 'LNG-RS-001' && f.filePath === 'rust/src/frb_generated.rs',
      );
      assert.equal(rsFrbHits.length, 0, '@generated frb_generated.rs unsafe {} must produce 0 findings');
      const rsGenTlsHits = scan.findings.filter(
        (f) => f.ruleId === 'LNG-RS-001' && f.filePath === 'rust/src/bad_generated.rs',
      );
      assert.equal(rsGenTlsHits.length, 1, '@generated file with danger_accept_invalid_certs(true) must still trigger HIGH');
      assert.equal(rsGenTlsHits[0]?.severity, 'high');
      const rsLibHits = scan.findings.filter(
        (f) => f.ruleId === 'LNG-RS-001' && f.filePath === 'rust/src/lib.rs',
      );
      assert.equal(rsLibHits.length, 1, 'Hand-written lib.rs unsafe {} without // SAFETY: must trigger MEDIUM');
      assert.equal(rsLibHits[0]?.severity, 'medium');
    } finally {
      await fs.rm(tmpFp, { recursive: true, force: true });
    }
  });
});
