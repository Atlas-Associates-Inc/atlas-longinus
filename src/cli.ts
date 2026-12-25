import { readFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { scanDirectory } from './graph/attack-graph.ts';
import { runStdioProxy } from './airlock/stdio-proxy.ts';
import { buildMcpConfig, getAirlockProfile } from './airlock/profiles.ts';
import { redactSecrets, sanitizeTelemetry } from './airlock/sanitizer.ts';
import { runProver } from './prove/dual-prover.ts';
import { formatBlueprint, formatTable, meetsThreshold, summarizeGraphForConsulting } from './report/formatter.ts';
import { proposeRemediations } from './report/remediation.ts';
import { toSarif } from './report/sarif.ts';
import {
  buildCloudDecisionBrief,
  parseScopedBaseline,
} from './shield/decision-advisor.ts';
import { executeDefensiveAudit } from './shield/geminiAnalyzer.ts';
import {
  ALL_SKILL_CLIENTS,
  buildLonginusSlashSkill,
  checkCanonicalRepoFreshness,
  computeUpdateDelta,
  formatUpdateReportTable,
  getLonginusSkillInstallStatus,
  installLonginusSlashSkill,
  runUpdatePreflight,
  scanCoverageLedgerForDirectory,
  type CoverageGapLedger,
  type SkillClientSelector,
  type UpdatePreflightReport,
} from './shield/update-preflight.ts';
import { SUPPORTED_LANGUAGES } from './types.ts';
import type { AirlockProfileId, ConsultingAudience, McpConfigClient, ProverMode, ReportLanguage, Severity } from './types.ts';

function normalizeLanguage(raw: string | undefined): ReportLanguage | undefined {
  if (!raw) return 'en';
  const lower = raw.toLowerCase();
  if (lower === 'zh-hans' || lower === 'zh-cn') return 'zh-Hans';
  if (lower === 'zh-hant' || lower === 'zh-tw' || lower === 'zh-hk') return 'zh-Hant';
  return SUPPORTED_LANGUAGES.find(lang => lang.toLowerCase() === lower);
}

const version: string = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const help = `Atlas Sovereign ${version}

Usage:
  atlas-sovereign audit <dir> [--format table|json|sarif|blueprint]
      [--lang en|ja] [--audience enterprise|municipal|sme]
      [--fail-on blocker|high|medium] [--emit-patch] [--with-update]
      [--baseline <file>] [--prove] [--prover-mode gemini|dual]
  atlas-sovereign update <dir> [--live] [--format table|json] [--lang en|ja] [--baseline <file>]
  atlas-sovereign skill [--client agy|claude|gemini|cursor|all] [--install] [--format text|json]
  atlas-sovereign self-check [--format table|json]
  atlas-sovereign airlock [--profile <name>] --upstream-cmd <cmd> [--upstream-arg <arg>...]
  atlas-sovereign mcp-config [--profile <name>...] [--client agy|claude|gemini|cursor]
  atlas-sovereign sanitize < telemetry.txt
  atlas-sovereign --help [--lang en|ja] | --version

Audit is offline unless --prove or --with-update is selected. Reports and proposed
patches go to stdout; target files are never changed. Defaults: table, lang en,
audience enterprise, fail-on high, gemini.
--emit-patch includes review-only proposals in the selected report format.
update inspects multi-stack manifests/lockfiles (Node/JS frameworks, PHP Composer,
Flutter, Python, Rust, Elixir, Go, Ruby, Terraform, Actions, MCP) read-only and emits
SemVer-constrained Tier 1/Tier 2 upgrade optimal plans and safe cleanup candidates
(with optional --live OSV.dev batch check and --baseline Before->After delta).
skill prints a client-specific /longinus slash-command runbook (stdout only; zero writes unless --install is passed).
With --install, it persists a verified zero-dependency runtime to ~/.longinus/atlas-longinus when invoked from an ephemeral temp directory and atomically registers /longinus globally without touching audited target repositories.
self-check queries the canonical GitHub repo with hooks disabled and fails open offline.
For upstream arguments starting with '-', use --upstream-arg=--flag.
Airlock accepts newline-delimited JSON-RPC; select a trusted MCP server program.
Profiles: scc, secops, firebase, cloudrun, developer-knowledge, prowler, semgrep.
mcp-config emits JSON templates for caller-installed binaries to stdout only;
no files are changed, programs run or installations verified. Omitted profiles
select all profiles; the default client is gemini.

Prover configuration (only read with --prove):
  ATLAS_GEMINI_BACKEND=gemini|vertex|agy (default: gemini)
  gemini: GEMINI_API_KEY
  vertex: GOOGLE_CLOUD_PROJECT, GOOGLE_CLOUD_LOCATION, GOOGLE_OAUTH_ACCESS_TOKEN
  agy: installed authenticated agy CLI; plan mode and sandbox required
  dual: also requires installed authenticated codex CLI in read-only mode
Provider retention/perimeter settings and CLI sandbox enforcement must be
configured in your environment. No live-provider verification is implied.

Exit codes: 0 below threshold; 1 threshold exceeded or prover BLOCKER;
            2 invalid arguments, incomplete scan, prover ERROR or proxy failure.
`;

const helpJa = `Atlas Sovereign ${version}

使い方:
  atlas-sovereign audit <dir> [--format table|json|sarif|blueprint]
      [--lang en|ja] [--audience enterprise|municipal|sme]
      [--fail-on blocker|high|medium] [--emit-patch] [--with-update]
      [--baseline <file>] [--prove] [--prover-mode gemini|dual]
  atlas-sovereign update <dir> [--live] [--format table|json] [--lang en|ja] [--baseline <file>]
  atlas-sovereign skill [--client agy|claude|gemini|cursor|all] [--install] [--format text|json]
  atlas-sovereign self-check [--format table|json]
  atlas-sovereign airlock [--profile <name>] --upstream-cmd <cmd> [--upstream-arg <arg>...]
  atlas-sovereign mcp-config [--profile <name>...] [--client agy|claude|gemini|cursor]
  atlas-sovereign sanitize < telemetry.txt
  atlas-sovereign --help [--lang en|ja] | --version

--prove を指定しない限り、audit は完全オフラインで動作します。レポートと修正パッチ案は
標準出力（stdout）のみに出力され、対象ファイルを書き換えることはありません。
既定値: format=table, lang=en, audience=enterprise, fail-on=high, prover-mode=gemini。
--lang ja を指定すると、テーブルおよび Blueprint レポートを日本語で出力します。
--audience で対象組織プロファイル（enterprise: 大企業・上場企業, municipal: 地方自治体, sme: 中小企業）を切り替えられます。
--emit-patch はレビュー専用の unified diff をレポートに含めます。
update は PHP / 全 JS フレームワークを含む全スタックの依存関係・OSV CVE・不要ファイル候補を
読み取り専用で解析し、SemVer 制約に基づく非破壊 Tier 1 / Tier 2 最適解と推奨 AI モデルを出力します。
skill は agy / claude / gemini / cursor / all 向けの /longinus スラッシュコマンド手順を stdout に生成します（--install 未指定時は書込みゼロ）。
--install 指定時のみ、一時ディレクトリ実行なら ~/.longinus/atlas-longinus へ永続化した上で各クライアント正規パスへ原子的に常駐登録します（監査対象 repo は非変更）。
self-check は公式 GitHub 正本の更新有無を Git フック無効のまま安全に確認します（オフライン時は自動継続）。
'-' で始まる上流引数には --upstream-arg=--flag を使用してください。
Airlock は改行区切りの JSON-RPC を仲介します。プロファイル:
  scc, secops, firebase, cloudrun, developer-knowledge, prowler, semgrep.

終了コード: 0 しきい値未満; 1 しきい値以上の指摘または Prover BLOCKER;
            2 引数不正、不完全な走査、Prover ERROR、またはプロキシ障害。
`;

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += bytes.length;
    if (size > 1024 * 1024) throw new Error('Telemetry exceeds the 1 MiB input limit.');
    chunks.push(bytes);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function main(args: string[]): Promise<number> {
  if (!args.length || (args.includes('--help') || args.includes('-h')) && args.every((arg, idx) => arg === '--help' || arg === '-h' || arg === '--lang' || arg.startsWith('--lang=') || (idx > 0 && args[idx - 1] === '--lang'))) {
    const langIdx = args.indexOf('--lang');
    const langEq = args.find(arg => arg.startsWith('--lang='))?.slice(7);
    const rawHelpLang = langEq ?? (langIdx >= 0 ? args[langIdx + 1] : process.env.ATLAS_LANG ?? 'en');
    const helpLang = normalizeLanguage(rawHelpLang);
    if (!helpLang) throw new Error('--lang must be one of the 20 supported language tags.');
    process.stdout.write(helpLang === 'ja' ? helpJa : help);
    return 0;
  }
  if (args.length === 1 && args[0] === '--version') {
    process.stdout.write(version + '\n');
    return 0;
  }
  const command = args[0];
  if (!['audit', 'update', 'skill', 'self-check', 'sanitize', 'airlock', 'mcp-config'].includes(command)) {
    throw new Error('Unknown command. Use --help.');
  }
  if (args.length === 2 && ['--help', '-h'].includes(args[1])) {
    process.stdout.write(process.env.ATLAS_LANG === 'ja' ? helpJa : help);
    return 0;
  }
  if (command === 'skill') {
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      strict: true,
      allowPositionals: true,
      options: {
        client: { type: 'string', default: 'agy' },
        install: { type: 'boolean', default: false },
        format: { type: 'string', default: 'text' },
        'persist-runtime': { type: 'boolean', default: false },
      },
    });
    if (positionals.length) throw new Error('skill accepts options only.');
    const client = values.client as SkillClientSelector;
    if (!['agy', 'claude', 'gemini', 'cursor', 'all'].includes(client)) {
      throw new Error('--client must be agy, claude, gemini, cursor or all.');
    }
    if (!['text', 'json'].includes(values.format!)) {
      throw new Error('--format must be text or json.');
    }
    const pkgRoot = tryRealpath(fileURLToPath(new URL('../', import.meta.url))) ?? '<LONGINUS_DIR>';
    if (values.install) {
      if (pkgRoot === '<LONGINUS_DIR>') {
        throw new Error('Cannot resolve LONGINUS package root for --install.');
      }
      const receipt = installLonginusSlashSkill({
        client,
        pkgRoot,
        persistRuntime: Boolean(values['persist-runtime']),
      });
      if (values.format === 'json') {
        process.stdout.write(redactSecrets(JSON.stringify(receipt, null, 2) + '\n'));
      } else {
        const lines = [
          `LONGINUS /longinus installed (runtime=${receipt.runtimeRoot}, persistedRuntime=${receipt.persistedRuntime})`,
          ...receipt.targets.map(t => `- [${t.client}] ${t.path} (${t.bytes} bytes)`),
        ];
        process.stdout.write(redactSecrets(lines.join('\n') + '\n'));
      }
      return 0;
    }
    if (values.format === 'json') {
      const clients = client === 'all' ? ALL_SKILL_CLIENTS : [client];
      const payload = {
        installed: false,
        status: getLonginusSkillInstallStatus(),
        skills: clients.map(c => buildLonginusSlashSkill(c, pkgRoot)),
      };
      process.stdout.write(redactSecrets(JSON.stringify(payload, null, 2) + '\n'));
    } else if (client === 'all') {
      const joined = ALL_SKILL_CLIENTS.map(c => {
        const s = buildLonginusSlashSkill(c, pkgRoot);
        return `# [${c}] -> ${s.suggestedInstallPath}\n${s.content}`;
      }).join('\n');
      process.stdout.write(redactSecrets(joined));
    } else {
      const skill = buildLonginusSlashSkill(client, pkgRoot);
      process.stdout.write(redactSecrets(skill.content));
    }
    return 0;
  }
  if (command === 'self-check') {
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      strict: true,
      allowPositionals: true,
      options: { format: { type: 'string', default: 'json' } },
    });
    if (positionals.length) throw new Error('self-check accepts --format only.');
    if (!['table', 'json'].includes(values.format!)) throw new Error('--format must be table or json.');
    const pkgRoot = tryRealpath(fileURLToPath(new URL('../', import.meta.url))) ?? process.cwd();
    const res = checkCanonicalRepoFreshness(pkgRoot);
    const out =
      values.format === 'json'
        ? JSON.stringify(res, null, 2) + '\n'
        : `LONGINUS Canonical Freshness: ${res.status} (v${res.localVersion}, zeroDeps=${res.zeroDependenciesVerified})\nRepo: ${res.canonicalUrl}\nSync: ${res.safeSyncCommand}\n`;
    process.stdout.write(redactSecrets(out));
    return 0;
  }
  if (command === 'update') {
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      strict: true,
      allowPositionals: true,
      options: {
        live: { type: 'boolean', default: false },
        format: { type: 'string', default: 'table' },
        lang: { type: 'string', default: process.env.ATLAS_LANG ?? 'en' },
        baseline: { type: 'string' },
      },
    });
    if (positionals.length !== 1) throw new Error('update requires exactly one directory.');
    if (!['table', 'json'].includes(values.format!)) throw new Error('--format must be table or json.');
    const lang = normalizeLanguage(values.lang);
    if (!lang) throw new Error('--lang must be one of the 20 supported language tags.');
    const report = await runUpdatePreflight(resolve(positionals[0]), { live: values.live });
    let delta: ReturnType<typeof computeUpdateDelta> | undefined;
    if (values.baseline) {
      const baselineRaw = JSON.parse(readFileSync(resolve(values.baseline), 'utf8')) as unknown;
      parseScopedBaseline(baselineRaw, { expectedScopes: ['update'] });
      delta = computeUpdateDelta(baselineRaw as UpdatePreflightReport, report);
    }
    const output =
      values.format === 'json'
        ? JSON.stringify(delta ? { ...report, delta } : report, null, 2) + '\n'
        : formatUpdateReportTable(report, lang, delta);
    process.stdout.write(redactSecrets(output));
    return 0;
  }
  if (command === 'sanitize') {
    if (args.length !== 1) throw new Error('sanitize accepts telemetry on stdin and no arguments.');
    process.stdout.write(sanitizeTelemetry(await readStdin()).text + '\n');
    return 0;
  }
  if (command === 'mcp-config') {
    const { values, positionals } = parseArgs({ args: args.slice(1), strict: true, allowPositionals: true, options: {
      profile: { type: 'string', multiple: true }, client: { type: 'string', default: 'gemini' },
    } });
    if (positionals.length) throw new Error('mcp-config accepts --profile and --client options only.');
    const config = buildMcpConfig({ profiles: values.profile as AirlockProfileId[] | undefined,
      client: values.client as McpConfigClient });
    process.stdout.write(JSON.stringify(config, null, 2) + '\n');
    return 0;
  }
  if (command === 'airlock') {
    const { values, positionals } = parseArgs({ args: args.slice(1), strict: true, allowPositionals: true, options: {
      'upstream-cmd': { type: 'string' }, 'upstream-arg': { type: 'string', multiple: true },
      profile: { type: 'string' },
    } });
    if (positionals.length || !values['upstream-cmd']) throw new Error('airlock requires --upstream-cmd and optional --upstream-arg values only.');
    if (values.profile !== undefined && !getAirlockProfile(values.profile)) throw new Error('Unknown airlock --profile.');
    return runStdioProxy({ command: values['upstream-cmd'], args: values['upstream-arg'] ?? [], profile: values.profile });
  }
  const { values, positionals } = parseArgs({ args: args.slice(1), strict: true, allowPositionals: true, options: {
    format: { type: 'string', default: 'table' }, lang: { type: 'string', default: process.env.ATLAS_LANG ?? 'en' },
    audience: { type: 'string', default: process.env.ATLAS_AUDIENCE ?? 'enterprise' },
    'fail-on': { type: 'string', default: 'high' },
    'emit-patch': { type: 'boolean', default: false },
    'with-update': { type: 'boolean', default: false },
    baseline: { type: 'string' },
    prove: { type: 'boolean', default: false },
    'prover-mode': { type: 'string', default: 'gemini' },
  } });
  if (positionals.length !== 1) throw new Error('audit requires exactly one directory.');
  if (!['table', 'json', 'sarif', 'blueprint'].includes(values.format!)) throw new Error('--format must be table, json, sarif or blueprint.');
  const lang = normalizeLanguage(values.lang);
  if (!lang) throw new Error('--lang must be one of the 20 supported language tags.');
  if (!['enterprise', 'municipal', 'sme'].includes(values.audience!)) throw new Error('--audience must be enterprise, municipal or sme.');
  if (!['blocker', 'high', 'medium'].includes(values['fail-on']!)) throw new Error('--fail-on must be blocker, high or medium.');
  if (!['gemini', 'dual'].includes(values['prover-mode']!)) throw new Error('--prover-mode must be gemini or dual.');
  const audience = values.audience as ConsultingAudience;
  const directory = resolve(positionals[0]);
  const computeCloudScoreFn = (g: ReturnType<typeof scanDirectory>) => {
    const s = summarizeGraphForConsulting(g);
    return {
      overallScore: s.cloudMaturityScore ?? 0,
      incomplete: s.cloudScanStatus === 'INCOMPLETE',
      unscoped: s.cloudScanStatus === 'UNSCOPED',
    };
  };
  const parsedBaseline = values.baseline
    ? parseScopedBaseline(JSON.parse(readFileSync(resolve(values.baseline), 'utf8')), {
        expectedScopes: values.format === 'blueprint' ? ['cloud', 'shield'] : ['cloud'],
        computeCloudScoreFn,
      })
    : undefined;
  const cloudBaselineScore =
    parsedBaseline?.scope === 'cloud'
      ? { score: parsedBaseline.score, findingsCount: parsedBaseline.findingsCount }
      : undefined;
  const shieldBaselineScore =
    parsedBaseline?.scope === 'shield'
      ? { score: parsedBaseline.score, findingsCount: parsedBaseline.findingsCount }
      : undefined;
  const graph = scanDirectory(directory);
  const incomplete = graph.findings.some(finding => finding.ruleId.startsWith('scan/'));
  // A provider cannot turn an incomplete local scan into a successful gate.
  const prover = values.prove && !incomplete ? await runProver(graph, { mode: values['prover-mode'] as ProverMode }) : undefined;
  const remediations = values['emit-patch'] ? proposeRemediations(graph.findings, directory) : [];
  const selfRoot = tryRealpath(fileURLToPath(new URL('../', import.meta.url)));
  const realDir = tryRealpath(directory) ?? directory;
  let shieldReport: Awaited<ReturnType<typeof executeDefensiveAudit>> | undefined;
  if (values.format === 'blueprint' && !incomplete) {
    try {
      shieldReport = await executeDefensiveAudit({
        targetPath: realDir,
        mode: 'deterministic',
        ...(selfRoot && realDir === selfRoot ? { excludeRelativePrefixes: ['test'] } : {}),
        ...(shieldBaselineScore ? { baselineScore: shieldBaselineScore } : {}),
      });
    } catch {
      shieldReport = undefined;
    }
  }
  let updateReport: UpdatePreflightReport | undefined;
  if (values['with-update'] && !incomplete) {
    try {
      updateReport = await runUpdatePreflight(realDir, { live: false });
    } catch {
      updateReport = undefined;
    }
  }
  let coverageLedger: CoverageGapLedger | undefined =
    updateReport?.coverageLedger ?? shieldReport?.coverageLedger;
  if (!coverageLedger && !incomplete) {
    try {
      coverageLedger = scanCoverageLedgerForDirectory(
        realDir,
        selfRoot && realDir === selfRoot ? { excludeTopDirs: new Set(['test', 'fixtures']) } : undefined,
      );
    } catch {
      coverageLedger = undefined;
    }
  }
  const cloudDecisionBrief = !incomplete
    ? buildCloudDecisionBrief({
        graph,
        computeMetricsFn: computeCloudScoreFn,
        ...(cloudBaselineScore ? { baseline: cloudBaselineScore } : {}),
        ...(coverageLedger ? { codeFilesDetected: coverageLedger.deepAuditedFileCount } : {}),
      })
    : undefined;
  const report = values.format === 'table' ? formatTable(graph, prover, remediations, lang, coverageLedger, cloudDecisionBrief)
    : values.format === 'blueprint' ? formatBlueprint(graph, prover, remediations, lang, audience, { shieldReport, updateReport, coverageLedger, ...(cloudDecisionBrief ? { decisionBrief: cloudDecisionBrief } : {}), ...(cloudBaselineScore ? { baselineScore: cloudBaselineScore } : {}) })
    : JSON.stringify(JSON.parse(redactSecrets(JSON.stringify(values.format === 'sarif' ? toSarif(graph, version, prover, remediations, coverageLedger)
      : { ...graph, ...(prover ? { prover } : {}), ...(values['emit-patch'] ? { remediations } : {}), ...(coverageLedger ? { coverageLedger } : {}), ...(cloudDecisionBrief ? { decisionBrief: cloudDecisionBrief } : {}), ...(updateReport ? { updateReport } : {}) }))), null, 2) + '\n';
  process.stdout.write(values.format === 'table' || values.format === 'blueprint' ? redactSecrets(report) : report);
  if (incomplete || prover?.status === 'ERROR') return 2;
  return prover?.status === 'BLOCKER' || meetsThreshold(graph, values['fail-on'] as Severity) ? 1 : 0;
}

function tryRealpath(path: string | undefined): string | undefined {
  try { return path ? realpathSync(path) : undefined; } catch { return undefined; }
}

const entry = tryRealpath(process.argv[1]);
if (entry && [import.meta.url, new URL('../bin/atlas-sovereign.mjs', import.meta.url)]
  .some(url => entry === tryRealpath(fileURLToPath(url)))) {
  process.stdout.on('error', () => { process.exitCode = 2; });
  main(process.argv.slice(2)).then(code => { process.exitCode = process.exitCode || code; }).catch(error => {
    // Native I/O/argument errors may include untrusted paths or snippets.
    const message = error instanceof Error ? error.message : 'Operation failed.';
    process.stderr.write(`Atlas Sovereign: ${redactSecrets(message).replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, ' ')}\n`);
    process.exitCode = 2;
  });
}
