import fsSync from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanDirectory } from '../graph/attack-graph.ts';
import { formatBlueprint, formatUnifiedBlueprint, summarizeGraphForConsulting } from '../report/formatter.ts';
import { proposeRemediations } from '../report/remediation.ts';
import { SUPPORTED_LANGUAGES, type ConsultingAudience, type ReportLanguage } from '../types.ts';
import { parseScopedBaseline } from './decision-advisor.ts';
import { executeDefensiveAudit, executeDefensiveAuditWithGraph, scanPortfolioDirectory } from './geminiAnalyzer.ts';
import { redactSecrets } from './redactor.ts';
import {
  buildSarifReport,
  meetsFailOnThreshold,
  meetsPortfolioFailOnThreshold,
} from './sarif.ts';
import { startLonginusServer } from './server.ts';
import type { AnalysisMode, AuditReport, SeverityLevel } from './types.ts';
import { runUpdatePreflight } from './update-preflight.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RAW_PROJECT_ROOT = path.resolve(
  __dirname,
  __dirname.includes(`${path.sep}dist${path.sep}`) ? '../../..' : '../..',
);
const PROJECT_ROOT = fsSync.realpathSync(RAW_PROJECT_ROOT);

const VALID_FAIL_THRESHOLDS = new Set<SeverityLevel>(['critical', 'high', 'medium', 'low']);
const VALID_AUDIENCES = new Set<ConsultingAudience>(['enterprise', 'municipal', 'sme']);
const VALID_LANGUAGES = new Set<string>(SUPPORTED_LANGUAGES);

interface ParsedCliOptions {
  command: 'server' | 'portfolio' | 'audit' | 'help';
  targetPath?: string;
  emitSarif: boolean;
  emitBlueprint: boolean;
  emitPatch: boolean;
  emitPrompt: boolean;
  withUpdate: boolean;
  lang: ReportLanguage;
  audience: ConsultingAudience;
  mode: AnalysisMode;
  failOn?: SeverityLevel;
  baselinePath?: string;
}

function validateFailThreshold(raw: string): SeverityLevel {
  const normalized = raw.trim().toLowerCase() as SeverityLevel;
  if (!VALID_FAIL_THRESHOLDS.has(normalized)) {
    throw new Error('Invalid --fail-on value. Expected one of: critical, high, medium, low.');
  }
  return normalized;
}

function validateLanguage(raw: string): ReportLanguage {
  const trimmed = raw.trim();
  if (!VALID_LANGUAGES.has(trimmed)) {
    throw new Error(`Invalid --lang value: ${trimmed}`);
  }
  return trimmed as ReportLanguage;
}

function validateAudience(raw: string): ConsultingAudience {
  const normalized = raw.trim().toLowerCase() as ConsultingAudience;
  if (!VALID_AUDIENCES.has(normalized)) {
    throw new Error('Invalid --audience value. Expected one of: enterprise, municipal, sme.');
  }
  return normalized;
}

function parseCliArgs(args: readonly string[]): ParsedCliOptions {
  if (args.length === 0) {
    return {
      command: 'server',
      emitSarif: false,
      emitBlueprint: false,
      emitPatch: false,
      emitPrompt: false,
      withUpdate: false,
      lang: 'en',
      audience: 'enterprise',
      mode: 'gemini-3.8-flash',
    };
  }

  let forceServer = false;
  let wantsHelp = false;
  let hasPortfolio = false;
  let hasAudit = false;
  let emitSarif = false;
  let emitBlueprint = false;
  let emitPatch = false;
  let emitPrompt = false;
  let withUpdate = false;
  let lang: ReportLanguage = 'en';
  let audience: ConsultingAudience = 'enterprise';
  let explicitMode: AnalysisMode | undefined;
  let failOn: SeverityLevel | undefined;
  let baselinePath: string | undefined;
  const positionals: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';
    if (arg === '--help' || arg === '-h') {
      wantsHelp = true;
      continue;
    }
    if ((arg === 'ui' || arg === '--ui' || arg === 'server') && positionals.length === 0 && !hasAudit && !hasPortfolio) {
      forceServer = true;
      continue;
    }
    if (arg === 'audit' && positionals.length === 0 && !hasAudit) {
      hasAudit = true;
      continue;
    }
    if (arg === '--portfolio') {
      hasPortfolio = true;
      continue;
    }
    if (arg === '--audit') {
      hasAudit = true;
      continue;
    }
    if (arg === '--sarif' || arg === '--format=sarif') {
      emitSarif = true;
      continue;
    }
    if (arg === '--blueprint' || arg === '--unified' || arg === '--format=blueprint') {
      emitBlueprint = true;
      continue;
    }
    if (arg === '--format') {
      const val = args[i + 1];
      if (val === 'blueprint') {
        emitBlueprint = true;
        i += 1;
        continue;
      }
      if (val === 'sarif') {
        emitSarif = true;
        i += 1;
        continue;
      }
      throw new Error('Invalid --format value. Expected blueprint or sarif.');
    }
    if (arg === '--emit-patch') {
      emitPatch = true;
      continue;
    }
    if (arg === '--with-update') {
      withUpdate = true;
      continue;
    }
    if (arg === '--emit-prompt' || arg === '--prompt' || arg === '--format=prompt') {
      emitPrompt = true;
      continue;
    }
    if (arg === '--lang') {
      const val = args[i + 1];
      if (!val || val.startsWith('-')) {
        throw new Error('Invalid --lang value.');
      }
      lang = validateLanguage(val);
      i += 1;
      continue;
    }
    if (arg.startsWith('--lang=')) {
      lang = validateLanguage(arg.slice('--lang='.length));
      continue;
    }
    if (arg === '--audience') {
      const val = args[i + 1];
      if (!val || val.startsWith('-')) {
        throw new Error('Invalid --audience value.');
      }
      audience = validateAudience(val);
      i += 1;
      continue;
    }
    if (arg.startsWith('--audience=')) {
      audience = validateAudience(arg.slice('--audience='.length));
      continue;
    }
    if (arg === '--deterministic') {
      explicitMode = 'deterministic';
      continue;
    }
    if (arg === '--carbon') {
      explicitMode = 'gemini-4-carbon';
      continue;
    }
    if (arg === '--neon') {
      explicitMode = 'gemini-4-neon';
      continue;
    }
    if (arg === '--hydrogen') {
      explicitMode = 'gemini-4-hydrogen';
      continue;
    }
    if (arg === '--argon') {
      explicitMode = 'gemini-4-argon';
      continue;
    }
    if (arg === '--flash') {
      explicitMode = 'gemini-3.8-flash';
      continue;
    }
    if (arg === '--fail-on') {
      const val = args[i + 1];
      if (!val || val.startsWith('-')) {
        throw new Error('Invalid --fail-on value. Expected one of: critical, high, medium, low.');
      }
      failOn = validateFailThreshold(val);
      i += 1;
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      failOn = validateFailThreshold(arg.slice('--fail-on='.length));
      continue;
    }
    if (arg === '--baseline') {
      const val = args[i + 1];
      if (!val || val.startsWith('-')) {
        throw new Error('Invalid --baseline value.');
      }
      baselinePath = val;
      i += 1;
      continue;
    }
    if (arg.startsWith('--baseline=')) {
      const val = arg.slice('--baseline='.length);
      if (!val) throw new Error('Invalid --baseline value.');
      baselinePath = val;
      continue;
    }
    if (arg.startsWith('-')) {
      throw new Error(`Unknown CLI flag: ${arg}`);
    }
    positionals.push(arg);
  }

  if (wantsHelp) {
    return {
      command: 'help',
      emitSarif: false,
      emitBlueprint: false,
      emitPatch: false,
      emitPrompt: false,
      withUpdate: false,
      lang,
      audience,
      mode: explicitMode ?? 'deterministic',
    };
  }

  if (positionals.length > 1) {
    throw new Error('At most one target directory path may be specified.');
  }

  if (hasPortfolio && (hasAudit || emitSarif || emitBlueprint || emitPrompt)) {
    throw new Error('--portfolio cannot be combined with --audit, --sarif, --blueprint, or --emit-prompt.');
  }

  if (forceServer) {
    if (hasPortfolio || hasAudit || emitSarif || emitBlueprint || emitPrompt || withUpdate || positionals.length > 0) {
      throw new Error('ui/server mode cannot be combined with --audit, --portfolio, --sarif, --blueprint, or --with-update.');
    }
    return {
      command: 'server',
      emitSarif: false,
      emitBlueprint: false,
      emitPatch: false,
      emitPrompt: false,
      withUpdate: false,
      lang,
      audience,
      mode: explicitMode ?? 'gemini-3.8-flash',
    };
  }

  if (hasPortfolio) {
    return {
      command: 'portfolio',
      ...(positionals[0] !== undefined ? { targetPath: positionals[0] } : {}),
      emitSarif: false,
      emitBlueprint: false,
      emitPatch: false,
      emitPrompt: false,
      withUpdate: false,
      lang,
      audience,
      mode: 'deterministic',
      ...(failOn !== undefined ? { failOn } : {}),
    };
  }

  if (hasAudit || emitSarif || emitBlueprint || emitPrompt || withUpdate || positionals.length === 1 || explicitMode !== undefined) {
    return {
      command: 'audit',
      ...(positionals[0] !== undefined ? { targetPath: positionals[0] } : {}),
      emitSarif,
      emitBlueprint,
      emitPatch,
      emitPrompt,
      withUpdate,
      lang,
      audience,
      mode: explicitMode ?? (emitBlueprint || emitPrompt ? 'deterministic' : 'gemini-3.8-flash'),
      ...(failOn !== undefined ? { failOn } : {}),
      ...(baselinePath !== undefined ? { baselinePath } : {}),
    };
  }

  throw new Error(
    'Specify --audit [path], --blueprint [path], --sarif [path], --emit-prompt [path], or --portfolio [path] (or run with no arguments to start the 127.0.0.1 dashboard).',
  );
}

function tryCanonicalizePath(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  try {
    return fsSync.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

export interface CliIoHooks {
  writeStdout?: (chunk: string) => void;
  writeStderr?: (chunk: string) => void;
}

export async function runCli(args: readonly string[], io?: CliIoHooks): Promise<number> {
  const out = io?.writeStdout ?? ((s: string) => process.stdout.write(s));
  const errOut = io?.writeStderr ?? ((s: string) => process.stderr.write(s));

  try {
    const parsed = parseCliArgs(args);

    if (parsed.command === 'help') {
      const helpLines = [
        'LONGINUS (bin/longinus.mjs) — Defensive Shield & Consulting Blueprint CLI',
        '',
        'Usage:',
        '  longinus [ui | server]                         Launch 127.0.0.1:4310 local Web UI',
        '  longinus <dir> --blueprint [--emit-patch] [--with-update] [--baseline <file>] [--lang <20-locales>] [--audience enterprise|municipal|sme]',
        '  longinus --audit <dir> [--deterministic] [--baseline <file>] [--fail-on critical|high|medium|low]',
        '  longinus --sarif <dir> | --emit-prompt <dir> | --portfolio [rootDir]',
        '  longinus --help',
      ];
      out(`${helpLines.join('\n')}\n`);
      return 0;
    }

    if (parsed.command === 'portfolio') {
      const portfolioRoot = parsed.targetPath ?? path.dirname(PROJECT_ROOT);
      const portfolio = await scanPortfolioDirectory({
        portfolioRoot,
        selfProjectRoot: PROJECT_ROOT,
      });
      out(`${JSON.stringify(portfolio, null, 2)}\n`);
      if (parsed.failOn && meetsPortfolioFailOnThreshold(portfolio.repos, parsed.failOn)) {
        return 2;
      }
      return 0;
    }

    if (parsed.command === 'audit') {
      const targetPath = parsed.targetPath ?? process.cwd();
      const canonicalTarget = tryCanonicalizePath(targetPath);
      const excludeRelativePrefixes = canonicalTarget === PROJECT_ROOT ? ['test'] : undefined;
      const parsedBaseline = parsed.baselinePath
        ? parseScopedBaseline(JSON.parse(fsSync.readFileSync(path.resolve(parsed.baselinePath), 'utf8')), {
            expectedScopes: parsed.emitBlueprint ? ['shield', 'cloud'] : ['shield'],
            computeCloudScoreFn: (g) => {
              const s = summarizeGraphForConsulting(g);
              return {
                overallScore: s.cloudMaturityScore ?? 0,
                incomplete: s.cloudScanStatus === 'INCOMPLETE',
                unscoped: s.cloudScanStatus === 'UNSCOPED',
              };
            },
          })
        : undefined;
      const shieldBaselineScore =
        parsedBaseline?.scope === 'shield'
          ? { score: parsedBaseline.score, findingsCount: parsedBaseline.findingsCount }
          : undefined;
      const cloudBaselineScore =
        parsedBaseline?.scope === 'cloud'
          ? { score: parsedBaseline.score, findingsCount: parsedBaseline.findingsCount }
          : undefined;
      const { report, cloudGraph } = await executeDefensiveAuditWithGraph({
        targetPath: canonicalTarget,
        mode: parsed.mode,
        ...(excludeRelativePrefixes ? { excludeRelativePrefixes } : {}),
        skipConsultingSummary: parsed.emitSarif || parsed.emitPrompt,
        ...(shieldBaselineScore ? { baselineScore: shieldBaselineScore } : {}),
      });

      if (parsed.emitBlueprint) {
        const graph =
          cloudGraph ??
          scanDirectory(
            canonicalTarget,
            canonicalTarget === PROJECT_ROOT ? { excludeTopDirs: new Set(['test', 'fixtures']) } : undefined,
          );
        const remediations = parsed.emitPatch ? proposeRemediations(graph.findings, canonicalTarget) : [];
        const updateReport = parsed.withUpdate ? await runUpdatePreflight(canonicalTarget, { live: false }) : undefined;
        const blueprintMarkdown = formatBlueprint(graph, undefined, remediations, parsed.lang, parsed.audience, {
          shieldReport: report,
          includeOnboardingFooter: false,
          ...(report.coverageLedger ? { coverageLedger: report.coverageLedger } : {}),
          ...(cloudBaselineScore ? { baselineScore: cloudBaselineScore } : {}),
          ...(updateReport ? { updateReport } : {}),
        });
        out(formatUnifiedBlueprint(blueprintMarkdown, report, parsed.lang));
      } else if (parsed.emitSarif) {
        const sarif = buildSarifReport(report);
        out(`${JSON.stringify(sarif, null, 2)}\n`);
      } else if (parsed.emitPrompt) {
        out(`${report.remediationPrompt}\n`);
      } else {
        out(`${JSON.stringify(report, null, 2)}\n`);
      }

      if (parsed.failOn && meetsFailOnThreshold(report.findings, parsed.failOn)) {
        return 2;
      }
      return 0;
    }

    const portEnv = Number(process.env['PORT'] ?? '4310');
    const port = Number.isInteger(portEnv) && portEnv >= 0 && portEnv <= 65535 ? portEnv : 4310;
    const { url } = await startLonginusServer(port);
    out(`LONGINUS Defensive Posture Dashboard listening on ${url}\n`);
    return 0;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    errOut(`Longinus fatal error: ${redactSecrets(message).redactedText.slice(0, 200)}\n`);
    return 1;
  }
}

function isDirectCliEntrypoint(): boolean {
  const invoked = process.argv[1];
  if (typeof invoked !== 'string' || invoked.length === 0) return false;
  const candidates = [
    fileURLToPath(import.meta.url),
    fileURLToPath(new URL('../../bin/longinus.mjs', import.meta.url)),
  ];
  try {
    const realInvoked = fsSync.realpathSync(invoked);
    return candidates.some((c) => {
      try {
        return realInvoked === fsSync.realpathSync(c);
      } catch {
        return false;
      }
    });
  } catch {
    const absInvoked = path.resolve(invoked);
    return candidates.some((c) => absInvoked === path.resolve(c));
  }
}

if (isDirectCliEntrypoint()) {
  void runCli(process.argv.slice(2)).then((code) => {
    if (code !== 0) {
      process.exitCode = code;
    }
  });
}
