(() => {
  'use strict';

  /** @type {any | null} */
  let latestReport = null;
  let latestExcludeFixtures = false;
  let activeStackFilter = 'all';
  let presets = { selfPath: '', fixturePath: '', envApiKeyConfigured: false };
  let excludeFixturesFlag = false;
  /** @type {Map<string, { score: number, findingIds: Set<string> }>} */
  const baselineHistory = new Map();

  const csrfMeta = document.querySelector('meta[name="longinus-csrf"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') || '' : '';

  const targetInput = /** @type {HTMLInputElement} */ (document.getElementById('target-path-input'));
  const modeSelect = /** @type {HTMLSelectElement} */ (document.getElementById('analysis-mode-select'));
  const apiKeyInput = /** @type {HTMLInputElement} */ (document.getElementById('api-key-input'));
  const statusBanner = /** @type {HTMLElement} */ (document.getElementById('status-banner'));
  const overallScoreEl = /** @type {HTMLElement} */ (document.getElementById('overall-score'));
  const scoreBeforeAfterLine = /** @type {HTMLElement | null} */ (document.getElementById('score-before-after-line'));
  const triageTempBadge = /** @type {HTMLElement | null} */ (document.getElementById('triage-temp-badge'));
  const bottomLineText = /** @type {HTMLElement | null} */ (document.getElementById('bottom-line-text'));
  const prosSummaryText = /** @type {HTMLElement | null} */ (document.getElementById('pros-summary-text'));
  const consSummaryText = /** @type {HTMLElement | null} */ (document.getElementById('cons-summary-text'));
  const repoMetaLine = /** @type {HTMLElement} */ (document.getElementById('repo-meta-line'));
  const executiveSummaryEl = /** @type {HTMLElement} */ (document.getElementById('executive-summary'));
  const telemetryStrip = /** @type {HTMLElement} */ (document.getElementById('telemetry-strip'));
  const engineBadge = /** @type {HTMLElement} */ (document.getElementById('engine-badge'));
  const stackGrid = /** @type {HTMLElement} */ (document.getElementById('stack-grid'));
  const trustMapContainer = /** @type {HTMLElement} */ (document.getElementById('trust-map-container'));
  const roadmapList = /** @type {HTMLElement} */ (document.getElementById('roadmap-list'));
  const strideTbody = /** @type {HTMLElement} */ (document.getElementById('stride-tbody'));
  const findingsTbody = /** @type {HTMLElement} */ (document.getElementById('findings-tbody'));
  const destructionCertTbody = /** @type {HTMLElement} */ (document.getElementById('destruction-cert-tbody'));
  const destructionCertBadge = /** @type {HTMLElement} */ (document.getElementById('destruction-cert-badge'));
  const portfolioSection = /** @type {HTMLElement} */ (document.getElementById('portfolio-section'));
  const portfolioKpis = /** @type {HTMLElement} */ (document.getElementById('portfolio-kpis'));
  const portfolioTbody = /** @type {HTMLElement} */ (document.getElementById('portfolio-tbody'));
  const cloudGradeBadge = /** @type {HTMLElement | null} */ (document.getElementById('cloud-grade-badge'));
  const consultingKpis = /** @type {HTMLElement | null} */ (document.getElementById('consulting-kpis'));
  const consultingPillars = /** @type {HTMLElement | null} */ (document.getElementById('consulting-pillars'));
  const attackPathList = /** @type {HTMLElement | null} */ (document.getElementById('attack-path-list'));
  const craftArchetypeBadge = /** @type {HTMLElement | null} */ (document.getElementById('craft-archetype-badge'));
  const craftSummaryText = /** @type {HTMLElement | null} */ (document.getElementById('craft-summary-text'));
  const craftMeters = /** @type {HTMLElement | null} */ (document.getElementById('craft-meters'));
  const langToggleBtn = /** @type {HTMLButtonElement | null} */ (document.getElementById('lang-toggle-btn'));
  const runUpdatePlanBtn = /** @type {HTMLButtonElement | null} */ (document.getElementById('run-update-plan-btn'));
  const updateOsvBadge = /** @type {HTMLElement | null} */ (document.getElementById('update-osv-badge'));
  const updatePlanKpis = /** @type {HTMLElement | null} */ (document.getElementById('update-plan-kpis'));
  const updateFrameworksList = /** @type {HTMLElement | null} */ (document.getElementById('update-frameworks-list'));
  const updateActionsList = /** @type {HTMLElement | null} */ (document.getElementById('update-actions-list'));
  const updatePlanHeading = /** @type {HTMLElement | null} */ (document.getElementById('update-plan-heading'));
  const techCategoryFilters = /** @type {HTMLElement | null} */ (document.getElementById('tech-category-filters'));
  const techBentoGrid = /** @type {HTMLElement | null} */ (document.getElementById('tech-bento-grid'));
  const techStatTotalVal = /** @type {HTMLElement | null} */ (document.getElementById('tech-stat-total-val'));
  const techStatTotalLbl = /** @type {HTMLElement | null} */ (document.getElementById('tech-stat-total-lbl'));
  const techStatOsvVal = /** @type {HTMLElement | null} */ (document.getElementById('tech-stat-osv-val'));
  const techStatOsvLbl = /** @type {HTMLElement | null} */ (document.getElementById('tech-stat-osv-lbl'));
  let techCatalog = [];
  let techCategories = [];
  let techSummary = null;
  let latestUpdatePlanPayload = null;
  let activeTechCategory = 'all';
  /** @type {Set<string>} */
  let detectedTechTokens = new Set();
  let uiLang = typeof navigator !== 'undefined' && navigator.language && !navigator.language.toLowerCase().startsWith('ja') ? 'en' : 'ja';

  const dialog = /** @type {HTMLDialogElement} */ (document.getElementById('patch-dialog'));
  const dialogMetaKicker = /** @type {HTMLElement} */ (document.getElementById('dialog-meta-kicker'));
  const dialogTitle = /** @type {HTMLElement} */ (document.getElementById('patch-dialog-title'));
  const dialogLocation = /** @type {HTMLElement} */ (document.getElementById('dialog-location'));
  const dialogSnippet = /** @type {HTMLElement} */ (document.getElementById('dialog-snippet'));
  const dialogRootCause = /** @type {HTMLElement} */ (document.getElementById('dialog-root-cause'));
  const dialogTriageLine = /** @type {HTMLElement | null} */ (document.getElementById('dialog-triage-line'));
  const dialogProsLine = /** @type {HTMLElement | null} */ (document.getElementById('dialog-pros-line'));
  const dialogConsLine = /** @type {HTMLElement | null} */ (document.getElementById('dialog-cons-line'));
  const dialogPatch = /** @type {HTMLElement} */ (document.getElementById('dialog-patch'));
  const dialogVerify = /** @type {HTMLElement} */ (document.getElementById('dialog-verify'));
  const copyPatchBtn = /** @type {HTMLButtonElement} */ (document.getElementById('copy-patch-btn'));
  const copyPromptBtn = /** @type {HTMLButtonElement | null} */ (document.getElementById('copy-prompt-btn'));

  // Mandatory fallback for browsers without native <dialog closedby="any"> support (e.g. Safari)
  if (dialog && !('closedBy' in HTMLDialogElement.prototype)) {
    dialog.addEventListener('click', (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const isDialogContent =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (isDialogContent) return;
      dialog.close();
    });
  }

  /**
   * Safe DOM helper — strictly avoids innerHTML to maintain Trusted Types invariance.
   * @param {string} tag
   * @param {string=} className
   * @param {string=} text
   */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  /**
   * @param {HTMLElement} container
   */
  function clearChildren(container) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
  }

  /**
   * @param {string} stack
   */
  function formatStackLabel(stack) {
    switch (stack) {
      case 'ts-web-api':
        return 'TS / JS / Vue / Svelte / Next';
      case 'flutter-firebase':
        return 'Flutter / Firebase';
      case 'python-go-cloud':
        return 'PHP / Python / Go / Cloud';
      default:
        return 'Secrets & Supply Chain';
    }
  }

  /**
   * @param {string} severity
   */
  function severityBadgeClass(severity) {
    if (severity === 'critical' || severity === 'high') return 'pill pill-crimson';
    if (severity === 'medium') return 'pill pill-amber';
    return 'pill pill-blue';
  }

  /**
   * @param {string} msg
   * @param {boolean=} isError
   */
  function setStatus(msg, isError = false) {
    statusBanner.textContent = msg;
    statusBanner.className = isError ? 'status-banner error' : 'status-banner';
  }

  /**
   * @returns {'enterprise' | 'municipal' | 'sme'}
   */
  function getSelectedAudience() {
    const checked = /** @type {HTMLInputElement | null} */ (
      document.querySelector('input[name="audience"]:checked')
    );
    const val = checked ? checked.value : 'enterprise';
    return val === 'municipal' || val === 'sme' ? val : 'enterprise';
  }

  /**
   * @param {any} consultingSummary
   */
  function renderConsultingPosture(consultingSummary) {
    if (!cloudGradeBadge || !consultingKpis || !consultingPillars || !attackPathList) return;
    clearChildren(consultingKpis);
    clearChildren(consultingPillars);
    clearChildren(attackPathList);

    if (!consultingSummary) {
      cloudGradeBadge.textContent = 'UNSCOPED';
      cloudGradeBadge.className = 'pill pill-blue';
      attackPathList.appendChild(el('li', 'attack-path-item', 'L0 クラウド解析サマリーはまだ利用できません。'));
      return;
    }

    const audience = getSelectedAudience();
    const wbs = consultingSummary.wbsByAudience?.[audience] ?? consultingSummary.wbsByAudience?.enterprise;
    const isUnscoped = consultingSummary.cloudScanStatus === 'UNSCOPED';
    const scoreText =
      consultingSummary.cloudMaturityScore !== null
        ? `Cloud ${consultingSummary.cloudMaturityScore}/100 (Grade ${consultingSummary.cloudGrade})`
        : 'Cloud UNSCOPED (IaC未検出)';
    cloudGradeBadge.textContent = scoreText;
    cloudGradeBadge.className =
      consultingSummary.cloudBlockerCount > 0 || consultingSummary.attackPathsCount > 0
        ? 'pill pill-crimson'
        : isUnscoped
          ? 'pill pill-blue'
          : 'pill pill-emerald';

    if (wbs) {
      consultingKpis.appendChild(
        el(
          'span',
          'telemetry-item telemetry-delta-up',
          `外部コンサル代替効果 (${audience.toUpperCase()}): ¥${Number(wbs.totalJpy).toLocaleString('en-US')} / $${Number(wbs.totalUsd).toLocaleString('en-US')} (${Number(wbs.totalHours).toFixed(1)}h · ${wbs.workstreamCount}工程)`,
        ),
      );
    }
    consultingKpis.appendChild(
      el(
        'span',
        'telemetry-item',
        `L0クラウド指摘: ${consultingSummary.cloudFindingsCount}件 (B:${consultingSummary.cloudBlockerCount} / H:${consultingSummary.cloudHighCount} / M:${consultingSummary.cloudMediumCount})`,
      ),
    );
    consultingKpis.appendChild(
      el('span', 'telemetry-item', `到達可能な攻撃経路: ${consultingSummary.attackPathsCount}本`),
    );

    if (Array.isArray(consultingSummary.pillarScores)) {
      for (const p of consultingSummary.pillarScores) {
        const cls =
          p.score === null
            ? 'pill pill-blue'
            : p.score >= 85
              ? 'pill pill-emerald'
              : p.score >= 60
                ? 'pill pill-amber'
                : 'pill pill-crimson';
        const val = p.score === null ? 'N/A' : `${p.score} (${p.grade})`;
        consultingPillars.appendChild(el('span', cls, `${p.labelJa}: ${val}`));
      }
    }

    if (Array.isArray(consultingSummary.topAttackPaths) && consultingSummary.topAttackPaths.length > 0) {
      for (const ap of consultingSummary.topAttackPaths) {
        const li = el(
          'li',
          ap.severity === 'blocker' || ap.severity === 'high' ? 'attack-path-item exposed' : 'attack-path-item',
          `[${String(ap.severity).toUpperCase()} · ${ap.confidence === 'confirmed' ? '確定' : '潜在'}] ${ap.description}`,
        );
        attackPathList.appendChild(li);
      }
    } else {
      attackPathList.appendChild(
        el(
          'li',
          'attack-path-item',
          isUnscoped
            ? 'IaC / Terraform / Rules / IAM JSON が未提出のため L0 攻撃経路は未評価です（4-Stack コード監査は実行済み）。'
            : '✓ 解析対象 IaC / Rules 内に到達可能なクロス境界攻撃経路は検出されませんでした。',
        ),
      );
    }
  }

  /**
   * @param {any} craftProfile
   */
  function renderCraftPosture(craftProfile) {
    if (!craftArchetypeBadge || !craftSummaryText || !craftMeters) return;
    clearChildren(craftMeters);
    if (!craftProfile) return;

    craftArchetypeBadge.textContent = craftProfile.archetypeLabel || craftProfile.archetypeId;
    craftArchetypeBadge.className =
      craftProfile.archetypeId === 'SOVEREIGN_ARCHITECT' || craftProfile.archetypeId === 'BALANCED_PRODUCTION_ENGINEER'
        ? 'pill pill-emerald'
        : craftProfile.archetypeId === 'UNSCOPED_NO_SOURCE_CODE'
          ? 'pill pill-blue'
          : 'pill pill-amber';
    craftSummaryText.textContent = craftProfile.diagnosisSummary;

    const d = craftProfile.dimensions || {};
    const m = craftProfile.metrics || {};
    const rows = [
      ['アルゴリズム・暗号深度', Number(d.algorithmicDepthScore ?? 0), `信号 ${m.algorithmicSignalCount ?? 0}件`],
      ['テスタビリティ・DI疎結合', Number(d.testabilityScore ?? 0), `本番${m.productionCodeFiles ?? 0} / テスト${m.testFiles ?? 0}`],
      ['決定論性・境界制御', Number(d.determinismScore ?? 0), `God ${m.oversizedGodModules ?? 0}件`],
      ['セキュリティ信頼境界', Number(d.securityBoundaryScore ?? 0), `I/O密結合 ${m.coupledIoInAlgorithmicFiles ?? 0}件`],
    ];
    for (const [label, score, note] of rows) {
      const row = el('div', 'craft-meter-row');
      row.appendChild(el('span', 'craft-meter-label', String(label)));
      const fillClass = Number(score) >= 75 ? 'fill-emerald' : Number(score) >= 50 ? 'fill-blue' : 'fill-crimson';
      row.appendChild(createMeter(Number(score), fillClass));
      row.appendChild(el('span', 'craft-meter-note', String(note)));
      craftMeters.appendChild(row);
    }
  }

  /**
   * @param {any} report
   */
  function renderReport(report) {
    latestReport = report;
    const isUnscoped =
      report.scannedFiles === 0 ||
      (Array.isArray(report.stackSummaries) &&
        report.stackSummaries.every((s) => !s.evaluated));

    overallScoreEl.textContent = isUnscoped ? 'N/A' : String(report.overallDefenseScore);
    overallScoreEl.className = isUnscoped
      ? 'score-numeral score-warn'
      : report.overallDefenseScore >= 85
        ? 'score-numeral'
        : report.overallDefenseScore >= 60
          ? 'score-numeral score-warn'
          : 'score-numeral score-danger';

    repoMetaLine.textContent = `${report.repoName} • 走査 ${report.scannedFiles} files • ${report.durationMs}ms`;
    executiveSummaryEl.textContent = report.executiveSummary;
    renderDecisionBrief(report.decisionBrief, isUnscoped);

    engineBadge.textContent = report.geminiLiveUsed
      ? `Live ${report.analysisModeUsed} (thinking:${report.reasoningLevelUsed} • store:false)`
      : 'Deterministic STRIDE + Static Shield (0 Tokens)';

    clearChildren(telemetryStrip);
    const currentFindingIds = new Set(report.findings.map(/** @param {any} f */ (f) => String(f.id)));
    const prevSnapshot = baselineHistory.get(report.targetPath);
    if (prevSnapshot) {
      const scoreDelta = report.overallDefenseScore - prevSnapshot.score;
      let resolvedCount = 0;
      prevSnapshot.findingIds.forEach((oldId) => {
        if (!currentFindingIds.has(oldId)) resolvedCount += 1;
      });
      let newCount = 0;
      currentFindingIds.forEach((curId) => {
        if (!prevSnapshot.findingIds.has(curId)) newCount += 1;
      });
      const sign = scoreDelta >= 0 ? `+${scoreDelta}` : `${scoreDelta}`;
      const deltaClass =
        scoreDelta >= 0 && newCount === 0
          ? 'telemetry-item telemetry-delta-up'
          : 'telemetry-item telemetry-delta-down';
      telemetryStrip.appendChild(
        el(
          'span',
          deltaClass,
          `前回比: ${sign} pts（解消 ${resolvedCount} 件 / 新規 ${newCount} 件）`,
        ),
      );
    }
    baselineHistory.set(report.targetPath, {
      score: report.overallDefenseScore,
      findingIds: currentFindingIds,
    });

    const metrics = [
      `検出指摘: ${report.findings.length} 件`,
      `ローカル機密マスク保護: ${report.redactedSecretsCount} 箇所`,
      report.geminiLiveUsed ? `推定消費トークン: ~${report.tokenEstimate}` : 'API トークン消費: 0',
      `対象パス: ${report.targetPath}`,
    ];
    for (const m of metrics) {
      telemetryStrip.appendChild(el('span', 'telemetry-item', m));
    }

    const warnings = [];
    if (report.scanTruncated && report.truncationReason) {
      warnings.push(`⚠️ ${report.truncationReason}`);
    }
    if (report.geminiFallbackReason) {
      warnings.push(`⚠️ ${report.geminiFallbackReason}`);
    }
    if (warnings.length > 0) {
      setStatus(warnings.join(' / '), false);
    } else {
      setStatus(`予防脅威シミュレーション完了 (${report.repoName})`, false);
    }

    renderStackCards(report.stackSummaries);
    renderConsultingPosture(report.consultingSummary);
    renderCraftPosture(report.craftProfile);
    renderTrustGraphSvg(report.trustGraph);
    renderRoadmap(report.priorityRoadmap);
    renderStrideTable(report.strideMatrix);
    renderFindingsTable(report.findings);
    renderDestructionCertificate(report.destructionCertificate);
    if (!latestUpdatePlanPayload || latestUpdatePlanPayload.preflight?.cwd !== report.targetPath) {
      latestUpdatePlanPayload = null;
      renderAuditCoverageGaps(report.coverageLedger);
    }
  }

  /**
   * @param {any} brief
   * @param {boolean} isUnscoped
   */
  function renderDecisionBrief(brief, isUnscoped) {
    const isJa = uiLang === 'ja';
    if (!brief || isUnscoped || brief.beforeScore === null || brief.overallTemperature === 'unevaluated') {
      if (scoreBeforeAfterLine) {
        scoreBeforeAfterLine.textContent = isJa ? '改修前 → 改修後: N/A (未評価)' : 'Before -> After: N/A (UNSCOPED)';
      }
      if (triageTempBadge) {
        triageTempBadge.className = 'pill pill-blue';
        triageTempBadge.textContent = brief
          ? (isJa ? brief.temperatureLabelJa : brief.temperatureLabelEn)
          : (isJa ? '⚪ 未評価' : '⚪ UNSCOPED');
      }
      if (bottomLineText) {
        bottomLineText.textContent = brief
          ? (isJa ? `つまり何が言いたいか: ${brief.bottomLineJa}` : `Bottom Line: ${brief.bottomLineEn}`)
          : (isJa
              ? 'つまり何が言いたいか: 評価対象ファイルがありません。対象パスを確認してください。'
              : 'Bottom Line: No evaluable target files; verify target path.');
      }
      if (prosSummaryText) {
        const list = brief ? (isJa ? brief.prosSummaryJa : brief.prosSummaryEn) : null;
        prosSummaryText.textContent = list?.length
          ? (isJa ? `メリット: ${list.join(' / ')}` : `Pros: ${list.join(' / ')}`)
          : (isJa ? 'メリット: --' : 'Pros: --');
      }
      if (consSummaryText) {
        const list = brief ? (isJa ? brief.consSummaryJa : brief.consSummaryEn) : null;
        consSummaryText.textContent = list?.length
          ? (isJa ? `デメリット・注意点: ${list.join(' / ')}` : `Cons / Trade-offs: ${list.join(' / ')}`)
          : (isJa ? 'デメリット: --' : 'Cons: --');
      }
      return;
    }

    const afterScore = brief.projectedAfterScore ?? brief.beforeScore;
    const gain = Math.max(0, brief.projectedGain ?? afterScore - brief.beforeScore);
    if (scoreBeforeAfterLine) {
      scoreBeforeAfterLine.textContent = isJa
        ? `改修前 ${brief.beforeScore} → 改修後予測 ${afterScore} / 100 (+${gain}点)`
        : `Before ${brief.beforeScore} -> Projected ${afterScore} / 100 (+${gain} pts)`;
    }
    if (triageTempBadge) {
      const cls =
        brief.overallTemperature === 'must-fix'
          ? 'pill pill-crimson'
          : brief.overallTemperature === 'recommended'
            ? 'pill pill-amber'
            : 'pill pill-emerald';
      triageTempBadge.className = cls;
      triageTempBadge.textContent = isJa ? brief.temperatureLabelJa : brief.temperatureLabelEn;
    }
    if (bottomLineText) {
      bottomLineText.textContent = isJa
        ? `つまり何が言いたいか: ${brief.bottomLineJa}`
        : `Bottom Line: ${brief.bottomLineEn}`;
    }
    if (prosSummaryText) {
      const list = isJa ? brief.prosSummaryJa : brief.prosSummaryEn;
      prosSummaryText.textContent = isJa
        ? `メリット: ${(list || []).join(' / ')}`
        : `Pros: ${(list || []).join(' / ')}`;
    }
    if (consSummaryText) {
      const list = isJa ? brief.consSummaryJa : brief.consSummaryEn;
      consSummaryText.textContent = isJa
        ? `デメリット・注意点: ${(list || []).join(' / ')}`
        : `Cons / Trade-offs: ${(list || []).join(' / ')}`;
    }
  }

  /**
   * @param {any} ledger
   */
  function renderAuditCoverageGaps(ledger) {
    if (!updateActionsList) return;
    clearChildren(updateActionsList);
    if (!ledger || !Array.isArray(ledger.gaps)) return;
    const isJa = uiLang === 'ja';
    for (const gap of ledger.gaps) {
      const samples = Array.isArray(gap.samplePaths) && gap.samplePaths.length > 0 ? ` (${gap.samplePaths.join(', ')})` : '';
      const text = isJa
        ? `⚠️ 未カバー / 限界開示 [${gap.category}]: ${gap.labelJa}${samples} → ${gap.actionJa}`
        : `⚠️ Coverage Boundary [${gap.category}]: ${gap.labelEn}${samples} -> ${gap.actionEn}`;
      updateActionsList.appendChild(el('li', 'attack-path-item', text));
    }
  }

  /**
   * @param {any} cert
   */
  function renderDestructionCertificate(cert) {
    if (!destructionCertTbody) return;
    clearChildren(destructionCertTbody);
    if (!cert) return;
    if (destructionCertBadge) {
      destructionCertBadge.textContent = cert.verified
        ? '✓ ECDSA P-256 VERIFIED • DoD 5220.22-M (3-Pass)'
        : '⚠️ UNVERIFIED';
    }
    const rows = [
      ['証明書ID (Certificate ID)', `${cert.certificateId} (${cert.issuedAt})`],
      ['対象リポジトリ保護モード', String(cert.targetReadOnlyMode)],
      [
        '一時領域隔離 & 暗号化規格',
        `ACL ${cert.ephemeralVaultAcl} + ${cert.encryptionStandard} (SHA-256: ${cert.fernetCiphertextSha256})`,
      ],
      [
        '完全消去規格 (Sanitization Standard)',
        `${cert.sanitizationStandard} (${cert.passesCompleted} パス上書き完了 • 計 ${cert.totalBytesOverwritten} bytes 消去 • Pass-3 SHA-256: ${cert.pass3OverwriteSha256})`,
      ],
      [
        '暗号署名アルゴリズム',
        `${cert.signatureAlgorithm} (検証ステータス: ${cert.verified ? 'VERIFIED' : 'FAILED'})`,
      ],
      ['公開鍵フィンガープリント (SPKI SHA-256)', String(cert.publicKeyFingerprintSha256)],
      ['ECDSA P-256 デジタル署名 (Base64URL)', String(cert.signatureBase64Url)],
    ];
    for (const [label, value] of rows) {
      const tr = el('tr');
      const th = el('th', '', label);
      th.setAttribute('scope', 'row');
      tr.appendChild(th);
      tr.appendChild(el('td', 'mono-path', value));
      destructionCertTbody.appendChild(tr);
    }
  }

  /**
   * @param {any[]} summaries
   */
  function renderStackCards(summaries) {
    clearChildren(stackGrid);
    for (const s of summaries) {
      const hasAnyFinding = s.criticalCount + s.highCount + s.mediumCount + s.lowCount > 0;
      const isStackUnscoped = s.detectedFiles === 0 && !hasAnyFinding;
      const stateClass =
        s.criticalCount + s.highCount > 0
          ? 'status-exposed'
          : isStackUnscoped
            ? 'status-attention'
            : 'status-hardened';
      const card = el('article', `card stack-card ${stateClass}`);

      const top = el('div', 'stack-card-top');
      top.appendChild(el('h3', 'stack-title', s.label));
      const scoreSpan = el('span', 'stack-score', isStackUnscoped ? 'N/A' : `${s.defenseScore}`);
      top.appendChild(scoreSpan);
      card.appendChild(top);

      card.appendChild(
        el(
          'p',
          'stack-meta',
          `対象 ${s.detectedFiles} files • Critical ${s.criticalCount} / High ${s.highCount} / Med ${s.mediumCount}`,
        ),
      );

      const tagsWrap = el('div', 'control-tags');
      if (s.verifiedControls && s.verifiedControls.length > 0) {
        for (const ctrl of s.verifiedControls.slice(0, 3)) {
          tagsWrap.appendChild(el('span', 'control-tag', `✓ ${ctrl}`));
        }
      } else {
        tagsWrap.appendChild(
          el(
            'span',
            s.criticalCount + s.highCount > 0 ? 'pill pill-crimson' : 'telemetry-item',
            s.criticalCount + s.highCount > 0
              ? '⚠️ 防御パッチ要適用'
              : isStackUnscoped
                ? '対象外 (0 files)'
                : '指摘なし (対象ファイル走査済)',
          ),
        );
      }
      card.appendChild(tagsWrap);
      stackGrid.appendChild(card);
    }
  }

  /**
   * Builds accessible SVG trust-boundary architecture map via createElementNS (zero innerHTML).
   * @param {{ nodes: any[], edges: any[] }} graph
   */
  function renderTrustGraphSvg(graph) {
    clearChildren(trustMapContainer);
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 880 210');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', '4層信頼境界ステータス図');

    const positions = [
      { x: 20, y: 45 },
      { x: 238, y: 45 },
      { x: 456, y: 45 },
      { x: 674, y: 45 },
    ];

    // Draw edges first
    graph.edges.forEach((edge, idx) => {
      const p1 = positions[idx];
      const p2 = positions[idx + 1];
      if (!p1 || !p2) return;

      const line = document.createElementNS(ns, 'line');
      line.setAttribute('x1', String(p1.x + 186));
      line.setAttribute('y1', String(p1.y + 55));
      line.setAttribute('x2', String(p2.x));
      line.setAttribute('y2', String(p2.y + 55));
      line.setAttribute('stroke', edge.riskLevel === 'high' ? '#e11d48' : '#0284c7');
      line.setAttribute('stroke-width', '2.5');
      if (edge.riskLevel === 'high') {
        line.setAttribute('stroke-dasharray', '5 4');
      }
      svg.appendChild(line);

      const protoLabel = document.createElementNS(ns, 'text');
      protoLabel.setAttribute('x', String((p1.x + 186 + p2.x) / 2));
      protoLabel.setAttribute('y', '28');
      protoLabel.setAttribute('text-anchor', 'middle');
      protoLabel.setAttribute('fill', '#0369a1');
      protoLabel.setAttribute('font-size', '10');
      protoLabel.setAttribute('font-weight', '500');
      protoLabel.textContent = edge.protocol;
      svg.appendChild(protoLabel);
    });

    // Draw trust boundary nodes
    graph.nodes.forEach((node, idx) => {
      const pos = positions[idx] || { x: 20 + idx * 215, y: 45 };
      const strokeColor =
        node.status === 'exposed'
          ? '#e11d48'
          : node.status === 'attention'
            ? '#d97706'
            : '#059669';
      const fillBg =
        node.status === 'exposed'
          ? '#fff1f2'
          : node.status === 'attention'
            ? '#fffbeb'
            : '#ecfdf5';

      const g = document.createElementNS(ns, 'g');

      const rect = document.createElementNS(ns, 'rect');
      rect.setAttribute('x', String(pos.x));
      rect.setAttribute('y', String(pos.y));
      rect.setAttribute('width', '186');
      rect.setAttribute('height', '114');
      rect.setAttribute('rx', '10');
      rect.setAttribute('fill', fillBg);
      rect.setAttribute('stroke', strokeColor);
      rect.setAttribute('stroke-width', '1.8');
      g.appendChild(rect);

      const zoneTxt = document.createElementNS(ns, 'text');
      zoneTxt.setAttribute('x', String(pos.x + 14));
      zoneTxt.setAttribute('y', String(pos.y + 24));
      zoneTxt.setAttribute('fill', '#0369a1');
      zoneTxt.setAttribute('font-size', '9.5');
      zoneTxt.setAttribute('font-weight', '600');
      zoneTxt.textContent = `ZONE: ${String(node.zone).toUpperCase()}`;
      g.appendChild(zoneTxt);

      const titleTxt = document.createElementNS(ns, 'text');
      titleTxt.setAttribute('x', String(pos.x + 14));
      titleTxt.setAttribute('y', String(pos.y + 48));
      titleTxt.setAttribute('fill', '#0f172a');
      titleTxt.setAttribute('font-size', '12.5');
      titleTxt.setAttribute('font-weight', '600');
      titleTxt.textContent = node.label;
      g.appendChild(titleTxt);

      const statusTxt = document.createElementNS(ns, 'text');
      statusTxt.setAttribute('x', String(pos.x + 14));
      statusTxt.setAttribute('y', String(pos.y + 74));
      statusTxt.setAttribute('fill', strokeColor);
      statusTxt.setAttribute('font-size', '11.5');
      statusTxt.setAttribute('font-weight', '600');
      statusTxt.textContent =
        node.findingCount > 0 ? `⚠️ リスク検出 ${node.findingCount} 件` : '✓ 防御境界パス';
      g.appendChild(statusTxt);

      const subTxt = document.createElementNS(ns, 'text');
      subTxt.setAttribute('x', String(pos.x + 14));
      subTxt.setAttribute('y', String(pos.y + 96));
      subTxt.setAttribute('fill', '#475569');
      subTxt.setAttribute('font-size', '10');
      subTxt.textContent = String(node.summary).slice(0, 22);
      g.appendChild(subTxt);

      svg.appendChild(g);
    });

    trustMapContainer.appendChild(svg);
  }

  /**
   * @param {any[]} steps
   */
  function renderRoadmap(steps) {
    clearChildren(roadmapList);
    for (const step of steps) {
      const li = el('li', 'roadmap-step');
      li.appendChild(el('div', 'roadmap-phase', `${step.phase} • ${formatStackLabel(step.targetStack)}`));
      li.appendChild(el('h3', 'roadmap-title', step.title));
      li.appendChild(el('p', 'roadmap-action', step.action));
      roadmapList.appendChild(li);
    }
  }

  /**
   * @param {number} value
   * @param {string} fillClass
   */
  function createMeter(value, fillClass) {
    const wrap = el('span', 'meter-inline');
    const track = el('span', 'meter-track');
    const fill = el('span', `meter-fill ${fillClass}`);
    fill.style.width = `${Math.max(4, Math.min(100, value))}%`;
    track.appendChild(fill);
    wrap.appendChild(track);
    wrap.appendChild(el('span', '', `${value}%`));
    return wrap;
  }

  /**
   * @param {any[]} strideItems
   */
  function renderStrideTable(strideItems) {
    clearChildren(strideTbody);
    for (const item of strideItems) {
      const tr = el('tr');
      const th = el('th', '', item.category);
      th.setAttribute('scope', 'row');
      tr.appendChild(th);

      const tdExposure = el('td');
      tdExposure.appendChild(
        createMeter(
          item.exposureScore,
          item.exposureScore >= 45 ? 'fill-crimson' : 'fill-blue',
        ),
      );
      tr.appendChild(tdExposure);

      const tdReadiness = el('td');
      tdReadiness.appendChild(createMeter(item.readinessScore, 'fill-emerald'));
      tr.appendChild(tdReadiness);

      tr.appendChild(el('td', '', item.topRiskSummary));
      tr.appendChild(el('td', '', item.primaryDefense));
      strideTbody.appendChild(tr);
    }
  }

  /**
   * @param {any[]} findings
   */
  function renderFindingsTable(findings) {
    clearChildren(findingsTbody);
    const filtered =
      activeStackFilter === 'all'
        ? findings
        : findings.filter((f) => f.stack === activeStackFilter);

    if (filtered.length === 0) {
      const tr = el('tr');
      const th = el('th', '', '✓ 指摘なし');
      th.setAttribute('scope', 'row');
      tr.appendChild(th);
      const td = el('td', '', '選択されたスタック範囲で構造的露出は検出されませんでした。');
      td.setAttribute('colspan', '6');
      tr.appendChild(td);
      findingsTbody.appendChild(tr);
      return;
    }

    const isJa = uiLang === 'ja';
    for (const f of filtered) {
      const tr = el('tr');

      const th = el('th');
      th.setAttribute('scope', 'row');
      const badge = el('span', severityBadgeClass(f.severity), `${f.ruleId} • ${String(f.severity).toUpperCase()}`);
      th.appendChild(badge);
      tr.appendChild(th);

      const tdTriage = el('td');
      const t = f.triage;
      const triageCls =
        t?.temperature === 'must-fix'
          ? 'pill pill-crimson'
          : t?.temperature === 'recommended'
            ? 'pill pill-amber'
            : 'pill pill-emerald';
      const triageTxt = t
        ? (isJa ? t.temperatureLabelJa : t.temperatureLabelEn)
        : (isJa ? '未分類' : 'Unclassified');
      tdTriage.appendChild(el('span', triageCls, triageTxt));
      tr.appendChild(tdTriage);

      tr.appendChild(el('td', '', formatStackLabel(f.stack)));
      tr.appendChild(el('td', 'mono-path', `${f.filePath}:${f.line}`));
      tr.appendChild(el('td', '', `${f.stride} (${f.cwe})`));
      tr.appendChild(el('td', '', f.title));

      const tdAction = el('td');
      const openBtn = /** @type {HTMLButtonElement} */ (
        el('button', 'btn btn-outline btn-sm', '防御パッチを表示')
      );
      openBtn.type = 'button';
      openBtn.addEventListener('click', () => openPatchModal(f));
      tdAction.appendChild(openBtn);
      tr.appendChild(tdAction);

      findingsTbody.appendChild(tr);
    }
  }

  /**
   * @param {any} finding
   */
  function openPatchModal(finding) {
    dialogMetaKicker.textContent = `${finding.ruleId} • ${finding.cwe} • ${finding.owaspAsvs}`;
    dialogTitle.textContent = finding.title;
    dialogLocation.textContent = `${finding.filePath} (Line ${finding.line})`;
    dialogSnippet.textContent = finding.snippetRedacted;
    dialogRootCause.textContent = finding.rootCause;
    const isJa = uiLang === 'ja';
    const t = finding.triage;
    if (dialogTriageLine) {
      dialogTriageLine.textContent = t
        ? (isJa ? `改修の必要性温度感: ${t.temperatureLabelJa}` : `Necessity Temperature: ${t.temperatureLabelEn}`)
        : '';
    }
    if (dialogProsLine) {
      dialogProsLine.textContent = t
        ? (isJa ? `メリット: ${t.prosJa}` : `Pros: ${t.prosEn}`)
        : '';
    }
    if (dialogConsLine) {
      dialogConsLine.textContent = t
        ? (isJa ? `デメリット・注意点: ${t.consJa}` : `Cons / Trade-offs: ${t.consEn}`)
        : '';
    }
    dialogPatch.textContent = finding.defensivePatch;
    dialogVerify.textContent = finding.verificationHint;
    copyPatchBtn.textContent = 'パッチをコピー';
    dialog.showModal();
  }

  copyPatchBtn.addEventListener('click', async () => {
    const text = dialogPatch.textContent || '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      copyPatchBtn.textContent = '✓ コピー完了';
    } catch {
      copyPatchBtn.textContent = '選択してコピーしてください';
    }
  });

  if (copyPromptBtn) {
    copyPromptBtn.addEventListener('click', async () => {
      const promptText = latestReport?.remediationPrompt || '';
      if (!promptText) {
        setStatus('まず監査を実行して修正プロンプトを生成してください。', true);
        return;
      }
      try {
        await navigator.clipboard.writeText(promptText);
        copyPromptBtn.textContent = '✓ プロンプトをコピー済';
        setStatus('第一原理ガード付き修正プロンプトをクリップボードにコピーしました。', false);
      } catch {
        setStatus('クリップボードへのコピーがブロックされました。CLI (--emit-prompt) をご利用ください。', true);
      }
    });
  }

  /**
   * @param {{ targetPath: string, mode: string, apiKey?: string, excludeFixtures?: boolean }} reqData
   */
  async function runAuditRequest(reqData) {
    setStatus('静的ルール走査 & 信頼境界脅威シミュレーションを実行中...', false);
    try {
      const response = await fetch('/api/audit', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Longinus-Csrf': csrfToken,
        },
        body: JSON.stringify(reqData),
      });
      const json = await response.json();
      if (!response.ok) {
        setStatus(`エラー: ${json.error || '監査リクエストに失敗しました。'}`, true);
        return;
      }
      latestExcludeFixtures = Boolean(reqData.excludeFixtures);
      renderReport(json);
      void runUpdatePlanRequest(reqData.targetPath, false);
    } catch (err) {
      setStatus(`通信エラー: ${err instanceof Error ? err.message : String(err)}`, true);
    }
  }

  // Filter buttons
  document.querySelectorAll('[data-stack-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-stack-filter]').forEach((b) => b.classList.remove('chip-active'));
      btn.classList.add('chip-active');
      activeStackFilter = btn.getAttribute('data-stack-filter') || 'all';
      if (latestReport) {
        renderFindingsTable(latestReport.findings);
      }
    });
  });

  // Form submit
  const form = document.getElementById('audit-form');
  if (form) {
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const targetPath = targetInput.value.trim();
      if (!targetPath) {
        setStatus('エラー: ローカルリポジトリのパスを入力してください。', true);
        return;
      }
      const payload = {
        targetPath,
        mode: modeSelect.value,
        excludeFixtures: excludeFixturesFlag && targetPath === presets.selfPath,
      };
      if (apiKeyInput.value.trim()) {
        payload.apiKey = apiKeyInput.value.trim();
      }
      void runAuditRequest(payload);
    });
  }

  // Presets
  const fixtureBtn = document.getElementById('preset-fixture-btn');
  if (fixtureBtn) {
    fixtureBtn.addEventListener('click', () => {
      excludeFixturesFlag = false;
      targetInput.value = presets.fixturePath;
      void runAuditRequest({
        targetPath: presets.fixturePath,
        mode: modeSelect.value,
        ...(apiKeyInput.value.trim() ? { apiKey: apiKeyInput.value.trim() } : {}),
      });
    });
  }

  const selfBtn = document.getElementById('preset-self-btn');
  if (selfBtn) {
    selfBtn.addEventListener('click', () => {
      excludeFixturesFlag = true;
      targetInput.value = presets.selfPath;
      void runAuditRequest({
        targetPath: presets.selfPath,
        mode: modeSelect.value,
        excludeFixtures: true,
        ...(apiKeyInput.value.trim() ? { apiKey: apiKeyInput.value.trim() } : {}),
      });
    });
  }

  /**
   * @param {any} portfolio
   */
  function renderPortfolioMatrix(portfolio) {
    if (!portfolioSection || !portfolioKpis || !portfolioTbody) return;
    portfolioSection.hidden = false;

    clearChildren(portfolioKpis);
    const repoCountLabel =
      typeof portfolio.evaluatedRepos === 'number' && portfolio.evaluatedRepos < portfolio.totalRepos
        ? `対象プロダクト: ${portfolio.totalRepos} 件（評価済 ${portfolio.evaluatedRepos} 件）`
        : `対象プロダクト: ${portfolio.totalRepos} 件`;
    const fleetMetrics = [
      repoCountLabel,
      `平均防御スコア: ${portfolio.averageDefenseScore} / 100`,
      `Critical 要対処: ${portfolio.criticalReposCount} リポジトリ`,
      `ローカル保護機密: ${portfolio.totalRedactedSecrets} 箇所`,
    ];
    for (const item of fleetMetrics) {
      portfolioKpis.appendChild(el('span', 'telemetry-item', item));
    }

    clearChildren(portfolioTbody);
    for (const repo of portfolio.repos) {
      const tr = el('tr');

      const th = el('th', '', repo.dirName);
      th.setAttribute('scope', 'row');
      tr.appendChild(th);

      const tdScore = el('td');
      const isEvaluated = repo.evaluated !== false;
      const scoreBadgeClass = !isEvaluated
        ? 'pill pill-blue'
        : repo.overallDefenseScore >= 85
          ? 'pill pill-emerald'
          : repo.overallDefenseScore >= 60
            ? 'pill pill-amber'
            : 'pill pill-crimson';
      const scoreText = isEvaluated ? `${repo.overallDefenseScore} / 100` : 'N/A (UNSCOPED)';
      tdScore.appendChild(el('span', scoreBadgeClass, scoreText));
      tr.appendChild(tdScore);

      const truncTag = repo.scanTruncated ? ' (部分走査)' : '';
      tr.appendChild(el('td', '', `${repo.scannedFiles} files${truncTag}`));

      const tdCounts = el(
        'td',
        '',
        !isEvaluated
          ? '— 未評価 (0 code files)'
          : repo.criticalCount + repo.highCount > 0
            ? `⚠️ C:${repo.criticalCount} / H:${repo.highCount} / M:${repo.mediumCount}`
            : `✓ C:0 / H:0 / M:${repo.mediumCount}`,
      );
      tr.appendChild(tdCounts);

      tr.appendChild(el('td', '', repo.topAction));

      const tdAction = el('td');
      const inspectBtn = /** @type {HTMLButtonElement} */ (
        el('button', 'btn btn-outline btn-sm', '詳細分析')
      );
      inspectBtn.type = 'button';
      inspectBtn.addEventListener('click', () => {
        const isSelf = repo.targetPath === presets.selfPath;
        excludeFixturesFlag = isSelf;
        targetInput.value = repo.targetPath;
        void runAuditRequest({
          targetPath: repo.targetPath,
          mode: modeSelect.value,
          ...(isSelf ? { excludeFixtures: true } : {}),
          ...(apiKeyInput.value.trim() ? { apiKey: apiKeyInput.value.trim() } : {}),
        });
        overallScoreEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
      tdAction.appendChild(inspectBtn);
      tr.appendChild(tdAction);

      portfolioTbody.appendChild(tr);
    }
  }

  const portfolioBtn = document.getElementById('preset-portfolio-btn');
  if (portfolioBtn) {
    portfolioBtn.addEventListener('click', async () => {
      setStatus('ローカル全プロダクトの読取専用・0トークン予防姿勢監査を実行中...', false);
      try {
        const res = await fetch('/api/portfolio', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Longinus-Csrf': csrfToken,
          },
          body: '{}',
        });
        const json = await res.json();
        if (!res.ok) {
          setStatus(`エラー: ${json.error || '一括監査リクエストに失敗しました。'}`, true);
          return;
        }
        renderPortfolioMatrix(json);
        setStatus(
          `全 ${json.totalRepos} プロダクトの一括防御姿勢監査が完了しました（平均スコア ${json.averageDefenseScore}/100 • ${json.durationMs}ms）。`,
          false,
        );
      } catch (err) {
        setStatus(`通信エラー: ${err instanceof Error ? err.message : String(err)}`, true);
      }
    });
  }

  const closePortfolioBtn = document.getElementById('close-portfolio-btn');
  if (closePortfolioBtn && portfolioSection) {
    closePortfolioBtn.addEventListener('click', () => {
      portfolioSection.hidden = true;
    });
  }

  // Reactive consulting WBS preview when switching audience radio buttons
  document.querySelectorAll('input[name="audience"]').forEach((radio) => {
    radio.addEventListener('change', () => {
      if (latestReport?.consultingSummary) {
        renderConsultingPosture(latestReport.consultingSummary);
      }
    });
  });

  // Export Full Unified Consulting Blueprint Markdown via canonical server synthesizer
  const exportBtn = document.getElementById('export-md-btn');
  if (exportBtn) {
    exportBtn.addEventListener('click', async () => {
      if (!latestReport) return;
      const audience = getSelectedAudience();
      setStatus(`コンサルティング設計書 (${audience.toUpperCase()}) を生成中...`, false);
      try {
        const res = await fetch('/api/blueprint', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Longinus-Csrf': csrfToken,
          },
          body: JSON.stringify({
            targetPath: latestReport.targetPath,
            audience,
            lang: 'ja',
            emitPatch: true,
            excludeFixtures: latestExcludeFixtures,
          }),
        });
        if (!res.ok) {
          setStatus('エラー: コンサルティング設計書の生成に失敗しました。', true);
          return;
        }
        const blueprintText = await res.text();
        const blob = new Blob([blueprintText], { type: 'text/markdown;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `longinus-consulting-blueprint-${latestReport.repoName}-${audience}.md`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        setStatus(`コンサルティング設計書 (.md) を出力しました (${latestReport.repoName} • ${audience.toUpperCase()})`, false);
      } catch (err) {
        setStatus(`通信エラー: ${err instanceof Error ? err.message : String(err)}`, true);
      }
    });
  }

  // Export SARIF 2.1.0 Report via canonical server serializer
  const exportSarifBtn = document.getElementById('export-sarif-btn');
  if (exportSarifBtn) {
    exportSarifBtn.addEventListener('click', async () => {
      if (!latestReport) return;
      try {
        const res = await fetch('/api/sarif', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Longinus-Csrf': csrfToken,
          },
          body: JSON.stringify({
            targetPath: latestReport.targetPath,
            mode: 'deterministic',
            excludeFixtures: latestExcludeFixtures,
          }),
        });
        if (!res.ok) {
          setStatus('エラー: SARIF レポート生成に失敗しました。', true);
          return;
        }
        const sarifText = await res.text();
        const blob = new Blob([sarifText], { type: 'application/sarif+json;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `longinus-defense-report-${latestReport.repoName}.sarif`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        setStatus(`SARIF 2.1.0 レポートを出力しました (${latestReport.repoName})`, false);
      } catch (err) {
        setStatus(`通信エラー: ${err instanceof Error ? err.message : String(err)}`, true);
      }
    });
  }

  /**
   * Trusted-Types-safe EN / JA Web UI label switcher (textContent only, zero innerHTML).
   * @param {'ja' | 'en'} nextLang
   */
  function applyUiLanguage(nextLang) {
    uiLang = nextLang;
    document.documentElement.lang = nextLang;
    const isJa = nextLang === 'ja';
    const textMap = {
      'scan-form-heading': isJa ? '監査対象リポジトリ & 推論モード指定' : 'Target Repository & Reasoning Engine',
      'preset-portfolio-btn': isJa ? '全プロダクト一括監査' : 'Fleet Portfolio Scan',
      'preset-fixture-btn': isJa ? '4スタック脆弱サンプル検証' : '4-Stack Sample Fixture',
      'preset-self-btn': isJa ? 'Longinus 自己防御監査' : 'Longinus Self-Audit',
      'export-md-btn': isJa ? 'コンサル設計書出力 (.md)' : 'Export Blueprint (.md)',
      'export-sarif-btn': isJa ? 'SARIF出力 (.sarif)' : 'Export SARIF (.sarif)',
      'run-update-plan-btn': isJa ? '/update 依存最適解' : '/update Optimal Plan',
      'run-audit-btn': isJa ? '予防脅威シミュレーション実行' : 'Run Security Simulation',
      'consulting-posture-heading': isJa ? 'クラウド成熟度・クロス境界攻撃経路・コンサル代替試算' : 'L0 Cloud Maturity, Attack Paths & WBS Consulting ROI',
      'craft-posture-heading': isJa ? '直交スキル・設計純度診断 (LNG-CRAFT)' : 'Orthogonal Craft & Testability (LNG-CRAFT)',
      'trust-map-heading': isJa ? '攻撃表面 & 信頼境界マップ' : 'Attack Surface & Trust Boundary Map',
      'roadmap-heading': isJa ? '予防ハードニング優先ロードマップ' : 'Prioritized Remediation Roadmap',
      'update-plan-heading': isJa
        ? '/update 依存関係最適化・PHP/JS対応・推奨最高峰AIモデル'
        : '/update Dependency Solver, PHP/JS Coverage & Frontier AI Models',
      'destruction-cert-heading': isJa
        ? '米国国防総省規格 DoD 5220.22-M 3パス消去 & ECDSA P-256 暗号署名入りデータ破棄証明書'
        : 'DoD 5220.22-M 3-Pass Wipe & ECDSA P-256 Signed Certificate of Data Destruction',
      'copy-prompt-btn': isJa ? '修正プロンプトをコピー' : 'Copy Remediation Prompt',
      'tech-bento-title1': isJa ? '全技術基盤を、' : 'Every Stack,',
      'tech-bento-title2': isJa ? '1つの盾で。' : 'One Sovereign Shield.',
      'tech-bento-desc': isJa
        ? 'クラウド、バックエンド、フロントエンド、言語、フレームワーク、ロックファイルを単一カタログ（SSOT）から自動描写。監査対象で検出された技術はシアン枠でハイライトされます。'
        : 'Infra, backend, frontend, languages, frameworks, and lockfiles rendered dynamically from one SSOT catalog. Stacks detected in the active workspace glow cyan.',
      'tech-stat-total-lbl': isJa
        ? '対応インフラ・言語・FW・パッケージ'
        : 'Supported Clouds, Languages, FWs & Packages',
      'tech-stat-osv-lbl': isJa
        ? 'OSV 依存最適解ロックファイル基盤 (20言語出力)'
        : 'OSV Lockfile Solver Ecosystems (20 Locales)',
      'th-triage': isJa ? '改修温度感' : 'Triage',
    };
    for (const [id, label] of Object.entries(textMap)) {
      const node = document.getElementById(id);
      if (node) node.textContent = label;
    }
    if (langToggleBtn) {
      langToggleBtn.textContent = isJa ? 'EN / 日本語 (現在: JA)' : 'EN / 日本語 (Active: EN)';
    }
    renderTechCatalog();
    if (latestReport) {
      const isUnscoped =
        latestReport.scannedFiles === 0 ||
        (Array.isArray(latestReport.stackSummaries) &&
          latestReport.stackSummaries.every((s) => !s.evaluated));
      renderDecisionBrief(latestReport.decisionBrief, isUnscoped);
      renderFindingsTable(latestReport.findings);
    }
    if (latestUpdatePlanPayload) {
      renderUpdatePlan(latestUpdatePlanPayload);
    } else if (latestReport?.coverageLedger) {
      renderAuditCoverageGaps(latestReport.coverageLedger);
    }
  }

  /**
   * Builds a local SVG node via createElementNS (zero innerHTML / zero external requests).
   * @param {any} item
   */
  function buildBrandSvg(item) {
    const svgNs = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNs, 'svg');
    svg.setAttribute('viewBox', item.svgViewBox || '0 0 24 24');
    svg.setAttribute('class', 'tech-tile-icon');
    svg.setAttribute('aria-hidden', 'true');
    for (const d of item.svgPaths || []) {
      const pathNode = document.createElementNS(svgNs, 'path');
      pathNode.setAttribute('d', d);
      pathNode.setAttribute('fill', item.brandHex || '#64d2ff');
      svg.appendChild(pathNode);
    }
    return svg;
  }

  function renderTechCatalog() {
    if (!techBentoGrid || !techCategoryFilters) return;
    const isJa = uiLang === 'ja';
    clearChildren(techCategoryFilters);

    const filterChoices = [
      { id: 'all', label: isJa ? `すべて (${techCatalog.length})` : `All (${techCatalog.length})` },
      ...techCategories.map((cat) => {
        const count = techCatalog.filter((it) => it.category === cat.id).length;
        return {
          id: cat.id,
          label: `${isJa ? cat.labelJa : cat.labelEn} (${count})`,
        };
      }),
    ];
    for (const choice of filterChoices) {
      const btn = el(
        'button',
        choice.id === activeTechCategory ? 'tech-filter-pill tech-filter-active' : 'tech-filter-pill',
        choice.label,
      );
      btn.setAttribute('type', 'button');
      btn.addEventListener('click', () => {
        activeTechCategory = choice.id;
        renderTechCatalog();
      });
      techCategoryFilters.appendChild(btn);
    }

    clearChildren(techBentoGrid);
    const visibleItems =
      activeTechCategory === 'all'
        ? techCatalog
        : techCatalog.filter((item) => item.category === activeTechCategory);

    for (const item of visibleItems) {
      const isDetected =
        Array.isArray(item.matchTokens) &&
        item.matchTokens.some((tok) => detectedTechTokens.has(String(tok).toLowerCase()));
      const tile = el('div', isDetected ? 'tech-tile tech-tile-featured' : 'tech-tile');
      tile.setAttribute('title', `${item.name} — ${isJa ? item.subtitleJa : item.subtitleEn} (${item.evidenceSource})`);
      tile.appendChild(buildBrandSvg(item));
      tile.appendChild(el('div', 'tech-tile-name', item.name));
      tile.appendChild(el('div', 'tech-tile-sub', isJa ? item.subtitleJa : item.subtitleEn));
      techBentoGrid.appendChild(tile);
    }

    if (techStatTotalVal && techSummary) {
      techStatTotalVal.textContent = String(techSummary.totalTechnologies ?? techCatalog.length);
    } else if (techStatTotalVal) {
      techStatTotalVal.textContent = String(techCatalog.length);
    }
    if (techStatOsvVal && techSummary) {
      techStatOsvVal.textContent = String(techSummary.osvEcosystemCount ?? 10);
    }
  }

  /**
   * @param {any} payload
   */
  function renderUpdatePlan(payload) {
    if (!updateOsvBadge || !updatePlanKpis || !updateFrameworksList || !updateActionsList) return;
    latestUpdatePlanPayload = payload;
    const preflight = payload?.preflight;
    clearChildren(updatePlanKpis);
    clearChildren(updateFrameworksList);
    clearChildren(updateActionsList);
    if (!preflight) return;

    const isJa = uiLang === 'ja';
    const stackKeys = Object.keys(preflight.detectedStacks || {});
    const tokens = new Set();
    for (const key of stackKeys) tokens.add(String(key).toLowerCase());
    for (const fw of preflight.detectedFrameworks || []) tokens.add(String(fw).toLowerCase());
    for (const eco of Object.keys(preflight.osvAudit?.byEcosystem || {})) tokens.add(String(eco).toLowerCase());
    if (preflight.git) {
      if ((preflight.githubActions?.workflowFiles ?? 0) > 0) tokens.add('github-actions');
      if ((preflight.mcpPins?.length ?? 0) > 0) tokens.add('mcp');
    }
    detectedTechTokens = tokens;
    if (payload.techCatalogSummary) {
      techSummary = payload.techCatalogSummary;
    }
    renderTechCatalog();
    const osvVerified =
      preflight.osvAudit.status === 'ok' || preflight.osvAudit.status === 'no-lockfile-packages';
    updateOsvBadge.textContent = `OSV: ${preflight.osvAudit.status} • ${preflight.osvAudit.scannedPackages} pkgs`;
    updateOsvBadge.className =
      preflight.osvAudit.vulnerablePackageCount > 0
        ? 'pill pill-crimson'
        : osvVerified
          ? 'pill pill-emerald'
          : 'pill pill-blue';

    const updBrief = preflight.decisionBrief;
    const kpis = [
      ...(typeof preflight.hygieneScore === 'number'
        ? [
            isJa
              ? `健全度スコア: ${preflight.hygieneScore} → ${updBrief?.projectedAfterScore ?? preflight.hygieneScore} / 100`
              : `Hygiene: ${preflight.hygieneScore} -> ${updBrief?.projectedAfterScore ?? preflight.hygieneScore} / 100`,
          ]
        : []),
      ...(updBrief
        ? [isJa ? updBrief.temperatureLabelJa : updBrief.temperatureLabelEn]
        : []),
      isJa ? `検出スタック: ${stackKeys.length}` : `Stacks: ${stackKeys.length}`,
      isJa ? `Tier A 安全削除候補: ${preflight.cleanup.safeAutoDelete.length} 件` : `Tier A Temp Junk: ${preflight.cleanup.safeAutoDelete.length}`,
      isJa ? `Tier B キャッシュ: ${preflight.cleanup.reclaimableCaches.length} 件` : `Tier B Caches: ${preflight.cleanup.reclaimableCaches.length}`,
      isJa
        ? `Actions 未固定: ${preflight.githubActions.unpinnedReferences.length} 件`
        : `Unpinned Actions: ${preflight.githubActions.unpinnedReferences.length}`,
    ];
    for (const item of kpis) {
      updatePlanKpis.appendChild(el('span', 'telemetry-item', item));
    }

    for (const fw of preflight.detectedFrameworks || []) {
      updateFrameworksList.appendChild(el('span', 'pill pill-blue', String(fw)));
    }
    for (const m of payload.recommendedModels || []) {
      updateFrameworksList.appendChild(el('span', 'pill pill-emerald', `${m.displayName} (${m.modelId})`));
    }

    if (updBrief) {
      updateActionsList.appendChild(
        el(
          'li',
          updBrief.overallTemperature === 'must-fix' ? 'attack-path-item exposed' : 'attack-path-item',
          isJa
            ? `つまり何が言いたいか: ${updBrief.bottomLineJa}`
            : `Bottom Line: ${updBrief.bottomLineEn}`,
        ),
      );
    }

    if (Array.isArray(preflight.optimalActions) && preflight.optimalActions.length > 0) {
      for (const act of preflight.optimalActions) {
        updateActionsList.appendChild(
          el(
            'li',
            act.tier === 'tier1-safe' ? 'attack-path-item' : 'attack-path-item exposed',
            `[${act.tier}] ${act.ecosystem}:${act.package} ${act.currentVersion} -> ${act.recommendedTargetVersion ?? 'mitigate'} — ${act.reason}`,
          ),
        );
      }
    } else {
      updateActionsList.appendChild(
        el(
          'li',
          'attack-path-item',
          isJa
            ? '✓ 検出されたロックファイルと依存制約に非破壊の競合・未解決脆弱性はありません。推奨最高峰 AI モデル編成を表示しています。'
            : '✓ Dependency constraints and indexed lockfiles are clean. Displaying Frontier AI Model recommendations for /longinus runs.',
        ),
      );
    }
    const gaps = preflight.coverageLedger?.gaps;
    if (Array.isArray(gaps) && gaps.length > 0) {
      for (const gap of gaps) {
        const samples = Array.isArray(gap.samplePaths) && gap.samplePaths.length > 0 ? ` (${gap.samplePaths.join(', ')})` : '';
        const text = isJa
          ? `⚠️ 未カバー / 限界開示 [${gap.category}]: ${gap.labelJa}${samples} → ${gap.actionJa}`
          : `⚠️ Coverage Boundary [${gap.category}]: ${gap.labelEn}${samples} -> ${gap.actionEn}`;
        updateActionsList.appendChild(el('li', 'attack-path-item', text));
      }
    }
  }

  /**
   * @param {string} targetPath
   * @param {boolean} live
   */
  async function runUpdatePlanRequest(targetPath, live) {
    try {
      const res = await fetch('/api/update-plan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Longinus-Csrf': csrfToken,
        },
        body: JSON.stringify({ targetPath, live }),
      });
      if (!res.ok) return;
      const json = await res.json();
      renderUpdatePlan(json);
    } catch {
      // Non-fatal offline fallback
    }
  }

  if (langToggleBtn) {
    langToggleBtn.addEventListener('click', () => {
      applyUiLanguage(uiLang === 'ja' ? 'en' : 'ja');
    });
  }

  if (runUpdatePlanBtn) {
    runUpdatePlanBtn.addEventListener('click', async () => {
      const p = targetInput.value.trim();
      if (!p) return;
      setStatus(uiLang === 'ja' ? '/update OSV・依存制約ソルバーを実行中...' : 'Running /update OSV & SemVer constraint solver...', false);
      await runUpdatePlanRequest(p, true);
      setStatus(uiLang === 'ja' ? '/update 依存最適解を更新しました。' : '/update optimal plan updated.', false);
    });
  }

  // Initial bootstrap: load presets & run initial polyglot sample simulation
  async function bootstrap() {
    applyUiLanguage(uiLang);
    try {
      const res = await fetch('/api/presets', {
        headers: { 'X-Longinus-Csrf': csrfToken },
      });
      if (res.ok) {
        presets = await res.json();
        if (Array.isArray(presets.techCatalog)) techCatalog = presets.techCatalog;
        if (Array.isArray(presets.techCatalogCategories)) techCategories = presets.techCatalogCategories;
        if (presets.techCatalogSummary) techSummary = presets.techCatalogSummary;
        renderTechCatalog();
        targetInput.value = presets.fixturePath || presets.selfPath;
        if (!presets.envApiKeyConfigured) {
          modeSelect.value = 'deterministic';
        }
        if (targetInput.value) {
          await runAuditRequest({
            targetPath: targetInput.value,
            mode: modeSelect.value,
          });
          await runUpdatePlanRequest(targetInput.value, false);
        }
      }
    } catch {
      setStatus('初期化待機中 — リポジトリパスを指定して実行してください。', false);
    }
  }

  void bootstrap();
})();
