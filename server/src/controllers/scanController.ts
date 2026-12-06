import fs from 'fs';
import path from 'path';
import type { NextFunction, Request, Response } from 'express';
import firebaseConfig from '../../../firebase-applet-config.json' with { type: 'json' };
import type {
  ExternalCheckResult,
  ScamIndicator,
  ServiceHealthStatus,
  TestCoverageDashboardResponse,
  TestSuiteFileSummary,
  UrlInspectionDetails,
} from '../../../src/types/scam.ts';
import { evaluateClassifier } from '../../../ml/evaluation/evaluate.ts';
import {
  analyzeContentWithGemini,
  extractScreenshotTextWithGemini,
  generateSafetyAssistantReply,
  getGeminiModelId,
} from '../ai/geminiAnalyzer.ts';
import { classifyWithMlModel } from '../ai/mlClassifier.ts';
import { synthesizeCalibratedRisk } from '../ai/riskEngine.ts';
import { runRuleDetection } from '../ai/ruleDetector.ts';
import {
  deleteUserScanViaRest,
  getUserScanByIdViaRest,
  listUserScansViaRest,
} from '../database/firestoreRestClient.ts';
import {
  type AuthenticatedRequest,
  DEMO_OFFLINE_TOKEN,
  isDemoModeEnabled,
} from '../middleware/auth.ts';
import { HttpError } from '../middleware/errorHandler.ts';
import { inspectUrlSafely } from '../security/urlInspector.ts';
import { listUserDetectionFeedback, saveDetectionFeedback } from '../services/feedbackService.ts';
import { checkExternalUrlReputation } from '../services/urlReputationService.ts';
import { createContentHash, createSafePreview } from '../utils/sanitizer.ts';
import {
  AssistantChatRequestSchema,
  DetectionFeedbackRequestSchema,
  EmailScanRequestSchema,
  MessageScanRequestSchema,
  SupportedLanguageSchema,
  UrlScanRequestSchema,
} from '../validators/scanSchemas.ts';

function detectImageMagicBytes(buffer: Buffer): 'image/png' | 'image/jpeg' | null {
  if (buffer.length < 8) return null;
  // PNG signature: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'image/png';
  }
  // JPEG signature: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'image/jpeg';
  }
  return null;
}

export async function handleMessageScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = MessageScanRequestSchema.parse(req.body);
    const ruleResult = runRuleDetection(parsed.text);
    const mlResult = classifyWithMlModel(parsed.text);

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'URL Reputation',
        status: 'unavailable',
        detail: 'No external URL lookup triggered for text without valid public URLs.',
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    if (ruleResult.extractedUrls.length > 0) {
      const target = ruleResult.extractedUrls[0];
      try {
        const urlCheck = await inspectUrlSafely(target);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = rep.results;
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Embedded URL blocked by SSRF policy';
        embeddedUrlScore = 45;
        urlIndicators = [
          {
            name: 'Blocked Embedded URL Target',
            severity: 'high' as const,
            evidence: target.slice(0, 140),
            explanation: msg,
            sourceLayer: 'url_reputation' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'message',
      content: parsed.text,
      metadataContext: `Channel context: ${parsed.contextType}. Rule score: ${ruleResult.ruleScore}/100. ML probability: ${(mlResult.scamProbability * 100).toFixed(1)}%. Extracted URLs: ${ruleResult.extractedUrls.join(', ') || 'none'}.`,
      language: parsed.language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'message',
      language: parsed.language,
      rawContent: parsed.text,
      ruleScore: ruleResult.ruleScore,
      ruleIndicators: ruleResult.indicators,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      sanitizedPreview: createSafePreview(parsed.text, parsed.redactSensitive),
      sanitizedHash: createContentHash(parsed.text),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleUrlScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = UrlScanRequestSchema.parse(req.body);
    const urlCheck = await inspectUrlSafely(parsed.url);
    const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, parsed.checkExternalReputation);
    const ruleResult = runRuleDetection(`${parsed.url} ${urlCheck.inspection.finalUrl}`);
    const mlResult = classifyWithMlModel(`${parsed.url} ${urlCheck.inspection.hostname} ${urlCheck.inspection.finalUrl}`);

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'url',
      content: parsed.url,
      metadataContext: [
        `Normalized URL: ${urlCheck.inspection.normalizedUrl}`,
        `Final URL after safe redirects: ${urlCheck.inspection.finalUrl}`,
        `HTTPS enabled: ${urlCheck.inspection.isHttps}`,
        `Lookalike brand match: ${urlCheck.inspection.lookalikeTarget || 'none'}`,
        `Structural score: ${urlCheck.structuralScore}/100`,
        `External reputation results: ${rep.results.map((r) => `${r.provider}=${r.status} (${r.detail})`).join('; ')}`,
      ].join('\n'),
      language: parsed.language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'url',
      language: parsed.language,
      rawContent: `${parsed.url} ${urlCheck.inspection.normalizedUrl} ${urlCheck.inspection.finalUrl}`,
      ruleScore: ruleResult.ruleScore,
      ruleIndicators: ruleResult.indicators,
      mlResult,
      geminiResult,
      urlStructuralScore: urlCheck.structuralScore,
      urlIndicators: urlCheck.indicators,
      urlInspection: urlCheck.inspection,
      reputationScore: rep.reputationScore,
      externalChecksPerformed: rep.performed,
      externalResults: rep.results,
      flaggedMaliciousExternally: rep.flaggedMalicious,
      sanitizedPreview: createSafePreview(urlCheck.inspection.normalizedUrl, false, 320),
      sanitizedHash: createContentHash(urlCheck.inspection.normalizedUrl),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleEmailScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = EmailScanRequestSchema.parse(req.body);
    const combined = [
      parsed.subject ? `Subject: ${parsed.subject}` : '',
      parsed.senderName ? `From Name: ${parsed.senderName}` : '',
      parsed.senderEmail ? `From Email: ${parsed.senderEmail}` : '',
      parsed.attachmentNames.length ? `Attachments: ${parsed.attachmentNames.join(', ')}` : '',
      parsed.body,
    ]
      .filter(Boolean)
      .join('\n');

    const ruleResult = runRuleDetection(parsed.body, {
      senderEmail: parsed.senderEmail,
      senderName: parsed.senderName,
      subject: parsed.subject,
      attachmentNames: parsed.attachmentNames,
    });
    const mlResult = classifyWithMlModel(combined);

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'URL Reputation',
        status: 'unavailable',
        detail: 'No external URL lookup run (no public URL extracted from email).',
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    if (ruleResult.extractedUrls.length > 0) {
      const target = ruleResult.extractedUrls[0];
      try {
        const urlCheck = await inspectUrlSafely(target);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = rep.results;
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        embeddedUrlScore = 45;
        urlIndicators = [
          {
            name: 'Blocked Embedded Email Link',
            severity: 'high' as const,
            evidence: target.slice(0, 140),
            explanation: err instanceof Error ? err.message : 'Embedded link blocked by SSRF safety filter.',
            sourceLayer: 'url_reputation' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'email',
      content: combined,
      metadataContext: `Rule score: ${ruleResult.ruleScore}/100. ML probability: ${(mlResult.scamProbability * 100).toFixed(1)}%.`,
      language: parsed.language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'email',
      language: parsed.language,
      rawContent: combined,
      ruleScore: ruleResult.ruleScore,
      ruleIndicators: ruleResult.indicators,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      sanitizedPreview: createSafePreview(`${parsed.subject ? `[${parsed.subject}] ` : ''}${parsed.body}`, parsed.redactSensitive),
      sanitizedHash: createContentHash(combined),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleScreenshotScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const file = req.file;
    if (!file) {
      throw new HttpError(400, 'Please upload a PNG, JPG, or JPEG screenshot.');
    }

    const verifiedMime = detectImageMagicBytes(file.buffer);
    if (!verifiedMime) {
      throw new HttpError(400, 'Invalid file signature. Only authentic PNG and JPEG images are accepted.');
    }

    const language = SupportedLanguageSchema.parse(req.body?.language || 'en');
    const redactSensitive = String(req.body?.redactSensitive ?? 'true') !== 'false';

    const extractedText = await extractScreenshotTextWithGemini(file.buffer, verifiedMime);
    const ruleResult = runRuleDetection(extractedText);
    const mlResult = classifyWithMlModel(extractedText);

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'OCR Pipeline',
        status: 'clean',
        detail: `Extracted ${extractedText.length} characters from verified ${verifiedMime} screenshot.`,
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    if (ruleResult.extractedUrls.length > 0) {
      const target = ruleResult.extractedUrls[0];
      try {
        const urlCheck = await inspectUrlSafely(target);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = [...externalResults, ...rep.results];
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        embeddedUrlScore = 45;
        urlIndicators = [
          {
            name: 'Suspicious URL in Screenshot',
            severity: 'high' as const,
            evidence: target.slice(0, 140),
            explanation: err instanceof Error ? err.message : 'Embedded link blocked by SSRF safety filter.',
            sourceLayer: 'ocr' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'screenshot',
      content: extractedText,
      metadataContext: `Source: OCR extracted text from uploaded ${verifiedMime} image. Rule score: ${ruleResult.ruleScore}/100.`,
      language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'screenshot',
      language,
      rawContent: extractedText,
      ruleScore: ruleResult.ruleScore,
      ruleIndicators: ruleResult.indicators,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      extractedText: redactSensitive ? createSafePreview(extractedText, true, 4000) : extractedText,
      sanitizedPreview: createSafePreview(extractedText, redactSensitive),
      sanitizedHash: createContentHash(extractedText),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleAssistantChat(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = AssistantChatRequestSchema.parse(req.body);
    const reply = await generateSafetyAssistantReply({
      message: parsed.message,
      history: parsed.history,
      language: parsed.language,
      region: parsed.region,
      attachedScanSummary: parsed.attachedScanSummary,
    });
    res.json({ reply, language: parsed.language });
  } catch (err) {
    next(err);
  }
}

export async function handleListScans(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    if (isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN) {
      res.json({ scans: [] });
      return;
    }
    const scans = await listUserScansViaRest(req.idToken!, req.user!.uid);
    res.json({ scans });
  } catch (err) {
    next(err);
  }
}

export async function handleGetScan(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const id = String(req.params.id || '');
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(id)) {
      throw new HttpError(400, 'Invalid scan ID format.');
    }
    if (isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN) {
      throw new HttpError(404, 'Scan record not found.');
    }
    const scan = await getUserScanByIdViaRest(req.idToken!, id);
    if (!scan) {
      throw new HttpError(404, 'Scan record not found.');
    }
    res.json({ scan });
  } catch (err) {
    next(err);
  }
}

export async function handleDeleteScan(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const id = String(req.params.id || '');
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(id)) {
      throw new HttpError(400, 'Invalid scan ID format.');
    }
    if (isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN) {
      res.json({ deleted: true, id });
      return;
    }
    const deleted = await deleteUserScanViaRest(req.idToken!, id);
    if (!deleted) {
      throw new HttpError(404, 'Scan record not found or already deleted.');
    }
    res.json({ deleted: true, id });
  } catch (err) {
    next(err);
  }
}

export async function handleDashboardStats(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const scans =
      isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN
        ? []
        : await listUserScansViaRest(req.idToken!, req.user!.uid);
    const totalScans = scans.length;
    const highRiskCount = scans.filter((s) => s.riskLevel === 'high' || s.riskLevel === 'critical').length;
    const avgRiskScore =
      totalScans > 0 ? Math.round(scans.reduce((acc, s) => acc + (Number(s.riskScore) || 0), 0) / totalScans) : 0;

    const riskDistribution = {
      low: scans.filter((s) => s.riskLevel === 'low').length,
      medium: scans.filter((s) => s.riskLevel === 'medium').length,
      high: scans.filter((s) => s.riskLevel === 'high').length,
      critical: scans.filter((s) => s.riskLevel === 'critical').length,
    };

    res.json({
      totalScans,
      highRiskCount,
      avgRiskScore,
      riskDistribution,
      recentScans: scans.slice(0, 6),
    });
  } catch (err) {
    next(err);
  }
}

export async function handleThreatIntelligence(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const scans =
      isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN
        ? []
        : await listUserScansViaRest(req.idToken!, req.user!.uid);

    const categoryMap = new Map<string, number>();
    const typeMap = new Map<string, number>();
    const weeklyMap = new Map<string, { date: string; total: number; highRisk: number }>();

    for (const s of scans) {
      const cat = s.scamCategory || 'Uncategorized';
      categoryMap.set(cat, (categoryMap.get(cat) ?? 0) + 1);
      typeMap.set(s.inputType, (typeMap.get(s.inputType) ?? 0) + 1);

      const dateKey = (s.createdAt || '').slice(0, 10) || new Date().toISOString().slice(0, 10);
      const existing = weeklyMap.get(dateKey) || { date: dateKey, total: 0, highRisk: 0 };
      existing.total += 1;
      if (s.riskLevel === 'high' || s.riskLevel === 'critical') existing.highRisk += 1;
      weeklyMap.set(dateKey, existing);
    }

    const mlEvaluation = evaluateClassifier();

    res.json({
      totalScans: scans.length,
      highRiskDetections: scans.filter((s) => s.riskLevel === 'high' || s.riskLevel === 'critical').length,
      categoryDistribution: Array.from(categoryMap.entries())
        .map(([category, count]) => ({ category, count }))
        .sort((a, b) => b.count - a.count),
      inputTypeDistribution: Array.from(typeMap.entries()).map(([inputType, count]) => ({ inputType, count })),
      weeklyTrends: Array.from(weeklyMap.values()).sort((a, b) => a.date.localeCompare(b.date)).slice(-14),
      mlEvaluation,
    });
  } catch (err) {
    next(err);
  }
}

export function handleMlEvaluation(_req: Request, res: Response): void {
  res.json(evaluateClassifier());
}

export function handleHealth(_req: Request, res: Response): void {
  const checkedAt = new Date().toISOString();
  const demoMode = isDemoModeEnabled();
  const geminiModel = getGeminiModelId();
  const geminiConfigured = Boolean(process.env.GEMINI_API_KEY?.trim());
  const safeBrowsingConfigured = Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim());
  const virusTotalConfigured = Boolean(process.env.VIRUSTOTAL_API_KEY?.trim());
  const firebaseConfigured = Boolean(firebaseConfig?.projectId && firebaseConfig?.appId);

  let mlStatus: 'operational' | 'unavailable' = 'unavailable';
  let mlDetail = 'Naive Bayes classifier failed to initialize.';
  try {
    const mlStats = evaluateClassifier();
    mlStatus = 'operational';
    mlDetail = `Unicode Unigram+Bigram Naive Bayes active (${mlStats.totalSamples} samples across ${mlStats.supportedLanguages.map((l) => l.toUpperCase()).join('/')}, ${(mlStats.accuracy * 100).toFixed(1)}% held-out accuracy).`;
  } catch {
    mlStatus = 'unavailable';
  }

  const services: ServiceHealthStatus[] = [
    {
      name: 'Backend API',
      category: 'core',
      status: 'operational',
      detail: 'Express API server active with Zod validation and CSP security headers.',
      checkedAt,
    },
    {
      name: 'Firebase Auth & Firestore',
      category: 'database',
      status: firebaseConfigured ? 'operational' : 'unavailable',
      detail: firebaseConfigured
        ? 'Firebase ID token verifier and Firestore security configuration active.'
        : 'Firebase project configuration missing.',
      checkedAt,
    },
    {
      name: 'Gemini Semantic AI',
      category: 'ai',
      status: geminiConfigured ? 'operational' : demoMode ? 'disabled' : 'unavailable',
      detail: geminiConfigured
        ? `Server-side GEMINI_API_KEY configured (model: ${geminiModel}).`
        : demoMode
          ? 'Offline DEMO_MODE=true fallback active (deterministic local summary).'
          : 'GEMINI_API_KEY is not configured in server environment.',
      checkedAt,
    },
    {
      name: 'Screenshot OCR Pipeline',
      category: 'ai',
      status: geminiConfigured ? 'operational' : demoMode ? 'disabled' : 'unavailable',
      detail: geminiConfigured
        ? `Gemini multimodal Vision OCR ready (model: ${geminiModel}, PNG/JPEG, 5 MB limit).`
        : 'Requires server-side GEMINI_API_KEY; no local OCR engine configured.',
      checkedAt,
    },
    {
      name: 'ML Classifier Engine',
      category: 'ml',
      status: mlStatus,
      detail: mlDetail,
      checkedAt,
    },
    {
      name: 'Google Safe Browsing API',
      category: 'external',
      status: safeBrowsingConfigured ? 'operational' : 'unavailable',
      detail: safeBrowsingConfigured
        ? 'External URL threat list credential configured.'
        : 'Optional GOOGLE_SAFE_BROWSING_API_KEY not set in environment.',
      checkedAt,
    },
    {
      name: 'VirusTotal API',
      category: 'external',
      status: virusTotalConfigured ? 'operational' : 'unavailable',
      detail: virusTotalConfigured
        ? 'External multi-vendor URL reputation credential configured.'
        : 'Optional VIRUSTOTAL_API_KEY not set in environment.',
      checkedAt,
    },
  ];

  res.json({
    status: 'ok',
    timestamp: checkedAt,
    demoMode,
    geminiModel,
    integrations: {
      geminiConfigured,
      safeBrowsingConfigured,
      virusTotalConfigured,
    },
    services,
  });
}

export function handleTestDiagnostics(_req: Request, res: Response): void {
  const reportPath = path.resolve(process.cwd(), 'docs/test-results.json');
  if (!fs.existsSync(reportPath)) {
    const emptyResponse: TestCoverageDashboardResponse = {
      available: false,
      generatedAt: null,
      totalSuites: 0,
      totalTests: 0,
      passedTests: 0,
      failedTests: 0,
      skippedTests: 0,
      suites: [],
      notes: ['No automated Vitest JSON report found yet. Run npm run test:report to populate live suite telemetry.'],
    };
    res.json(emptyResponse);
    return;
  }

  try {
    const raw = JSON.parse(fs.readFileSync(reportPath, 'utf8')) as {
      startTime?: number;
      numTotalTests?: number;
      numPassedTests?: number;
      numFailedTests?: number;
      numPendingTests?: number;
      testResults?: Array<{
        name?: string;
        status?: string;
        startTime?: number;
        endTime?: number;
        assertionResults?: Array<{ status?: string }>;
      }>;
    };

    const suites: TestSuiteFileSummary[] = (raw.testResults || []).map((suite) => {
      const assertions = suite.assertionResults || [];
      const passed = assertions.filter((a) => a.status === 'passed').length;
      const failed = assertions.filter((a) => a.status === 'failed').length;
      const skipped = assertions.filter((a) => a.status === 'pending' || a.status === 'skipped').length;
      const relFile = suite.name ? path.relative(process.cwd(), suite.name) : 'unknown';
      const durationMs =
        typeof suite.endTime === 'number' && typeof suite.startTime === 'number'
          ? Math.max(0, Math.round(suite.endTime - suite.startTime))
          : 0;
      return {
        file: relFile,
        status: failed > 0 || suite.status === 'failed' ? 'failed' : 'passed',
        passed,
        failed,
        skipped,
        durationMs,
      };
    });

    const payload: TestCoverageDashboardResponse = {
      available: true,
      generatedAt: raw.startTime ? new Date(raw.startTime).toISOString() : new Date().toISOString(),
      totalSuites: suites.length,
      totalTests: raw.numTotalTests ?? suites.reduce((acc, s) => acc + s.passed + s.failed + s.skipped, 0),
      passedTests: raw.numPassedTests ?? suites.reduce((acc, s) => acc + s.passed, 0),
      failedTests: raw.numFailedTests ?? suites.reduce((acc, s) => acc + s.failed, 0),
      skippedTests: raw.numPendingTests ?? suites.reduce((acc, s) => acc + s.skipped, 0),
      suites,
      notes: [
        'Metrics above are loaded directly from the latest automated Vitest run output (docs/test-results.json).',
      ],
    };
    res.json(payload);
  } catch {
    res.status(500).json({ error: 'Unable to parse automated test diagnostics report.' });
  }
}

export function handleSubmitFeedback(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  try {
    const parsed = DetectionFeedbackRequestSchema.parse(req.body);
    const feedback = saveDetectionFeedback({
      userId: req.user!.uid,
      scanHash: parsed.scanHash,
      inputType: parsed.inputType,
      reportedRiskLevel: parsed.reportedRiskLevel,
      expectedVerdict: parsed.expectedVerdict,
      notes: parsed.notes,
      samplePreview: parsed.samplePreview,
    });
    res.status(201).json({ feedback });
  } catch (err) {
    next(err);
  }
}

export function handleListFeedback(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  try {
    const feedback = listUserDetectionFeedback(req.user!.uid);
    res.json({ feedback });
  } catch (err) {
    next(err);
  }
}
