import { useEffect, useState } from 'react';
import { ErrorBoundary } from './components/ErrorBoundary';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { DashboardLayout } from './layouts/DashboardLayout';
import { AssistantPage } from './pages/AssistantPage';
import { AwarenessCenterPage } from './pages/AwarenessCenterPage';
import { DashboardPage } from './pages/DashboardPage';
import { EmailAnalyzerPage } from './pages/EmailAnalyzerPage';
import { LandingPage } from './pages/LandingPage';
import { MessageScannerPage } from './pages/MessageScannerPage';
import { ReportingGuidancePage } from './pages/ReportingGuidancePage';
import { ScanHistoryPage } from './pages/ScanHistoryPage';
import { ScanPlaygroundPage } from './pages/ScanPlaygroundPage';
import { ScreenshotAnalyzerPage } from './pages/ScreenshotAnalyzerPage';
import { SettingsProfilePage } from './pages/SettingsProfilePage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage';
import { UrlScannerPage } from './pages/UrlScannerPage';
import type { SupportedLanguage } from './types/scam';
import type { PageId } from './utils/i18n';

function AppShell() {
  const { settings } = useAuth();
  const [activePage, setActivePage] = useState<PageId>('landing');
  const [language, setLanguage] = useState<SupportedLanguage>('en');
  const [attachedScanSummary, setAttachedScanSummary] = useState<string | null>(null);
  const [selectedHistoryScanId, setSelectedHistoryScanId] = useState<string | null>(null);

  useEffect(() => {
    if (settings.preferredLanguage) {
      setLanguage(settings.preferredLanguage);
    }
  }, [settings.preferredLanguage]);

  const handleAskAssistant = (summaryContext: string) => {
    setAttachedScanSummary(summaryContext);
    setActivePage('assistant');
  };

  const handleOpenScanInHistory = (scanId: string) => {
    setSelectedHistoryScanId(scanId);
    setActivePage('history');
  };

  if (activePage === 'landing') {
    return <LandingPage onNavigate={setActivePage} />;
  }

  return (
    <DashboardLayout
      activePage={activePage}
      onNavigate={setActivePage}
      language={language}
      onLanguageChange={setLanguage}
    >
      {activePage === 'dashboard' && (
        <DashboardPage
          language={language}
          onNavigate={setActivePage}
          onSelectScan={handleOpenScanInHistory}
        />
      )}
      {activePage === 'scan-message' && (
        <MessageScannerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-url' && (
        <UrlScannerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-email' && (
        <EmailAnalyzerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-screenshot' && (
        <ScreenshotAnalyzerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'assistant' && (
        <AssistantPage
          language={language}
          attachedScanSummary={attachedScanSummary}
          onClearAttachedScan={() => setAttachedScanSummary(null)}
        />
      )}
      {activePage === 'history' && (
        <ScanHistoryPage language={language} initialSelectedScanId={selectedHistoryScanId} />
      )}
      {activePage === 'intelligence' && <ThreatIntelligencePage language={language} />}
      {activePage === 'awareness' && <AwarenessCenterPage />}
      {activePage === 'reporting' && <ReportingGuidancePage />}
      {activePage === 'playground' && <ScanPlaygroundPage language={language} />}
      {activePage === 'settings' && (
        <SettingsProfilePage language={language} onLanguageChange={setLanguage} />
      )}
    </DashboardLayout>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <AppShell />
      </AuthProvider>
    </ErrorBoundary>
  );
}
