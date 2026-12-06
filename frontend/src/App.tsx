import { lazy, Suspense } from 'react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { Layout } from './components/layout/Layout';

const Overview = lazy(() => import('./pages/Overview').then((m) => ({ default: m.Overview })));
const NewInvestigation = lazy(() => import('./pages/NewInvestigation').then((m) => ({ default: m.NewInvestigation })));
const InvestigationDetail = lazy(() => import('./pages/InvestigationDetail').then((m) => ({ default: m.InvestigationDetail })));
const InvestigationHistory = lazy(() => import('./pages/InvestigationHistory').then((m) => ({ default: m.InvestigationHistory })));
const ThreatIntel = lazy(() => import('./pages/ThreatIntel').then((m) => ({ default: m.ThreatIntel })));
const Settings = lazy(() => import('./pages/Settings').then((m) => ({ default: m.Settings })));
const DataSources = lazy(() => import('./pages/DataSources').then((m) => ({ default: m.DataSources })));
const EventExplorer = lazy(() => import('./pages/EventExplorer').then((m) => ({ default: m.EventExplorer })));
const Alerts = lazy(() => import('./pages/Alerts').then((m) => ({ default: m.Alerts })));
const Monitoring = lazy(() => import('./pages/Monitoring').then((m) => ({ default: m.Monitoring })));

function PageLoader() {
  return (
    <div className="flex min-h-[40vh] items-center justify-center text-sm text-[var(--text-muted)]">
      Loading...
    </div>
  );
}

function App() {
  return (
    <BrowserRouter>
      <Suspense fallback={<PageLoader />}>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route index element={<Overview />} />
            <Route path="sources" element={<DataSources />} />
            <Route path="events" element={<EventExplorer />} />
            <Route path="alerts" element={<Alerts />} />
            <Route path="monitoring" element={<Monitoring />} />
            <Route path="new" element={<NewInvestigation />} />
            <Route path="investigations" element={<InvestigationHistory />} />
            <Route path="investigations/:id" element={<InvestigationDetail />} />
            <Route path="threat-intel" element={<ThreatIntel />} />
            <Route path="settings" element={<Settings />} />
          </Route>
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}

export default App;
