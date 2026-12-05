import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { Layout } from './components/layout/Layout';
import { Overview } from './pages/Overview';
import { NewInvestigation } from './pages/NewInvestigation';
import { InvestigationDetail } from './pages/InvestigationDetail';
import { InvestigationHistory } from './pages/InvestigationHistory';
import { ThreatIntel } from './pages/ThreatIntel';
import { Settings } from './pages/Settings';
import { DataSources } from './pages/DataSources';
import { EventExplorer } from './pages/EventExplorer';
import { Alerts } from './pages/Alerts';

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout />}>
          <Route index element={<Overview />} />
          <Route path="sources" element={<DataSources />} />
          <Route path="events" element={<EventExplorer />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="new" element={<NewInvestigation />} />
          <Route path="investigations" element={<InvestigationHistory />} />
          <Route path="investigations/:id" element={<InvestigationDetail />} />
          <Route path="threat-intel" element={<ThreatIntel />} />
          <Route path="settings" element={<Settings />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
