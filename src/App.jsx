import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';

// Layouts & Protected Routes
import MainLayout from './components/layout/MainLayout';
import ProtectedRoute from './components/common/ProtectedRoute';

// Pages
import Login from './pages/Login';
import Register from './pages/Register';
import Dashboard from './pages/Dashboard';
import ThreatIntelligence from './pages/ThreatIntelligence';
import IOCAnalyzer from './pages/IOCAnalyzer';
import VulnerabilityManagement from './pages/VulnerabilityManagement';
import LogExplorer from './pages/LogExplorer';
import Alerts from './pages/Alerts';
import Incidents from './pages/Incidents';
import MitreAttack from './pages/MitreAttack';
import AIThreatAnalysis from './pages/AIThreatAnalysis';
import RiskAnalysis from './pages/RiskAnalysis';
import Assets from './pages/Assets';
import Reports from './pages/Reports';
import SettingsPage from './pages/Settings';

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        {/* Auth Public Routes */}
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />

        {/* Main SOC Dashboard Protected Layout */}
        <Route path="/" element={<MainLayout />}>
          <Route index element={
            <ProtectedRoute>
              <Dashboard />
            </ProtectedRoute>
          } />
          <Route path="threat-intel" element={
            <ProtectedRoute>
              <ThreatIntelligence />
            </ProtectedRoute>
          } />
          <Route path="ioc-analyzer" element={
            <ProtectedRoute>
              <IOCAnalyzer />
            </ProtectedRoute>
          } />
          <Route path="vulnerability-management" element={
            <ProtectedRoute>
              <VulnerabilityManagement />
            </ProtectedRoute>
          } />
          <Route path="logs" element={
            <ProtectedRoute>
              <LogExplorer />
            </ProtectedRoute>
          } />
          <Route path="alerts" element={
            <ProtectedRoute>
              <Alerts />
            </ProtectedRoute>
          } />
          <Route path="incidents" element={
            <ProtectedRoute>
              <Incidents />
            </ProtectedRoute>
          } />
          <Route path="mitre-attack" element={
            <ProtectedRoute>
              <MitreAttack />
            </ProtectedRoute>
          } />
          <Route path="ai-analysis" element={
            <ProtectedRoute>
              <AIThreatAnalysis />
            </ProtectedRoute>
          } />
          <Route path="risk-analysis" element={
            <ProtectedRoute>
              <RiskAnalysis />
            </ProtectedRoute>
          } />
          <Route path="assets" element={
            <ProtectedRoute>
              <Assets />
            </ProtectedRoute>
          } />
          <Route path="reports" element={
            <ProtectedRoute>
              <Reports />
            </ProtectedRoute>
          } />
          <Route path="settings" element={
            <ProtectedRoute>
              <SettingsPage />
            </ProtectedRoute>
          } />
        </Route>

        {/* Catch-all Fallback */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}

export default App;
