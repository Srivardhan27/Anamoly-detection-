import React, { useState } from 'react';
import { FileText, Download, Printer, CheckCircle2, ShieldCheck, Sparkles } from 'lucide-react';
import { jsPDF } from 'jspdf';
import { INITIAL_MOCK_INCIDENTS, INITIAL_MOCK_ALERTS, INITIAL_MOCK_IOCS } from '../services/mockData';

export const Reports = () => {
  const [reportType, setReportType] = useState('EXECUTIVE');
  const [downloading, setDownloading] = useState(false);

  const generatePDFReport = () => {
    setDownloading(true);
    setTimeout(() => {
      const doc = new jsPDF();
      doc.setBackgroundColor('#ffffff');
      
      // Header Banner
      doc.setFont("helvetica", "bold");
      doc.setFontSize(20);
      doc.setTextColor(9, 13, 22);
      doc.text("CYBERSENTINEL EXECUTIVE SECURITY REPORT", 15, 20);

      doc.setFontSize(10);
      doc.setFont("helvetica", "normal");
      doc.setTextColor(100, 116, 139);
      doc.text(`Generated: ${new Date().toLocaleString()} | Classification: RESTRICTED`, 15, 27);
      doc.line(15, 30, 195, 30);

      // Section 1: Executive Summary
      doc.setFontSize(14);
      doc.setFont("helvetica", "bold");
      doc.setTextColor(15, 23, 42);
      doc.text("1. EXECUTIVE SUMMARY & POSTURE ASSESSMENT", 15, 42);

      doc.setFontSize(10);
      doc.setFont("helvetica", "normal");
      doc.setTextColor(51, 65, 85);
      const execText = "During the reporting period, CyberSentinel threat engines detected 6 high-severity security alerts and 2 correlated multi-stage incidents targeting core domain controller assets. Overall organizational threat risk index is currently 88/100 (HIGH RISK). Immediate host isolation and credential resets are recommended.";
      doc.text(doc.splitTextToSize(execText, 175), 15, 50);

      // Section 2: Correlated Incidents
      doc.setFontSize(14);
      doc.setFont("helvetica", "bold");
      doc.setTextColor(15, 23, 42);
      doc.text("2. CORRELATED THREAT INCIDENTS", 15, 75);

      INITIAL_MOCK_INCIDENTS.forEach((inc, idx) => {
        const yPos = 85 + (idx * 25);
        doc.setFontSize(11);
        doc.setFont("helvetica", "bold");
        doc.setTextColor(225, 29, 72);
        doc.text(`Incident ID: ${inc.id} - ${inc.title}`, 15, yPos);

        doc.setFontSize(9);
        doc.setFont("helvetica", "normal");
        doc.setTextColor(71, 85, 105);
        doc.text(`Severity: ${inc.severity} | Risk Score: ${inc.riskScore} | Affected Asset: ${inc.affectedAsset}`, 15, yPos + 6);
        doc.text(`TTPs Mapped: ${inc.mitreTechniques.join(', ')}`, 15, yPos + 11);
      });

      // Section 3: Malicious Threat Indicators (IOCs)
      doc.setFontSize(14);
      doc.setFont("helvetica", "bold");
      doc.setTextColor(15, 23, 42);
      doc.text("3. CONFIRMED INDICATORS OF COMPROMISE (IOCs)", 15, 145);

      INITIAL_MOCK_IOCS.forEach((ioc, idx) => {
        const yPos = 155 + (idx * 12);
        doc.setFontSize(9);
        doc.setFont("helvetica", "mono");
        doc.setTextColor(15, 23, 42);
        doc.text(`${ioc.type}: ${ioc.value} (${ioc.reputation} - Score ${ioc.riskScore})`, 15, yPos);
      });

      // Section 4: Recommended Remediation Roadmap
      doc.setFontSize(14);
      doc.setFont("helvetica", "bold");
      doc.setTextColor(15, 23, 42);
      doc.text("4. RECOMMENDED SOC REMEDIATION ROADMAP", 15, 215);

      const remSteps = [
        "1. Isolate host FINANCE-HOST-04 via EDR endpoint isolation action.",
        "2. Block external C2 IPs 185.220.101.5 and 45.142.214.88 on perimeter firewalls.",
        "3. Force domain-wide password reset for affected Active Directory user accounts.",
        "4. Deploy patch KB5039211 for CVE-2024-38077 on PRIMARY-DC-01."
      ];

      remSteps.forEach((step, idx) => {
        doc.setFontSize(9);
        doc.setFont("helvetica", "normal");
        doc.setTextColor(51, 65, 85);
        doc.text(step, 15, 225 + (idx * 8));
      });

      // Footer Page Number
      doc.setFontSize(8);
      doc.setTextColor(148, 163, 184);
      doc.text("CyberSentinel Security Intelligence Platform | Page 1 of 1", 15, 285);

      doc.save(`CyberSentinel_Security_Report_${Date.now()}.pdf`);
      setDownloading(false);
    }, 600);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <FileText className="w-4 h-4 text-cyan-400" /> Automated Security Compliance & Incident Reporting
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Security Reports Generator</h1>
          <p className="text-slate-400 text-xs mt-1">Export comprehensive PDF reports covering executive summaries, incident timelines, IOCs, and MITRE mapping.</p>
        </div>

        <button
          onClick={generatePDFReport}
          disabled={downloading}
          className="cyber-btn-primary font-mono text-xs uppercase tracking-wider font-bold"
        >
          <Download className="w-4 h-4" /> {downloading ? "Building PDF..." : "Export PDF Report"}
        </button>
      </div>

      {/* Report Preview Canvas */}
      <div className="cyber-card max-w-4xl mx-auto space-y-6 bg-slate-900 border-slate-700 p-8">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div>
            <h2 className="text-xl font-bold text-slate-100 font-mono">CYBERSENTINEL SECURITY THREAT REPORT</h2>
            <p className="text-xs text-slate-400 font-mono mt-1">Classification: RESTRICTED // SOC INTERNAL USE ONLY</p>
          </div>
          <div className="px-3 py-1 bg-cyan-950 text-cyan-300 border border-cyan-800 rounded font-mono text-xs">
            Format: PDF Ready
          </div>
        </div>

        {/* Executive Summary */}
        <div className="space-y-2">
          <h3 className="text-sm font-bold text-cyan-400 font-mono uppercase">1. Executive Summary & Posture</h3>
          <p className="text-xs text-slate-300 leading-relaxed font-sans bg-slate-950 p-4 rounded-xl border border-slate-800">
            During the reporting period, CyberSentinel threat engines detected 6 high-severity security alerts and 2 correlated multi-stage incidents targeting core domain controller assets. Overall organizational threat risk index is currently 88/100 (HIGH RISK). Immediate host isolation and credential resets are recommended.
          </p>
        </div>

        {/* Incident Summary */}
        <div className="space-y-2">
          <h3 className="text-sm font-bold text-cyan-400 font-mono uppercase">2. Active Incident Breakdown</h3>
          <div className="space-y-2 font-mono text-xs">
            {INITIAL_MOCK_INCIDENTS.map(inc => (
              <div key={inc.id} className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                <div className="font-bold text-rose-400">{inc.id} - {inc.title}</div>
                <div className="text-[11px] text-slate-400 mt-1">Severity: {inc.severity} • Risk Score: {inc.riskScore} • Asset: {inc.affectedAsset}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Remediation */}
        <div className="space-y-2">
          <h3 className="text-sm font-bold text-cyan-400 font-mono uppercase">3. Actionable Remediation Roadmap</h3>
          <ul className="space-y-1.5 text-xs text-slate-300 font-sans list-disc list-inside bg-slate-950 p-4 rounded-xl border border-slate-800">
            <li>Isolate host FINANCE-HOST-04 via EDR endpoint isolation action.</li>
            <li>Block external C2 IPs 185.220.101.5 and 45.142.214.88 on perimeter firewalls.</li>
            <li>Force domain-wide password reset for affected Active Directory user accounts.</li>
            <li>Deploy patch KB5039211 for CVE-2024-38077 on PRIMARY-DC-01.</li>
          </ul>
        </div>
      </div>
    </div>
  );
};

export default Reports;
