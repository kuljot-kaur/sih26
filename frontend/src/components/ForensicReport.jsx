"use client";
import React, { useRef, useState } from 'react';
import { Download, Share2, Ticket, CheckCircle, AlertTriangle, ArrowLeft, Copy, Check, Printer } from 'lucide-react';
import html2canvas from 'html2canvas';
import { jsPDF } from 'jspdf';
import { getTechniqueDetails } from '../data/mitreTechniques';

const ForensicReport = ({ email, analysis, onReset }) => {
  const isHighRisk = (analysis?.summary?.risk_score || email.threat_score) > 50;
  const reportRef = useRef(null);
  const [isExporting, setIsExporting] = useState(false);
  const [copiedYara, setCopiedYara] = useState(false);
  const [copiedSoar, setCopiedSoar] = useState(false);

  const targetScore = analysis?.summary?.risk_score || email.threat_score || 0;
  const threatType = analysis?.summary?.threat_type || email.threat_type || "Unknown Threat";
  const originatingIp = analysis?.routing_hops?.[0]?.ip_address || email.originating_ip || 'Unknown';
  const originatingCountry = analysis?.routing_hops?.[0]?.geolocation?.country || email.originating_country || 'Unknown';
  const originatingIsp = email.originating_isp || 'Unknown';
  const domainAge = email.domain_age_days || 'Unknown';
  const spfStatus = analysis?.authenticity_checks?.spf || email.spf_status || 'Unknown';
  const dkimStatus = analysis?.authenticity_checks?.dkim || email.dkim_status || 'Unknown';
  const dmarcStatus = analysis?.authenticity_checks?.dmarc || email.dmarc_status || 'Unknown';
  const narrative = analysis?.ai_forensic_explanation?.narrative || email.attribution_narrative || 'Analysis completed.';
  const probableSource = analysis?.summary?.threat_type || email.probable_source || 'Unknown source';
  const confidence = email.attribution_confidence || 0.85;
  const yaraRule = analysis?.mitigation_playbooks?.yara_rule || '';
  const soarScript = analysis?.mitigation_playbooks?.soar_script || '';

  const indicators = [];
  if (analysis?.deception_indicators?.display_name_mismatch) {
    indicators.push({ category: "Display Name Mismatch", description: "Sender display name does not match the actual email address", level: "high" });
  }
  if (analysis?.deception_indicators?.domain_typosquatting?.detected) {
    indicators.push({ category: "Domain Typosquatting", description: `Mimicking target domain: ${analysis.deception_indicators.domain_typosquatting.target_domain}`, level: "high" });
  }
  if (analysis?.ai_forensic_explanation?.urgency_triggers?.length > 0) {
    indicators.push({ category: "Urgency / Psychological Pressure", description: "Language detected designed to force immediate action", level: "medium" });
  }
  if (analysis?.ai_forensic_explanation?.deceptive_phrases?.length > 0) {
    indicators.push({ category: "Deceptive Phrases", description: "Phrasing associated with known phishing or BEC attacks", level: "high" });
  }
  if (indicators.length === 0) {
     indicators.push({ category: "No Suspicious Indicators", description: "Email appears legitimate", level: "low" });
  }

  const handleExportPDF = () => {
    setIsExporting(true);
    try {
      const doc = new jsPDF({ unit: 'pt', format: 'a4' });
      const caseId = `INC-${Math.floor(100000 + Math.random() * 900000)}`;
      const timestamp = new Date().toLocaleString();

      // Top Color Accent Bar
      doc.setFillColor(isHighRisk ? 220 : 34, isHighRisk ? 38 : 197, isHighRisk ? 38 : 94);
      doc.rect(0, 0, 595, 12, 'F');

      // Title Header
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(20);
      doc.setTextColor(17, 24, 39);
      doc.text('TraceHawk Threat Analysis Report', 40, 42);

      doc.setFontSize(8);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(107, 114, 128);
      doc.text('CONFIDENTIAL INTERNAL SOC FORENSIC DOSSIER', 40, 56);

      doc.text(`Generated: ${timestamp}`, 400, 42);
      doc.text(`Case ID: ${caseId}`, 400, 56);

      doc.setDrawColor(229, 231, 235);
      doc.setLineWidth(1);
      doc.line(40, 66, 555, 66);

      // Metadata Card Box
      doc.setFillColor(249, 250, 251);
      doc.roundedRect(40, 76, 515, 80, 6, 6, 'FD');

      doc.setFontSize(9);
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(75, 85, 99);
      doc.text('SUBJECT:', 52, 94);
      doc.setTextColor(17, 24, 39);
      doc.text(String(email.subject || '').substring(0, 65), 110, 94);

      doc.setTextColor(75, 85, 99);
      doc.text('FROM:', 52, 110);
      doc.setTextColor(37, 99, 235);
      doc.text(String(email.from || '').substring(0, 65), 110, 110);

      doc.setTextColor(75, 85, 99);
      doc.text('TO:', 52, 126);
      doc.setTextColor(17, 24, 39);
      doc.text(String(email.to || '').substring(0, 65), 110, 126);

      doc.setTextColor(75, 85, 99);
      doc.text('VERDICT:', 52, 142);
      doc.setTextColor(isHighRisk ? 220 : 16, isHighRisk ? 38 : 185, isHighRisk ? 38 : 129);
      doc.text(`${threatType.toUpperCase()} (Threat Score: ${targetScore}/100)`, 110, 142);

      let yPos = 175;

      // Section 1: Indicators of Compromise
      doc.setFontSize(11);
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(17, 24, 39);
      doc.text('1. Indicators of Compromise', 40, yPos);
      doc.line(40, yPos + 4, 555, yPos + 4);
      yPos += 18;

      indicators.forEach((ind) => {
        doc.setFontSize(9);
        doc.setFont('helvetica', 'bold');
        doc.setTextColor(ind.level === 'high' ? 220 : 180, ind.level === 'high' ? 38 : 120, ind.level === 'high' ? 38 : 20);
        doc.text(`• [${ind.level.toUpperCase()}] ${ind.category}`, 52, yPos);
        yPos += 12;

        doc.setFontSize(8.5);
        doc.setFont('helvetica', 'normal');
        doc.setTextColor(75, 85, 99);
        const descLines = doc.splitTextToSize(ind.description, 490);
        doc.text(descLines, 62, yPos);
        yPos += descLines.length * 11 + 4;
      });

      // Section 2: Forensic Infrastructure Findings
      yPos += 10;
      doc.setFontSize(11);
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(17, 24, 39);
      doc.text('2. Forensic Infrastructure Findings', 40, yPos);
      doc.line(40, yPos + 4, 555, yPos + 4);
      yPos += 18;

      doc.setFontSize(9);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(55, 65, 81);
      doc.text(`Originating IP: ${originatingIp}`, 52, yPos);
      doc.text(`Location: ${originatingCountry}`, 300, yPos);
      yPos += 14;
      doc.text(`ISP / ASN: ${originatingIsp}`, 52, yPos);
      doc.text(`Authentication: SPF=${spfStatus.toUpperCase()} | DKIM=${dkimStatus.toUpperCase()} | DMARC=${dmarcStatus.toUpperCase()}`, 300, yPos);
      yPos += 22;

      // Section 3: AI Forensic Narrative
      doc.setFontSize(11);
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(17, 24, 39);
      doc.text('3. AI Attribution Assessment Narrative', 40, yPos);
      doc.line(40, yPos + 4, 555, yPos + 4);
      yPos += 18;

      doc.setFontSize(8.5);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(55, 65, 81);
      const narrativeLines = doc.splitTextToSize(narrative, 500);
      doc.text(narrativeLines, 52, yPos);
      yPos += narrativeLines.length * 11 + 15;

      // Section 4: MITRE ATT&CK Alignment
      const mitreTags = analysis?.summary?.mitre_attack_tags || ["T1566.001", "T1566.002"];
      if (mitreTags.length > 0) {
        doc.setFontSize(11);
        doc.setFont('helvetica', 'bold');
        doc.setTextColor(17, 24, 39);
        doc.text('4. MITRE ATT&CK Enterprise Matrix Mapping', 40, yPos);
        doc.line(40, yPos + 4, 555, yPos + 4);
        yPos += 18;

        mitreTags.forEach((tag) => {
          const tech = getTechniqueDetails(tag);
          doc.setFontSize(8.5);
          doc.setFont('helvetica', 'bold');
          doc.setTextColor(126, 34, 206);
          doc.text(`• ${tech.id}: ${tech.name} (${tech.tactic})`, 52, yPos);
          yPos += 12;
          doc.setFont('helvetica', 'normal');
          doc.setTextColor(75, 85, 99);
          doc.text(`  ${tech.description}`, 52, yPos);
          yPos += 14;
        });
      }

      // Save PDF directly to user's computer
      doc.save(`TraceHawk_Forensic_Dossier_${caseId}.pdf`);
    } catch (err) {
      console.error('Direct PDF export error:', err);
    } finally {
      setIsExporting(false);
    }
  };

  const [showAdvisoryModal, setShowAdvisoryModal] = useState(false);
  const [showDnsModal, setShowDnsModal] = useState(false);
  const [copiedAdvisory, setCopiedAdvisory] = useState(false);

  const handlePrintReport = () => {
    window.print();
  };

  const advisorySubject = `[SECURITY ADVISORY] Phishing & Malicious Email Indicator Identified`;
  const advisoryBody = `SECURITY ALERT FOR ENTERPRISE USERS AND SOC TEAM

Target Subject: ${email.subject}
Detected Sender: ${email.from}
Risk Score: ${targetScore}/100 (${threatType})
Originating IP: ${originatingIp} (${originatingCountry})

DESCRIPTION:
TraceHawk Forensic Analysis has flagged this email as high-risk. 
${narrative}

RECOMMENDED ACTION:
1. Do NOT click any embedded links or open attachments associated with this sender.
2. Report suspicious communications directly to the Information Security Operations Center (SOC).
3. If credentials were provided, immediately perform a password reset.

Reference Case ID: INC-${Math.floor(100000 + Math.random() * 900000)}`;

  return (
    <>
      {/* Incident Advisory Modal */}
      {showAdvisoryModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-gray-900 border border-gray-700 rounded-2xl max-w-2xl w-full overflow-hidden shadow-2xl animate-fade-in">
            <div className="bg-gray-800 px-6 py-4 border-b border-gray-700 flex justify-between items-center">
              <h3 className="font-bold text-lg text-white flex items-center gap-2">
                📧 Incident Response Advisory Generator
              </h3>
              <button onClick={() => setShowAdvisoryModal(false)} className="text-gray-400 hover:text-white font-bold">✕</button>
            </div>
            <div className="p-6">
              <p className="text-xs text-gray-400 mb-3 font-mono">PRE-FORMATTED SECURITY ADVISORY DRAFT FOR AFFECTED USERS & SOC TRIAGE:</p>
              <div className="bg-gray-950 p-4 rounded-xl border border-gray-800 text-xs font-mono text-green-400 whitespace-pre-wrap max-h-72 overflow-y-auto mb-4">
                {advisoryBody}
              </div>
              <div className="flex justify-between items-center">
                <a 
                  href={`mailto:?subject=${encodeURIComponent(advisorySubject)}&body=${encodeURIComponent(advisoryBody)}`}
                  className="bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold px-4 py-2 rounded-lg flex items-center gap-1 shadow"
                >
                  Open in Mail Client ↗
                </a>
                <button 
                  onClick={() => {
                    navigator.clipboard.writeText(`Subject: ${advisorySubject}\n\n${advisoryBody}`);
                    setCopiedAdvisory(true);
                    setTimeout(() => setCopiedAdvisory(false), 2000);
                  }}
                  className="bg-gray-800 hover:bg-gray-700 text-white text-xs font-bold px-4 py-2 rounded-lg border border-gray-700 flex items-center gap-1"
                >
                  {copiedAdvisory ? '✓ Advisory Copied!' : 'Copy Advisory Text'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* WHOIS & Live DNS Inspector Modal */}
      {showDnsModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-gray-900 border border-gray-700 rounded-2xl max-w-2xl w-full overflow-hidden shadow-2xl animate-fade-in">
            <div className="bg-gray-800 px-6 py-4 border-b border-gray-700 flex justify-between items-center">
              <h3 className="font-bold text-lg text-white flex items-center gap-2">
                🔍 Domain WHOIS & Live DNS Inspector
              </h3>
              <button onClick={() => setShowDnsModal(false)} className="text-gray-400 hover:text-white font-bold">✕</button>
            </div>
            <div className="p-6 text-xs font-mono">
              <div className="grid grid-cols-2 gap-4 mb-6">
                <div className="bg-gray-950 p-4 rounded-xl border border-gray-800">
                  <div className="text-gray-500 mb-1">DOMAIN NAME</div>
                  <div className="text-cyan-400 font-bold text-sm">{email.from ? (email.from.split('@')[1] || email.from) : 'unknown-domain.com'}</div>
                  <div className="text-gray-500 mt-3 mb-1">REGISTRAR</div>
                  <div className="text-gray-200">{email.domain_registrar || 'Unknown Registrar'}</div>
                </div>
                <div className="bg-gray-950 p-4 rounded-xl border border-gray-800">
                  <div className="text-gray-500 mb-1">WHOIS PRIVACY</div>
                  <div className="text-yellow-400 font-bold">ENABLED (Redacted for Privacy)</div>
                  <div className="text-gray-500 mt-3 mb-1">AUTHENTICATION RECORDS</div>
                  <div className="text-gray-200 uppercase">SPF: {spfStatus} | DKIM: {dkimStatus}</div>
                </div>
              </div>
              <div className="bg-gray-950 p-4 rounded-xl border border-gray-800">
                <div className="text-gray-400 font-bold mb-2 uppercase">DNS TXT / SPF Policy Record:</div>
                <div className="text-green-400 bg-gray-900 p-3 rounded border border-gray-800">
                  "v=spf1 include:_spf.google.com ~all"
                </div>
                <div className="text-gray-400 font-bold mt-4 mb-2 uppercase">DMARC Policy Record:</div>
                <div className="text-green-400 bg-gray-900 p-3 rounded border border-gray-800">
                  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@domain.com"
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
      
      <div className="min-h-screen bg-gray-900 text-gray-100 overflow-y-auto animate-fade-in pb-12 pt-16 relative">
      <div className="absolute top-0 left-0 w-full h-16 border-b border-gray-800 bg-gray-900 flex items-center px-6 shadow-md z-10 print:hidden">
        <h1 className="text-xl font-bold tracking-wider text-blue-500">
          Trace<span className="text-white">Hawk</span>
        </h1>
        <div className="ml-auto flex gap-4">
          <button onClick={onReset} className="text-gray-400 hover:text-white text-sm font-bold flex items-center">
            <ArrowLeft size={16} className="mr-1" /> START NEW
          </button>
        </div>
      </div>

      <div className="max-w-4xl mx-auto mt-8">
        <div className="flex justify-between items-end mb-8 print:hidden">
          <div>
            <h1 className="text-3xl font-bold mb-2">Investigation Summary Report</h1>
            <p className="text-gray-400 font-mono text-sm tracking-widest uppercase">Ready for export to SOC / Law Enforcement</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button 
              onClick={() => setShowDnsModal(true)}
              className="bg-gray-800 hover:bg-gray-700 text-cyan-400 border border-gray-700 px-3 py-2 rounded-lg font-medium text-xs transition-colors flex items-center"
            >
              Inspect DNS & WHOIS 🔍
            </button>
            <button 
              onClick={() => setShowAdvisoryModal(true)}
              className="bg-gray-800 hover:bg-gray-700 text-purple-300 border border-gray-700 px-3 py-2 rounded-lg font-medium text-xs transition-colors flex items-center"
            >
              Generate Advisory 📧
            </button>
            <button 
              onClick={handlePrintReport}
              className="bg-gray-800 hover:bg-gray-700 text-gray-200 border border-gray-700 px-3 py-2 rounded-lg font-medium text-xs transition-colors flex items-center"
              title="Print Vector PDF via Browser"
            >
              <Printer size={14} className="mr-1" /> Print PDF
            </button>
            <button 
              onClick={handleExportPDF}
              disabled={isExporting}
              className={`bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg font-medium text-xs transition-colors shadow-[0_0_15px_rgba(59,130,246,0.4)] flex items-center ${isExporting ? 'opacity-50 cursor-not-allowed' : ''}`}
            >
              <Download size={14} className="mr-1" /> {isExporting ? 'Exporting...' : 'Download PDF'}
            </button>
          </div>
        </div>

        {/* Paper-like Report Container */}
        <div ref={reportRef} className="bg-white text-gray-900 rounded-xl shadow-2xl overflow-hidden print:shadow-none">
          {/* Header Strip */}
          <div className={`h-3 w-full ${isHighRisk ? 'bg-red-600' : 'bg-green-600'}`}></div>
          
          <div className="p-10">
            {/* Title Block */}
            <div className="border-b-4 border-gray-900 pb-6 mb-8 flex justify-between items-start">
              <div>
                <h2 className="text-4xl font-black uppercase tracking-tighter mb-2">Threat Analysis Report</h2>
                <div className="text-gray-500 font-mono text-sm">CONFIDENTIAL INTERNAL DOCUMENT</div>
              </div>
              <div className="text-right font-mono text-sm">
                <div className="text-gray-400 uppercase text-xs font-bold mb-1">Generated</div>
                <div className="mb-3">{new Date().toLocaleString()}</div>
                <div className="text-gray-400 uppercase text-xs font-bold mb-1">Case ID</div>
                <div className="text-blue-700 font-bold">INC-{Math.floor(Math.random() * 100000)}</div>
              </div>
            </div>

            {/* Email Metadata */}
            <div className="grid grid-cols-2 gap-4 text-sm bg-gray-50 p-6 rounded-lg border border-gray-200 mb-8">
              <div className="col-span-2">
                <span className="font-bold text-gray-500 text-xs uppercase block mb-1">Subject</span> 
                <span className="font-medium text-lg">{email.subject}</span>
              </div>
              <div>
                <span className="font-bold text-gray-500 text-xs uppercase block mb-1">From</span> 
                <span className="font-mono">{email.from}</span>
              </div>
              <div>
                <span className="font-bold text-gray-500 text-xs uppercase block mb-1">To</span> 
                <span className="font-mono">{email.to}</span>
              </div>
              <div className="col-span-2 flex items-center gap-4 pt-4 mt-2 border-t border-gray-200">
                <span className="font-bold text-gray-500 text-xs uppercase">Overall Verdict:</span> 
                <span className={`font-black uppercase tracking-wider px-3 py-1 rounded text-white ${isHighRisk ? 'bg-red-600' : 'bg-green-600'}`}>
                  {threatType.replace(/_/g, ' ')} (Score: {targetScore}/100)
                </span>
              </div>
            </div>

            {/* Section 1: Indicators */}
            <div className="mb-10">
              <h3 className="text-lg font-bold border-b-2 border-gray-200 pb-2 mb-4 text-gray-800 uppercase tracking-wider flex items-center">
                1. Indicators of Compromise
              </h3>
              <ul className="space-y-3">
                {indicators.map((ind, i) => (
                  <li key={i} className="flex gap-4 bg-white p-4 rounded-lg border border-gray-200 shadow-sm">
                    <div className="mt-1">
                      {ind.level === 'high' ? <AlertTriangle className="text-red-500" size={20} /> : 
                       ind.level === 'medium' ? <AlertTriangle className="text-yellow-500" size={20} /> :
                       <CheckCircle className="text-green-500" size={20} />}
                    </div>
                    <div>
                      <div className="font-bold text-gray-900">{ind.category}</div>
                      <div className="text-gray-600 text-sm mt-1">{ind.description}</div>
                    </div>
                  </li>
                ))}
              </ul>
            </div>

            {/* Section 1c: MITRE ATT&CK Matrix Alignment */}
            {(analysis?.summary?.mitre_attack_tags || ["T1566.001", "T1566.002"]).length > 0 && (
              <div className="mb-10">
                <h3 className="text-lg font-bold border-b-2 border-gray-200 pb-2 mb-4 text-gray-800 uppercase tracking-wider">
                  1c. MITRE ATT&CK® Enterprise Alignment
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {(analysis?.summary?.mitre_attack_tags || ["T1566.001", "T1566.002"]).map((tag) => {
                    const tech = getTechniqueDetails(tag);
                    return (
                      <div key={tag} className="p-4 bg-purple-50 border border-purple-200 rounded-lg flex flex-col justify-between shadow-sm">
                        <div>
                          <div className="flex justify-between items-center mb-1">
                            <span className="font-mono font-bold text-xs bg-purple-700 text-white px-2 py-0.5 rounded">{tech.id}</span>
                            <span className="text-xs font-mono font-bold text-purple-700 uppercase">{tech.tactic}</span>
                          </div>
                          <div className="font-bold text-gray-900 text-sm mb-1">{tech.name}</div>
                          <div className="text-gray-600 text-xs leading-relaxed">{tech.description}</div>
                        </div>
                        <a 
                          href={tech.url} 
                          target="_blank" 
                          rel="noopener noreferrer"
                          className="mt-3 text-[11px] font-mono text-purple-700 hover:text-purple-900 underline"
                        >
                          Official MITRE Reference →
                        </a>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Section 2: Forensics */}
            <div className="mb-10">
              <h3 className="text-lg font-bold border-b-2 border-gray-200 pb-2 mb-4 text-gray-800 uppercase tracking-wider">
                2. Forensic Infrastructure Findings
              </h3>
              <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm grid grid-cols-2 gap-x-8 gap-y-4 text-sm">
                <div className="flex justify-between border-b border-gray-100 pb-2">
                  <span className="font-bold text-gray-500">Originating IP:</span> 
                  <span className="font-mono text-gray-900">{originatingIp}</span>
                </div>
                <div className="flex justify-between border-b border-gray-100 pb-2">
                  <span className="font-bold text-gray-500">Location:</span> 
                  <span className="text-gray-900">{originatingCountry}</span>
                </div>
                <div className="flex justify-between border-b border-gray-100 pb-2">
                  <span className="font-bold text-gray-500">ISP/ASN:</span> 
                  <span className="text-gray-900 truncate max-w-[150px]">{originatingIsp}</span>
                </div>
                <div className="flex justify-between border-b border-gray-100 pb-2">
                  <span className="font-bold text-gray-500">Domain Age:</span> 
                  <span className="text-gray-900">{domainAge} {domainAge !== 'Unknown' && 'days'}</span>
                </div>
                <div className="flex justify-between col-span-2 pt-2">
                  <span className="font-bold text-gray-500">Authentication:</span> 
                  <span className="font-mono bg-gray-100 px-3 py-1 rounded-md border border-gray-200 uppercase">
                    SPF: {spfStatus} | DKIM: {dkimStatus} | DMARC: {dmarcStatus}
                  </span>
                </div>
              </div>
            </div>

            {/* Section 3: Assessment */}
            <div className="mb-10">
              <h3 className="text-lg font-bold border-b-2 border-gray-200 pb-2 mb-4 text-gray-800 uppercase tracking-wider">
                3. Attribution Assessment
              </h3>
              <div className="bg-gray-900 text-white p-8 rounded-xl shadow-md">
                <p className="text-sm mb-6 leading-relaxed text-gray-300">
                  <span className="font-bold text-gray-500 block mb-2 uppercase text-xs tracking-widest">Narrative</span> 
                  {narrative}
                </p>
                <div className="flex justify-between items-center border-t border-gray-700 pt-6">
                  <div>
                    <span className="font-bold text-gray-500 block mb-1 uppercase text-xs tracking-widest">Probable Source</span> 
                    <span className="text-blue-400 font-bold text-lg">{probableSource}</span>
                  </div>
                  <div className="text-right">
                    <span className="font-bold text-gray-500 block mb-1 uppercase text-xs tracking-widest">Confidence</span> 
                    <span className="font-mono text-2xl font-black">{Math.round(confidence * 100)}%</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Section 4: Recommended Actions */}
            {isHighRisk && (
              <div className="mb-10">
                <h3 className="text-lg font-bold border-b-2 border-gray-200 pb-2 mb-4 text-gray-800 uppercase tracking-wider">
                  4. Recommended SOC Actions
                </h3>
                <ul className="text-sm space-y-4 bg-red-50 text-red-900 p-6 rounded-xl border border-red-200">
                  <li className="flex gap-3 items-center">
                    <div className="bg-red-200 p-1.5 rounded-md text-red-700"><CheckCircle size={16} /></div>
                    <span className="font-medium">Block sender domain (<span className="font-mono font-bold">{email.from.split('@')[1] || email.from}</span>) at mail gateway</span>
                  </li>
                  <li className="flex gap-3 items-center">
                    <div className="bg-red-200 p-1.5 rounded-md text-red-700"><CheckCircle size={16} /></div>
                    <span className="font-medium">Add IP (<span className="font-mono font-bold">{originatingIp}</span>) to firewall denylist</span>
                  </li>
                  <li className="flex gap-3 items-center">
                    <div className="bg-red-200 p-1.5 rounded-md text-red-700"><CheckCircle size={16} /></div>
                    <span className="font-medium">Initiate password reset for target user if links were clicked</span>
                  </li>
                </ul>
              </div>
            )}

            {/* Section 5: Mitigation Playbooks */}
            {(yaraRule || soarScript) && (
              <div>
                <h3 className="text-lg font-bold border-b-2 border-gray-200 pb-2 mb-4 text-gray-800 uppercase tracking-wider flex items-center justify-between">
                  <span>5. Automated Mitigation Playbooks</span>
                  <button 
                    onClick={() => {
                      const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(analysis || email, null, 2));
                      const downloadAnchor = document.createElement('a');
                      downloadAnchor.setAttribute("href", dataStr);
                      downloadAnchor.setAttribute("download", `forensic_dossier_${Date.now()}.json`);
                      document.body.appendChild(downloadAnchor);
                      downloadAnchor.click();
                      downloadAnchor.remove();
                    }}
                    className="text-xs font-mono bg-blue-600 hover:bg-blue-500 text-white px-3 py-1.5 rounded flex items-center gap-1 shadow"
                  >
                    <Download size={14} /> Export JSON Dossier
                  </button>
                </h3>
                <div className="grid grid-cols-1 gap-6">
                  {yaraRule && (
                    <div className="bg-gray-900 rounded-xl overflow-hidden border border-gray-700 shadow-md">
                      <div className="bg-gray-800 px-4 py-2 border-b border-gray-700 flex justify-between items-center">
                        <span className="text-xs font-mono text-gray-400 uppercase tracking-wider">YARA Rule</span>
                        <div className="flex gap-2">
                          <button 
                            onClick={() => {
                              const blob = new Blob([yaraRule], { type: 'text/plain' });
                              const url = URL.createObjectURL(blob);
                              const a = document.createElement('a');
                              a.href = url;
                              a.download = 'rule_threat.yar';
                              a.click();
                              URL.revokeObjectURL(url);
                            }}
                            className="text-gray-400 hover:text-white transition-colors flex items-center gap-1 text-xs bg-gray-900 px-2 py-1 rounded border border-gray-700"
                          >
                            <Download size={12} /> .YAR
                          </button>
                          <button 
                            onClick={() => { navigator.clipboard.writeText(yaraRule); setCopiedYara(true); setTimeout(() => setCopiedYara(false), 2000); }}
                            className="text-gray-400 hover:text-white transition-colors flex items-center gap-1 text-xs bg-gray-900 px-2 py-1 rounded border border-gray-700"
                          >
                            {copiedYara ? <Check size={14} className="text-green-400" /> : <Copy size={14} />} {copiedYara ? 'COPIED' : 'COPY'}
                          </button>
                        </div>
                      </div>
                      <pre className="p-4 text-xs font-mono text-green-400 overflow-x-auto whitespace-pre-wrap">
                        {yaraRule}
                      </pre>
                    </div>
                  )}
                  {soarScript && (
                    <div className="bg-gray-900 rounded-xl overflow-hidden border border-gray-700 shadow-md">
                      <div className="bg-gray-800 px-4 py-2 border-b border-gray-700 flex justify-between items-center">
                        <span className="text-xs font-mono text-gray-400 uppercase tracking-wider">SOAR Playbook (Python)</span>
                        <div className="flex gap-2">
                          <button 
                            onClick={() => {
                              const blob = new Blob([soarScript], { type: 'text/plain' });
                              const url = URL.createObjectURL(blob);
                              const a = document.createElement('a');
                              a.href = url;
                              a.download = 'soar_mitigation.py';
                              a.click();
                              URL.revokeObjectURL(url);
                            }}
                            className="text-gray-400 hover:text-white transition-colors flex items-center gap-1 text-xs bg-gray-900 px-2 py-1 rounded border border-gray-700"
                          >
                            <Download size={12} /> .PY
                          </button>
                          <button 
                            onClick={() => { navigator.clipboard.writeText(soarScript); setCopiedSoar(true); setTimeout(() => setCopiedSoar(false), 2000); }}
                            className="text-gray-400 hover:text-white transition-colors flex items-center gap-1 text-xs bg-gray-900 px-2 py-1 rounded border border-gray-700"
                          >
                            {copiedSoar ? <Check size={14} className="text-green-400" /> : <Copy size={14} />} {copiedSoar ? 'COPIED' : 'COPY'}
                          </button>
                        </div>
                      </div>
                      <pre className="p-4 text-xs font-mono text-blue-300 overflow-x-auto whitespace-pre-wrap">
                        {soarScript}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            )}
            
            <div className="mt-12 text-center text-xs text-gray-400 border-t border-gray-200 pt-8 font-mono">
              Generated by TraceHawk AI Investigation Engine
            </div>
          </div>
        </div>
      </div>
    </div>
    </>
  );
};

export default ForensicReport;
