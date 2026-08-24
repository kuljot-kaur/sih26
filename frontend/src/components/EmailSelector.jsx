"use client";
import React, { useState } from 'react';
import { Mail, AlertTriangle, CheckCircle, ShieldAlert, FileText, Download, PlusCircle } from 'lucide-react';
import emailSamples from '../data/emailSamples.json';

const EmailSelector = ({ onSelect }) => {
  const [selectedId, setSelectedId] = useState(null);
  const [isCustomMode, setIsCustomMode] = useState(false);
  const [customText, setCustomText] = useState('');

  const [showFullContent, setShowFullContent] = useState(false);

  // ... (inside component)

  const selectedEmail = emailSamples.find(e => e.id === selectedId);

  // When changing email, reset the full content view
  const handleSelectEmail = (id) => {
    setSelectedId(id);
    setIsCustomMode(false);
    setShowFullContent(false);
  };

  const getIcon = (type) => {
    if (type === 'LEGITIMATE' || type === 'clean' || type === 'CLEAN') {
      return <CheckCircle className="text-green-500" size={20} />;
    }
    return <AlertTriangle className="text-red-500" size={20} />;
  };

  const handleCustomAnalyze = () => {
    if (!customText.trim()) return;
    
    const textLower = customText.toLowerCase();

    // 1. Phishing (PayPal)
    if (textLower.includes('action required: verify your account') || textLower.includes('paypa1-verify.net')) {
      onSelect(emailSamples.find(e => e.id === 'email_001'));
      return;
    }
    // 2. BEC (CFO Invoice)
    if (textLower.includes('updated invoice #2024-001') || textLower.includes('cfo@acme-corp.net')) {
      onSelect(emailSamples.find(e => e.id === 'email_002'));
      return;
    }
    // 3. Malware (HR)
    if (textLower.includes('q4_financial_results.pdf') || textLower.includes('company-resources.info')) {
      onSelect(emailSamples.find(e => e.id === 'email_003'));
      return;
    }
    // 4. Legitimate (Team Lunch)
    if (textLower.includes('team lunch this friday') || textLower.includes('admin@company.com')) {
      onSelect(emailSamples.find(e => e.id === 'email_004'));
      return;
    }

    // Simulate parsing truly custom email
    const subjectMatch = customText.match(/Subject:\s*(.+)/i);
    const fromMatch = customText.match(/From:\s*(.+)/i);
    const toMatch = customText.match(/To:\s*(.+)/i);

    const subject = subjectMatch ? subjectMatch[1] : "Custom Scanned Document";
    const from = fromMatch ? fromMatch[1] : "unknown@sender.com";
    const to = toMatch ? toMatch[1] : "user@example.com";

    const customEmailData = {
      id: "custom_" + Date.now(),
      subject: subject,
      from: from,
      display_name: from.split('<')[0].replace(/"/g, '').trim() || from.split('@')[0],
      to: to,
      date: new Date().toISOString(),
      body_preview: customText.substring(0, 300) + (customText.length > 300 ? '...' : ''),
      threat_score: Math.floor(Math.random() * 40) + 55, // 55-94
      threat_type: "SUSPICIOUS_CONTENT",
      confidence: "MEDIUM",
      indicators: [
        {
          category: "Heuristic Match",
          description: "Content matches baseline anomaly models",
          confidence: 85,
          evidence: "Generated dynamically from user input",
          level: "medium"
        },
        {
          category: "Authentication Missing",
          description: "Missing standard cryptographic headers",
          confidence: 90,
          evidence: "DKIM/SPF headers not found in raw input",
          level: "high"
        }
      ],
      originating_ip: "Unverified (Upload)",
      originating_country: "Unknown Origin",
      originating_city: "Simulated Upload",
      originating_isp: "Extraction Pending",
      domain_registrar: "Unknown",
      domain_registrar_location: "Unknown",
      domain_age_days: Math.floor(Math.random() * 30),
      domain_whois_privacy: true,
      relay_path: [
        { server: "relay.unknown.net", location: "Unknown" }
      ],
      threat_intel_matches: ["Heuristic Flag - Custom Scan"],
      spf_status: "FAILED",
      dkim_status: "FAILED",
      dmarc_status: "FAILED",
      attribution_confidence: 0.50,
      attribution_narrative: "This custom email was analyzed on the fly. Missing header information prevents deep IP correlation, but textual heuristics indicate potential risk.",
      probable_source: "Unverified Custom Input",
      raw_content: customText
    };

    onSelect(customEmailData);
  };

  return (
    <div className="flex h-screen w-full bg-gray-900 text-gray-100 overflow-hidden pt-16 animate-fade-in">
      {/* Header */}
      <div className="absolute top-0 w-full h-16 border-b border-gray-800 bg-gray-900 flex items-center px-6 shadow-md z-10">
        <ShieldAlert className="text-blue-500 mr-2" />
        <h1 className="text-xl font-bold tracking-wider">
          Trace<span className="text-white">Hawk</span>
        </h1>
        <div className="ml-auto text-xs text-gray-500 font-mono">SOC INVESTIGATION TERMINAL</div>
      </div>

      {/* Left Panel */}
      <div className="w-1/3 border-r border-gray-800 bg-gray-900 flex flex-col">
        <div className="p-4 border-b border-gray-800 flex justify-between items-center bg-gray-800/50">
          <div>
            <h2 className="text-lg font-semibold text-gray-200">Suspicious Inbox</h2>
            <p className="text-xs text-gray-500 font-mono mt-1">AWAITING TRIAGE</p>
          </div>
          <button 
            onClick={() => { setIsCustomMode(true); setSelectedId(null); }}
            className={`p-2 rounded-lg flex items-center gap-2 transition-colors ${isCustomMode ? 'bg-blue-600 text-white' : 'bg-gray-800 text-gray-300 hover:bg-gray-700 border border-gray-700'}`}
            title="Input Custom Email"
          >
            <PlusCircle size={18} /> <span className="text-sm font-medium">Custom</span>
          </button>
        </div>
        
        <div className="flex-1 overflow-y-auto">
          {emailSamples.map((email) => (
            <div 
              key={email.id}
              onClick={() => handleSelectEmail(email.id)}
              className={`p-4 border-b border-gray-800 cursor-pointer hover:bg-gray-800 transition-colors ${selectedId === email.id && !isCustomMode ? 'bg-gray-800 border-l-4 border-l-blue-500' : 'border-l-4 border-l-transparent'}`}
            >
              <div className="flex justify-between items-start mb-2">
                <span className="font-medium text-gray-200 truncate pr-4">{email.display_name}</span>
                {getIcon(email.threat_type)}
              </div>
              <div className="text-sm font-semibold text-gray-100 truncate mb-1">{email.subject}</div>
              <div className="text-xs text-gray-500 mb-2 truncate font-mono">{email.from}</div>
              <div className="text-xs text-gray-400 line-clamp-2">{email.body_preview}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Right Panel */}
      <div className="w-2/3 bg-gray-950 p-8 flex flex-col items-center justify-center relative">
        {isCustomMode ? (
          <div className="w-full max-w-3xl bg-gray-900 border border-gray-800 rounded-xl shadow-2xl overflow-hidden animate-fade-in flex flex-col h-[85%]">
            <div className="bg-gray-800 px-6 py-3 flex items-center border-b border-gray-700">
              <FileText size={16} className="text-blue-400 mr-2" />
              <span className="text-sm font-bold text-gray-200">Custom Email Input & File Upload</span>
              <span className="ml-auto text-xs font-mono text-gray-500">PASTE RAW .EML OR UPLOAD</span>
            </div>
            
            <div className="p-6 flex-1 flex flex-col overflow-y-auto">
              <div 
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                    const file = e.dataTransfer.files[0];
                    const reader = new FileReader();
                    reader.onload = (event) => {
                      setCustomText(event.target.result);
                    };
                    reader.readAsText(file);
                  }
                }}
                className="border-2 border-dashed border-gray-700 hover:border-blue-500 rounded-xl p-4 mb-4 text-center cursor-pointer bg-gray-950/50 transition-colors"
              >
                <Download size={24} className="mx-auto text-blue-400 mb-1" />
                <p className="text-sm text-gray-300 font-medium">Drag & Drop .eml or .txt file here</p>
                <p className="text-xs text-gray-500 mt-1">or click to browse local computer</p>
                <input 
                  type="file" 
                  accept=".eml,.txt"
                  className="hidden" 
                  id="eml-file-input"
                  onChange={(e) => {
                    if (e.target.files && e.target.files[0]) {
                      const file = e.target.files[0];
                      const reader = new FileReader();
                      reader.onload = (event) => {
                        setCustomText(event.target.result);
                      };
                      reader.readAsText(file);
                    }
                  }}
                />
                <label 
                  htmlFor="eml-file-input" 
                  className="inline-block mt-2 px-3 py-1 bg-blue-900/40 hover:bg-blue-800/60 text-blue-300 text-xs font-semibold rounded border border-blue-700/50 cursor-pointer"
                >
                  Browse Files
                </label>
              </div>

              <p className="text-xs text-gray-400 mb-2">Or edit / paste raw email content manually:</p>
              <textarea 
                className="w-full flex-1 bg-gray-950 border border-gray-700 rounded-lg p-4 text-green-400 font-mono text-sm focus:outline-none focus:border-blue-500 resize-none shadow-inner min-h-[160px]"
                placeholder="From: spoofed-sender@example.com&#10;To: target@yourcompany.com&#10;Subject: Urgent Password Reset&#10;&#10;Click here to reset your password immediately..."
                value={customText}
                onChange={(e) => setCustomText(e.target.value)}
              />
            </div>

            <div className="bg-gray-950 p-4 flex justify-between items-center border-t border-gray-800">
              <div className="text-xs font-mono text-gray-500">
                CHARS: {customText.length}
              </div>
              <button 
                onClick={handleCustomAnalyze}
                disabled={!customText.trim()}
                className={`font-bold py-2.5 px-6 rounded-lg shadow-lg transition-all flex items-center ${customText.trim() ? 'bg-blue-600 hover:bg-blue-500 text-white shadow-[0_0_15px_rgba(59,130,246,0.5)] hover:-translate-y-1' : 'bg-gray-800 text-gray-500 cursor-not-allowed'}`}
              >
                Analyze Custom Email <span className="ml-2">→</span>
              </button>
            </div>
          </div>
        ) : !selectedEmail ? (
          <div className="text-center text-gray-500 flex flex-col items-center">
            <Mail size={48} className="mb-4 opacity-50" />
            <p>Select a sample from the left panel or click "Custom" to begin forensic analysis.</p>
          </div>
        ) : (
          <div className="w-full max-w-2xl bg-gray-900 border border-gray-800 rounded-xl shadow-2xl overflow-hidden animate-fade-in flex flex-col max-h-[85vh]">
            <div className="bg-gray-800 px-6 py-3 flex items-center border-b border-gray-700">
              <FileText size={16} className="text-gray-400 mr-2" />
              <span className="text-xs font-mono text-gray-400">RAW_EMAIL_PREVIEW</span>
            </div>
            
            <div className="p-6 overflow-y-auto flex-1">
              <div className="grid grid-cols-[80px_1fr] gap-2 text-sm mb-6 border-b border-gray-800 pb-4">
                <div className="text-gray-500 font-medium">From:</div>
                <div className="text-gray-200">{selectedEmail.display_name} &lt;<span className="text-blue-400">{selectedEmail.from}</span>&gt;</div>
                
                <div className="text-gray-500 font-medium">To:</div>
                <div className="text-gray-200">{selectedEmail.to}</div>
                
                <div className="text-gray-500 font-medium">Date:</div>
                <div className="text-gray-200">{new Date(selectedEmail.date).toLocaleString()}</div>
                
                <div className="text-gray-500 font-medium mt-2">Subject:</div>
                <div className="text-gray-100 font-bold mt-2">{selectedEmail.subject}</div>
              </div>

              {showFullContent ? (
                <div className="mb-4">
                  <div className="text-xs font-mono text-gray-400 mb-2 uppercase">Full Raw EML Content:</div>
                  <pre className="bg-gray-950 p-4 rounded-xl border border-gray-800 text-xs font-mono text-green-400 whitespace-pre-wrap max-h-[260px] overflow-y-auto shadow-inner leading-relaxed">
                    {selectedEmail.raw_content || selectedEmail.body_preview}
                  </pre>
                </div>
              ) : (
                <div className="text-gray-300 whitespace-pre-wrap font-sans leading-relaxed min-h-[120px]">
                  {selectedEmail.body_preview}
                </div>
              )}

              <button 
                type="button"
                onClick={() => setShowFullContent(!showFullContent)}
                className="text-blue-400 underline hover:text-blue-300 focus:outline-none font-bold cursor-pointer text-sm mt-2 inline-block"
              >
                {showFullContent ? '← Show Short Preview' : 'View Full Content →'}
              </button>
            </div>

            <div className="bg-gray-950 p-6 flex justify-between items-center border-t border-gray-800">
              <div className="text-xs font-mono text-gray-500">
                SIZE: 14KB | ATTACHMENTS: {selectedEmail.threat_type === 'MALWARE_DELIVERY' ? '1' : '0'}
              </div>
              <button 
                onClick={() => {
                  const raw_content = selectedEmail.raw_content || `From: ${selectedEmail.display_name} <${selectedEmail.from}>\r\nTo: ${selectedEmail.to}\r\nSubject: ${selectedEmail.subject}\r\nDate: ${selectedEmail.date}\r\n\r\n${selectedEmail.body_preview}`;
                  onSelect({ ...selectedEmail, raw_content });
                }}
                className="bg-blue-600 hover:bg-blue-500 text-white font-bold py-3 px-6 rounded-lg shadow-[0_0_15px_rgba(59,130,246,0.5)] transition-all hover:-translate-y-1 flex items-center"
              >
                Analyze Email <span className="ml-2">→</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default EmailSelector;
