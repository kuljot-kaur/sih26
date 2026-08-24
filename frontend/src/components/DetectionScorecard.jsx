import React, { useEffect, useState } from 'react';
import { ShieldAlert, Info, ChevronRight, Activity, ExternalLink, ShieldCheck, Volume2, VolumeX } from 'lucide-react';
import { getTechniqueDetails } from '../data/mitreTechniques';

const IndicatorCard = ({ indicator }) => {
  const [expanded, setExpanded] = useState(false);

  const getLevelColor = (level) => {
    switch (level) {
      case 'high': return 'bg-red-500 shadow-[0_0_10px_rgba(239,68,68,0.6)]';
      case 'medium': return 'bg-yellow-500 shadow-[0_0_10px_rgba(234,179,8,0.6)]';
      case 'low': return 'bg-green-500 shadow-[0_0_10px_rgba(34,197,94,0.6)]';
      default: return 'bg-gray-500';
    }
  };

  return (
    <div 
      className="bg-gray-800/80 backdrop-blur rounded-xl border border-gray-700 p-5 mb-4 hover:border-gray-500 transition-all cursor-pointer group shadow-lg"
      onClick={() => setExpanded(!expanded)}
    >
      <div className="flex items-start gap-4">
        <div className={`mt-1 flex-shrink-0 w-3 h-3 rounded-full border border-gray-900 ${getLevelColor(indicator.level)}`}></div>
        <div className="flex-grow">
          <div className="flex justify-between items-center mb-1">
            <h4 className="font-bold text-gray-100 text-lg group-hover:text-blue-400 transition-colors">{indicator.category}</h4>
            <span className="text-xs font-mono px-2 py-1 rounded bg-gray-900 text-gray-400 border border-gray-700">
              CONFIDENCE: <span className="text-white">{indicator.confidence}%</span>
            </span>
          </div>
          <p className="text-sm text-gray-300 mb-2 leading-relaxed">{indicator.description}</p>
          
          <div className={`text-xs font-mono bg-gray-950 p-3 rounded border border-gray-800 text-blue-300 overflow-hidden transition-all duration-300 ease-in-out ${expanded ? 'max-h-32 opacity-100 mt-3' : 'max-h-0 opacity-0 m-0 p-0 border-0'}`}>
            <span className="text-gray-500">EVIDENCE_EXTRACTED:</span><br/>
            {indicator.evidence}
          </div>
        </div>
      </div>
    </div>
  );
};

const DetectionScorecard = ({ email, analysis, onNext, onBack }) => {
  const [score, setScore] = useState(0);
  const [selectedMitre, setSelectedMitre] = useState(null);
  const [isPlayingAudio, setIsPlayingAudio] = useState(false);
  
  const targetScore = analysis?.summary?.risk_score || 0;
  const threatType = analysis?.summary?.threat_type || "Unknown Threat";
  const classification = analysis?.summary?.classification || "suspicious";
  const mitreTags = analysis?.summary?.mitre_attack_tags || ["T1566.001", "T1566.002"];

  useEffect(() => {
    let current = 0;
    const interval = setInterval(() => {
      current += Math.ceil((targetScore - current) / 5);
      if (current >= targetScore) {
        setScore(targetScore);
        clearInterval(interval);
      } else {
        setScore(current);
      }
    }, 30);
    return () => clearInterval(interval);
  }, [targetScore]);

  const isHighRisk = targetScore > 50;

  const toggleAudioBriefing = () => {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;

    if (isPlayingAudio) {
      window.speechSynthesis.cancel();
      setIsPlayingAudio(false);
      return;
    }

    const narrativeText = analysis?.ai_forensic_explanation?.narrative || 'Forensic analysis completed.';
    const speechText = `TraceHawk Threat Briefing. Risk Score: ${targetScore} out of 100. Classification: ${classification}. Threat Type: ${threatType}. ${narrativeText}`;

    const utterance = new SpeechSynthesisUtterance(speechText);
    utterance.rate = 0.95;
    utterance.pitch = 1.0;
    utterance.onend = () => setIsPlayingAudio(false);
    utterance.onerror = () => setIsPlayingAudio(false);

    window.speechSynthesis.speak(utterance);
    setIsPlayingAudio(true);
  };

  // Synthesize indicators from analysis
  const indicators = [];
  if (analysis?.deception_indicators?.display_name_mismatch) {
    indicators.push({
      category: "Display Name Mismatch",
      description: "Sender display name does not match the actual email address",
      confidence: 90,
      evidence: "Parsed from 'From' header heuristics",
      level: "high"
    });
  }
  if (analysis?.deception_indicators?.domain_typosquatting?.detected) {
    indicators.push({
      category: "Domain Typosquatting",
      description: `Mimicking target domain: ${analysis.deception_indicators.domain_typosquatting.target_domain}`,
      confidence: 95,
      evidence: `Levenshtein distance: ${analysis.deception_indicators.domain_typosquatting.levenshtein_distance}`,
      level: "high"
    });
  }
  if (analysis?.ai_forensic_explanation?.urgency_triggers?.length > 0) {
    indicators.push({
      category: "Urgency / Psychological Pressure",
      description: "Language detected designed to force immediate action",
      confidence: 85,
      evidence: `Matches: ${analysis.ai_forensic_explanation.urgency_triggers.join(', ')}`,
      level: "medium"
    });
  }
  if (analysis?.ai_forensic_explanation?.deceptive_phrases?.length > 0) {
    indicators.push({
      category: "Deceptive Phrases",
      description: "Phrasing associated with known phishing or BEC attacks",
      confidence: 88,
      evidence: `Matches: ${analysis.ai_forensic_explanation.deceptive_phrases.join(', ')}`,
      level: "high"
    });
  }
  
  if (analysis?.attachments?.length > 0) {
    analysis.attachments.forEach(att => {
      if (att.is_suspicious || att.is_executable) {
        indicators.push({
          category: `Attachment Warning: ${att.filename}`,
          description: att.risk_description,
          confidence: att.is_executable ? 98 : 88,
          evidence: `Size: ${att.size_bytes} B | SHA-256: ${att.sha256}`,
          level: att.is_executable ? "high" : "medium"
        });
      }
    });
  }

  if (indicators.length === 0 && classification === "clean") {
     indicators.push({
      category: "No Suspicious Indicators",
      description: "Email appears legitimate",
      confidence: 95,
      evidence: "No heuristic or AI flags triggered",
      level: "low"
    });
  }

  return (
    <div className="min-h-screen bg-gray-900 text-gray-100 p-8 pt-20 animate-fade-in relative">
      <div className="absolute top-0 left-0 w-full h-16 border-b border-gray-800 bg-gray-900 flex items-center px-6 shadow-md z-10">
        <button onClick={onBack} className="text-gray-400 hover:text-white mr-4 text-sm font-bold">← BACK</button>
        <ShieldAlert className="text-blue-500 mr-2" />
        <h1 className="text-xl font-bold tracking-wider">
          Trace<span className="text-white">Hawk</span>
        </h1>
        <div className="ml-auto flex items-center">
          <Activity size={16} className="text-green-500 mr-2 animate-pulse" />
          <div className="text-xs text-gray-500 font-mono">ANALYSIS COMPLETE</div>
        </div>
      </div>

      <div className="max-w-6xl mx-auto mt-4">
        <div className="flex justify-between items-end mb-8 border-b border-gray-800 pb-4">
          <div>
            <h1 className="text-3xl font-bold mb-2">Detection & Explainability</h1>
            <div className="text-gray-400 font-mono text-sm uppercase">Subject: {email.subject}</div>
          </div>
          <div className="flex gap-3">
            <button 
              onClick={toggleAudioBriefing}
              className={`px-4 py-3 rounded-lg font-bold border transition-all flex items-center gap-2 text-sm shadow-md ${isPlayingAudio ? 'bg-amber-600 text-white border-amber-500 animate-pulse' : 'bg-gray-800 hover:bg-gray-700 text-blue-400 border-gray-700'}`}
            >
              {isPlayingAudio ? <VolumeX size={18} /> : <Volume2 size={18} />}
              <span>{isPlayingAudio ? 'Mute Briefing' : 'Play Voice Briefing 🔊'}</span>
            </button>
            <button 
              onClick={onNext} 
              className="bg-cyan-600 hover:bg-cyan-500 px-6 py-3 rounded-lg font-bold shadow-[0_0_15px_rgba(6,182,212,0.4)] transition-all hover:-translate-y-1 flex items-center"
            >
              View Forensic Attribution <ChevronRight size={18} className="ml-1" />
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
          {/* Score Panel */}
          <div className="col-span-1 bg-gray-800/50 backdrop-blur rounded-2xl p-8 border border-gray-700 flex flex-col items-center justify-center shadow-xl relative overflow-hidden">
            <div className="absolute inset-0 bg-gradient-to-b from-transparent to-gray-900/50 z-0"></div>
            
            <div className="z-10 flex flex-col items-center">
              <div className="text-gray-400 font-medium uppercase tracking-wider mb-8 text-sm">Threat Score</div>
              
              <div className={`text-9xl font-black mb-6 transition-colors duration-1000 ${isHighRisk ? 'text-red-500 drop-shadow-[0_0_35px_rgba(239,68,68,0.5)]' : 'text-green-500 drop-shadow-[0_0_35px_rgba(16,185,129,0.5)]'}`}>
                {score}
              </div>
              
              <div className={`px-6 py-2 rounded-full text-sm font-bold tracking-widest uppercase border ${isHighRisk ? 'bg-red-500/10 text-red-400 border-red-500/30' : 'bg-green-500/10 text-green-400 border-green-500/30'}`}>
                {threatType.replace(/_/g, ' ')}
              </div>
              
              <div className="mt-8 text-center text-xs font-mono text-gray-500">
                CLASS: {classification.toUpperCase()}
              </div>
            </div>
          </div>

          {/* Indicators Panel */}
          <div className="col-span-2">
            {/* Side-by-Side Deception Matrix */}
            <div className="bg-gray-950 border border-gray-800 rounded-xl p-5 mb-6 shadow-md font-mono text-xs">
              <div className="flex items-center justify-between mb-3 border-b border-gray-800 pb-2">
                <h4 className="text-sm font-bold text-gray-200 uppercase tracking-wider flex items-center gap-2">
                  ⚔️ Claimed Identity vs. Technical Origin Matrix
                </h4>
                <span className="text-gray-500">HEADER DECEPTION ANALYSIS</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-gray-900 p-4 rounded-lg border border-gray-800">
                  <div className="text-gray-500 font-bold mb-2 uppercase text-[11px]">Claimed Identity (User-Facing)</div>
                  <div className="text-gray-300 mb-1.5"><span className="text-gray-500">Display Name:</span> <span className="text-white font-bold">{email.display_name || 'Unknown'}</span></div>
                  <div className="text-gray-300 mb-1.5"><span className="text-gray-500">Header From:</span> <span className="text-blue-400 font-bold">{email.from}</span></div>
                  <div className="text-gray-300"><span className="text-gray-500">Target Brand:</span> <span className="text-gray-200">{analysis?.deception_indicators?.domain_typosquatting?.target_domain ? analysis.deception_indicators.domain_typosquatting.target_domain : 'Unknown Target'}</span></div>
                </div>

                <div className={`p-4 rounded-lg border ${isHighRisk ? 'bg-red-950/40 border-red-800/80' : 'bg-green-950/40 border-green-800/80'}`}>
                  <div className="text-gray-400 font-bold mb-2 uppercase text-[11px]">Actual Technical Origin</div>
                  <div className="text-gray-300 mb-1.5"><span className="text-gray-500">Actual Domain:</span> <span className="text-red-400 font-bold">{email.from ? email.from.split('@').pop().replace('>', '') : 'Unknown Domain'}</span></div>
                  <div className="text-gray-300 mb-1.5"><span className="text-gray-500">Authentication:</span> <span className="text-white font-bold uppercase">SPF: {analysis?.authenticity_checks?.spf || 'FAIL'} | DKIM: {analysis?.authenticity_checks?.dkim || 'FAIL'}</span></div>
                  <div className="text-gray-300"><span className="text-gray-500">Levenshtein Metric:</span> <span className="text-yellow-400 font-bold">{analysis?.deception_indicators?.domain_typosquatting?.levenshtein_distance ?? (isHighRisk ? 1 : 0)} Edit Distance</span></div>
                </div>
              </div>
            </div>

            {/* MITRE ATT&CK Visualizer Badge Strip */}
            <div className="bg-gray-950 border border-gray-800 rounded-xl p-5 mb-6 shadow-md">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="text-purple-400" size={18} />
                  <h4 className="text-sm font-bold text-gray-200 uppercase tracking-wider">MITRE ATT&CK® Matrix Mapping</h4>
                </div>
                <span className="text-xs font-mono text-gray-500">ENTERPRISE THREAT MODEL</span>
              </div>
              
              <div className="flex flex-wrap gap-2">
                {mitreTags.map((tag) => {
                  const tech = getTechniqueDetails(tag);
                  return (
                    <button
                      key={tag}
                      onClick={() => setSelectedMitre(tech)}
                      className="bg-purple-950/80 hover:bg-purple-900 border border-purple-700/60 hover:border-purple-500 text-purple-200 px-3 py-1.5 rounded-lg text-xs font-mono flex items-center gap-2 transition-all shadow"
                    >
                      <span className="bg-purple-800 text-white font-bold px-1.5 py-0.5 rounded text-[10px]">{tech.id}</span>
                      <span>{tech.name}</span>
                      <span className="text-purple-400 text-[10px]">({tech.tactic})</span>
                    </button>
                  );
                })}
              </div>

              {/* MITRE Technique Details Drawer */}
              {selectedMitre && (
                <div className="mt-4 p-4 bg-gray-900 border border-purple-800/80 rounded-lg animate-fade-in text-xs font-mono relative">
                  <button 
                    onClick={() => setSelectedMitre(null)} 
                    className="absolute top-2 right-2 text-gray-400 hover:text-white font-bold"
                  >
                    ✕
                  </button>
                  <div className="font-bold text-purple-300 text-sm mb-1">{selectedMitre.id}: {selectedMitre.name}</div>
                  <div className="text-gray-400 mb-2">TACTIC: <span className="text-white">{selectedMitre.tactic}</span></div>
                  <p className="text-gray-300 font-sans text-xs leading-relaxed mb-3">{selectedMitre.description}</p>
                  <a 
                    href={selectedMitre.url} 
                    target="_blank" 
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 underline font-mono text-xs"
                  >
                    View Official MITRE ATT&CK Documentation <ExternalLink size={12} />
                  </a>
                </div>
              )}
            </div>

            <div className="flex items-center gap-2 mb-6">
              <Info className="text-blue-400" size={20} />
              <h3 className="text-xl font-bold text-gray-200">Top Threat Indicators</h3>
            </div>
            
            <div className="flex flex-col">
              {indicators.map((ind, i) => (
                <div key={i} className="animate-fade-in" style={{ animationDelay: `${i * 150}ms` }}>
                  <IndicatorCard indicator={ind} />
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default DetectionScorecard;

