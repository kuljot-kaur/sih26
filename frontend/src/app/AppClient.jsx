"use client";
import React, { useState, useEffect } from 'react';
import EmailSelector from '../components/EmailSelector';
import DetectionScorecard from '../components/DetectionScorecard';
import ForensicMap from '../components/ForensicMap';
import ForensicReport from '../components/ForensicReport';
import './App.css';

const AnalysisProgressScreen = ({ email, analysisResult, onComplete }) => {
  const [logs, setLogs] = useState([]);
  const [progress, setProgress] = useState(0);
  const [isAnimationDone, setIsAnimationDone] = useState(false);
  
  const analysisSteps = [
    "Initializing sandbox environment...",
    "Parsing MIME structure and SMTP headers...",
    "Validating cryptographic signatures (DKIM, SPF, DMARC)...",
    "Extracting embedded URLs and hidden tracking pixels...",
    "Performing NLP sentiment & urgency analysis on body text...",
    "Querying Global Threat Intelligence (AbuseIPDB, Spamhaus)...",
    "Resolving domain registrar and WHOIS history...",
    "Mapping infrastructure topology and relay hops...",
    "Correlating IOCs to known Advanced Persistent Threats (APTs)...",
    "Generating final attribution assessment..."
  ];

  useEffect(() => {
    let currentStep = 0;
    
    const interval = setInterval(() => {
      if (currentStep < analysisSteps.length) {
        setLogs(prev => [...prev, { text: analysisSteps[currentStep], status: 'done' }]);
        setProgress(((currentStep + 1) / analysisSteps.length) * 100);
        currentStep++;
      } else {
        clearInterval(interval);
        setTimeout(() => setIsAnimationDone(true), 1200); // brief pause at 100% before transition
      }
    }, 800); // Slower pacing for presentation demo
    
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (isAnimationDone && analysisResult) {
      onComplete();
    }
  }, [isAnimationDone, analysisResult, onComplete]);

  return (
    <div className="flex flex-col items-center justify-center min-h-screen bg-gray-900 p-8 animate-fade-in relative z-50">
      <div className="w-full max-w-3xl">
        <h2 className="text-2xl font-bold mb-8 text-center text-blue-400">Deep Analysis in Progress</h2>
        
        <div className="bg-gray-950 border border-gray-800 p-6 rounded-xl font-mono text-sm shadow-2xl mb-8 min-h-[320px] relative overflow-hidden">
          <div className="flex flex-col gap-3 z-20 relative">
            {logs.map((log, i) => (
              <div key={i} className="flex gap-3 text-green-400 animate-fade-in">
                <span className="text-blue-500 shrink-0">[SYSTEM]</span>
                <span className="text-gray-300">{log.text}</span>
                <span className="ml-auto text-green-500 font-bold shrink-0">[OK]</span>
              </div>
            ))}
            {progress < 100 && (
               <div className="flex gap-3 text-yellow-400 mt-2">
                 <span className="text-blue-500 shrink-0">[SYSTEM]</span>
                 <span className="animate-pulse">Processing next module...</span>
               </div>
            )}
            {progress === 100 && !analysisResult && (
               <div className="flex gap-3 text-yellow-400 mt-2">
                 <span className="text-blue-500 shrink-0">[SYSTEM]</span>
                 <span className="animate-pulse">Awaiting API Response...</span>
               </div>
            )}
          </div>
        </div>

        <div className="w-full bg-gray-800 rounded-full h-2.5 border border-gray-700 overflow-hidden">
          <div className="bg-blue-500 h-2.5 rounded-full transition-all duration-300 ease-out shadow-[0_0_10px_rgba(59,130,246,0.8)]" style={{ width: `${progress}%` }}></div>
        </div>
        <div className="text-center mt-3 text-gray-500 font-mono text-xs tracking-widest">{Math.round(progress)}% COMPLETE</div>
      </div>
    </div>
  );
};


export default function AppClient() {
  const [screen, setScreen] = useState(0); // 0: Selector, 0.5: Processing, 1: Scorecard, 2: Map, 3: Report
  const [selectedEmail, setSelectedEmail] = useState(null);
  const [analysisResult, setAnalysisResult] = useState(null);

  const handleSelectEmail = async (email) => {
    setSelectedEmail(email);
    setAnalysisResult(null);
    setScreen(0.5); // go to processing

    try {
      const formData = new FormData();
      const blob = new Blob([email.raw_content], { type: 'text/plain' });
      formData.append('file', blob, 'email.eml');

      const response = await fetch('http://127.0.0.1:8000/api/analyze', {
        method: 'POST',
        body: formData,
      });

      if (!response.ok) {
        console.error('API Error:', await response.text());
        setAnalysisResult({ error: true });
        return;
      }

      const data = await response.json();
      setAnalysisResult(data);
      
      // Update selectedEmail with accurate headers from backend parser
      if (data.headers) {
        setSelectedEmail(prev => ({
          ...prev,
          subject: data.headers.subject || prev.subject,
          from: data.headers.from || prev.from,
          display_name: data.headers.from && data.headers.from.includes('<') 
            ? data.headers.from.split('<')[0].replace(/"/g, '').trim() 
            : prev.display_name
        }));
      }
    } catch (err) {
      console.error('Network Error:', err);
      setAnalysisResult({ error: true });
    }
  };

  const handleReset = () => {
    setSelectedEmail(null);
    setAnalysisResult(null);
    setScreen(0);
  };

  return (
    <div className="font-sans min-h-screen bg-gray-900 text-gray-100">
      {screen === 0 && <EmailSelector onSelect={handleSelectEmail} />}
      {screen === 0.5 && selectedEmail && (
        <AnalysisProgressScreen 
          email={selectedEmail} 
          analysisResult={analysisResult}
          onComplete={() => setScreen(1)} 
        />
      )}
      {screen === 1 && selectedEmail && analysisResult && (
        <DetectionScorecard 
          email={selectedEmail} 
          analysis={analysisResult}
          onNext={() => setScreen(2)} 
          onBack={() => setScreen(0)} 
        />
      )}
      {screen === 2 && selectedEmail && analysisResult && (
        <ForensicMap 
          email={selectedEmail} 
          analysis={analysisResult}
          onNext={() => setScreen(3)} 
          onBack={() => setScreen(1)} 
        />
      )}
      {screen === 3 && selectedEmail && analysisResult && (
        <ForensicReport 
          email={selectedEmail}
          analysis={analysisResult} 
          onReset={handleReset} 
        />
      )}
    </div>
  );
}
