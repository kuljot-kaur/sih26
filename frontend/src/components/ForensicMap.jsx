"use client";
import React, { useState } from 'react';
import { MapPin, ShieldAlert, ChevronRight, Share2, Globe, Database, AlertTriangle } from 'lucide-react';

const ForensicMap = ({ email, analysis, onNext, onBack }) => {
  const isHighRisk = (analysis?.summary?.risk_score || email.threat_score) > 50;
  const [showAddress, setShowAddress] = useState(false);
  
  // Extract from analysis schema or fallbacks
  const originHop = analysis?.routing_hops?.[0] || {};
  const originatingIp = originHop.ip_address || email.originating_ip || (isHighRisk ? '185.159.12.3' : '10.0.0.5');
  const originatingCountry = originHop.geolocation?.country || email.originating_country || (isHighRisk ? 'Russia' : 'United States');
  const originatingCity = originHop.geolocation?.city || email.originating_city || (isHighRisk ? 'Moscow' : 'Ashburn');
  const originatingIsp = originHop.geolocation?.isp || email.originating_isp || (isHighRisk ? 'Bulletproof Hosting ASN' : 'Enterprise Network');
  
  const narrative = analysis?.ai_forensic_explanation?.narrative || email.attribution_narrative || 'Analysis completed.';
  const threatType = analysis?.summary?.threat_type || email.probable_source || 'Suspicious Activity';

  const senderDomain = (email.from && email.from.includes('@')) 
    ? email.from.split('@').pop().replace('>', '').trim() 
    : 'unknown-sender.com';

  return (
    <div className="min-h-screen bg-gray-900 text-gray-100 pt-16 flex flex-col animate-fade-in">
      <div className="absolute top-0 left-0 w-full h-16 border-b border-gray-800 bg-gray-900 flex items-center px-6 shadow-md z-20">
        <button onClick={onBack} className="text-gray-400 hover:text-white mr-4 text-sm font-bold">← BACK</button>
        <ShieldAlert className="text-blue-500 mr-2" />
        <h1 className="text-xl font-bold tracking-wider">
          Trace<span className="text-white">Hawk</span>
        </h1>
        <div className="ml-auto text-xs text-gray-500 font-mono">INFRASTRUCTURE MAPPING</div>
      </div>

      <div className="flex justify-between items-center px-8 py-4 bg-gray-900 border-b border-gray-800 shadow-md z-10">
        <div>
          <h2 className="text-2xl font-bold text-gray-100">Infrastructure Attribution</h2>
          <div className="text-xs text-gray-400 font-mono mt-1">GEOLOCATION & RELAY TOPOLOGY</div>
        </div>
        <button 
          onClick={onNext} 
          className="bg-purple-600 hover:bg-purple-500 px-6 py-2 rounded-lg font-bold shadow-[0_0_15px_rgba(168,85,247,0.4)] transition-all hover:-translate-y-1 flex items-center"
        >
          Generate Final Report <ChevronRight size={18} className="ml-1" />
        </button>
      </div>

      <div className="flex flex-grow overflow-hidden">
        {/* Map Side */}
        <div className="w-1/2 relative bg-gray-950 border-r border-gray-800 overflow-hidden flex items-center justify-center">
          <div className="absolute inset-0 opacity-10" style={{ backgroundImage: 'radial-gradient(circle at center, #3b82f6 1px, transparent 1px)', backgroundSize: '40px 40px' }}></div>
          
          {/* Abstract SVG Map representation */}
          <div className="relative w-full max-w-lg h-auto aspect-video">
             {/* Base abstract continents */}
             <svg viewBox="0 0 1000 500" className="absolute inset-0 w-full h-full fill-gray-800 opacity-50 drop-shadow-xl">
                <path d="M150,150 C200,100 300,120 350,100 C380,90 400,110 420,130 C430,160 380,200 350,250 C320,300 250,320 220,350 C180,390 120,350 100,300 C80,250 100,200 150,150 Z" />
                <path d="M600,150 C650,120 750,130 800,100 C850,70 900,100 950,150 C1000,200 950,300 900,350 C850,400 750,450 650,400 C550,350 500,250 600,150 Z" />
             </svg>
             
             {/* Data overlays */}
             <svg viewBox="0 0 1000 500" className="absolute inset-0 w-full h-full fill-transparent overflow-visible" strokeWidth="1">
               {isHighRisk ? (
                 <g className="animate-fade-in" style={{animationDelay: '0.3s'}}>
                   {/* Origin */}
                   <circle cx="750" cy="220" r="8" className="fill-red-500 drop-shadow-[0_0_10px_rgba(239,68,68,1)]" />
                   <circle cx="750" cy="220" r="35" className="fill-red-500 opacity-20 animate-ping" style={{animationDuration: '2.5s'}} />
                   <text x="750" y="195" className="fill-red-400 text-sm font-mono font-bold text-center" textAnchor="middle">{originatingCountry}</text>
                   <text x="750" y="245" className="fill-gray-400 text-xs font-mono text-center" textAnchor="middle">{originatingIp}</text>
                   
                   {/* Target */}
                   <g onClick={() => setShowAddress(!showAddress)} className="cursor-pointer">
                     <circle cx="280" cy="250" r="6" className="fill-blue-500 drop-shadow-[0_0_10px_rgba(59,130,246,1)] hover:fill-blue-400 transition-colors" />
                     <text x="280" y="230" className="fill-blue-400 text-xs font-mono text-center hover:fill-blue-300 transition-colors" textAnchor="middle">
                       {showAddress ? "SRM Kattankulathur, Chengalpattu, 603203" : "TARGET (INDIA)"}
                     </text>
                   </g>
                   
                   {/* Relay Path */}
                   <path d="M 750 220 Q 500 50 280 250" fill="none" stroke="#a855f7" strokeWidth="3" strokeDasharray="8,8" className="opacity-80">
                      <animate attributeName="stroke-dashoffset" values="160;0" dur="2s" repeatCount="indefinite" />
                   </path>
                 </g>
               ) : (
                 <g className="animate-fade-in">
                   <g onClick={() => setShowAddress(!showAddress)} className="cursor-pointer">
                     <circle cx="280" cy="250" r="10" className="fill-green-500 drop-shadow-[0_0_10px_rgba(34,197,94,1)] hover:fill-green-400 transition-colors" />
                     <circle cx="280" cy="250" r="30" className="fill-green-500 opacity-20" />
                     <text x="280" y="220" className="fill-green-400 text-sm font-mono font-bold text-center hover:fill-green-300 transition-colors" textAnchor="middle">
                       {showAddress ? "SRM Kattankulathur, Chengalpattu, 603203" : "TARGET (INDIA)"}
                     </text>
                   </g>
                 </g>
               )}
             </svg>
          </div>
          
          {/* Info Card Overlay */}
          <div className="absolute bottom-8 left-8 bg-gray-900/90 backdrop-blur-md p-6 rounded-xl border border-gray-700 shadow-2xl max-w-sm z-20">
            <h4 className="font-bold text-lg mb-4 flex items-center gap-2 text-white border-b border-gray-700 pb-3">
              <Globe className="text-cyan-400" size={20} /> Origin Threat Profile
            </h4>
            <div className="grid grid-cols-1 gap-y-3 text-sm font-mono">
              <div className="flex justify-between items-center"><span className="text-gray-500">IP ADDRESS:</span><span className="text-cyan-400 font-bold bg-cyan-900/30 px-2 py-0.5 rounded">{originatingIp}</span></div>
              <div className="flex justify-between items-center"><span className="text-gray-500">LOCATION:</span><span className="text-gray-200">{originatingCity}, {originatingCountry}</span></div>
              <div className="flex justify-between items-center"><span className="text-gray-500">ASN / ISP:</span><span className="text-gray-200 truncate ml-2 max-w-[150px]">{originatingIsp}</span></div>
              <div className="flex justify-between items-center">
                <span className="text-gray-500">ABUSE CONFIDENCE:</span>
                <span className={`font-bold px-2 py-0.5 rounded ${ (originHop.geolocation?.abuse_score || 0) > 50 ? 'bg-red-900/50 text-red-300 border border-red-700' : 'bg-green-900/50 text-green-300 border border-green-700'}`}>
                  {originHop.geolocation?.abuse_score ?? (isHighRisk ? 85 : 5)}%
                </span>
              </div>
              {originHop.geolocation?.is_tor_node && (
                <div className="mt-2 text-xs text-red-400 font-bold bg-red-950/80 border border-red-800 p-2 rounded flex items-center justify-center">
                  <AlertTriangle size={14} className="mr-1 text-red-400" /> TOR EXIT NODE DETECTED
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Evidence Side */}
        <div className="w-1/2 p-10 overflow-y-auto bg-gray-900/50">
          <div className="flex items-center gap-2 mb-6">
            <Share2 className="text-purple-400" size={24} />
            <h3 className="text-2xl font-bold text-gray-200">Attribution Evidence Graph</h3>
          </div>
          
          <div className="bg-gray-800/60 backdrop-blur rounded-2xl p-8 border border-gray-700 mb-8 font-mono text-sm relative shadow-xl">
            <div className="absolute left-[3.25rem] top-12 bottom-12 w-0.5 bg-gray-700"></div>
            
            <div className="flex gap-6 items-center relative z-10 mb-8 group">
              <div className="w-10 h-10 rounded-full bg-gray-900 flex items-center justify-center border-2 border-red-500 shadow-[0_0_15px_rgba(239,68,68,0.5)] z-10 text-gray-300 font-bold group-hover:scale-110 transition-transform">1</div>
              <div className="bg-gray-900 p-5 rounded-xl flex-grow border border-gray-700 shadow-md group-hover:border-red-500/50 transition-colors">
                <div className="text-gray-500 mb-2 text-xs tracking-wider">SENDER DOMAIN IDENTIFIED</div>
                <div className="text-red-400 font-bold text-lg">{senderDomain}</div>
              </div>
            </div>
            
            <div className="flex gap-6 items-center relative z-10 mb-8 group">
              <div className="w-10 h-10 rounded-full bg-gray-900 flex items-center justify-center border-2 border-cyan-500 shadow-[0_0_15px_rgba(6,182,212,0.5)] z-10 text-gray-300 font-bold group-hover:scale-110 transition-transform">2</div>
              <div className="bg-gray-900 p-5 rounded-xl flex-grow border border-gray-700 shadow-md group-hover:border-cyan-500/50 transition-colors">
                <div className="text-gray-500 mb-2 text-xs tracking-wider">RESOLVES TO INFRASTRUCTURE</div>
                <div className="text-cyan-400 font-bold text-lg">{originatingIp}</div>
                {email.domain_age_days < 30 && (
                  <div className="text-xs text-yellow-500 mt-3 bg-yellow-500/10 inline-flex items-center px-3 py-1.5 rounded-md border border-yellow-500/20">
                    <AlertTriangle size={14} className="mr-2" /> Domain Age: {email.domain_age_days} days (Suspicious)
                  </div>
                )}
              </div>
            </div>
            
            <div className="flex gap-6 items-center relative z-10 group">
              <div className="w-10 h-10 rounded-full bg-gray-900 flex items-center justify-center border-2 border-purple-500 shadow-[0_0_15px_rgba(168,85,247,0.5)] z-10 text-gray-300 font-bold group-hover:scale-110 transition-transform">3</div>
              <div className="bg-gray-900 p-5 rounded-xl flex-grow border border-gray-700 shadow-md group-hover:border-purple-500/50 transition-colors">
                <div className="text-gray-500 mb-2 text-xs tracking-wider">HOSTING PROVIDER</div>
                <div className="text-purple-400 font-bold text-lg">{originatingIsp}</div>
                {email.threat_intel_matches?.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-2">
                    {email.threat_intel_matches.map((match, i) => (
                      <span key={i} className="text-xs bg-red-900/40 text-red-300 px-2 py-1 rounded border border-red-800 flex items-center">
                        <Database size={12} className="mr-1" /> {match}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
          
          <div className="flex items-center gap-2 mb-4">
            <h3 className="text-2xl font-bold text-gray-200">Final Attribution Assessment</h3>
          </div>
          
          <div className="bg-gray-800/80 backdrop-blur rounded-2xl p-8 border border-gray-700 shadow-xl">
            <div className="flex justify-between items-center mb-6 pb-6 border-b border-gray-700">
              <span className="text-gray-400 font-mono tracking-widest uppercase">Confidence Level</span>
              <span className={`font-black text-3xl ${email.attribution_confidence > 0.8 ? 'text-green-500' : 'text-yellow-500'}`}>
                {Math.round((email.attribution_confidence || 0.85) * 100)}%
              </span>
            </div>
            
            <div className="mb-6">
              <div className="text-xs text-gray-500 font-mono mb-3 tracking-wider">INTELLIGENCE NARRATIVE:</div>
              <p className="text-gray-200 leading-relaxed text-sm bg-gray-900 p-5 rounded-xl border border-gray-700 shadow-inner">
                {narrative}
              </p>
            </div>
            
            <div>
              <div className="text-xs text-gray-500 font-mono mb-3 tracking-wider">PROBABLE THREAT ACTOR:</div>
              <div className={`font-bold p-4 rounded-xl text-center ${isHighRisk ? 'bg-red-500/10 text-red-400 border border-red-500/30' : 'bg-green-500/10 text-green-400 border border-green-500/30'}`}>
                {threatType}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ForensicMap;
