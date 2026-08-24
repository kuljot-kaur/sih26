export const MITRE_TECHNIQUES = {
  "T1566": {
    id: "T1566",
    name: "Phishing",
    tactic: "Initial Access",
    url: "https://attack.mitre.org/techniques/T1566/",
    description: "Adversaries send phishing messages to gain initial access to target systems or harvest credentials."
  },
  "T1566.001": {
    id: "T1566.001",
    name: "Spearphishing Attachment",
    tactic: "Initial Access",
    url: "https://attack.mitre.org/techniques/T1566/001/",
    description: "Adversaries attach malicious files (e.g. executables, macros, archives) to spearphishing emails."
  },
  "T1566.002": {
    id: "T1566.002",
    name: "Spearphishing Link",
    tactic: "Initial Access",
    url: "https://attack.mitre.org/techniques/T1566/002/",
    description: "Adversaries send emails containing malicious URLs to lure users into visiting deceptive portals."
  },
  "T1566.003": {
    id: "T1566.003",
    name: "Spearphishing via Service",
    tactic: "Initial Access",
    url: "https://attack.mitre.org/techniques/T1566/003/",
    description: "Adversaries deliver phishing content through third-party messaging services or cloud portals."
  },
  "T1484.002": {
    id: "T1484.002",
    name: "Domain Policy Modification",
    tactic: "Defense Evasion",
    url: "https://attack.mitre.org/techniques/T1484/002/",
    description: "Adversaries modify domain policy (SPF, DKIM, DMARC) or spoof headers to bypass authentication."
  },
  "T1204.001": {
    id: "T1204.001",
    name: "User Execution: Malicious Link",
    tactic: "Execution",
    url: "https://attack.mitre.org/techniques/T1204/001/",
    description: "Adversaries rely on user interaction to click a phishing link leading to malware download or credential capture."
  },
  "T1204.002": {
    id: "T1204.002",
    name: "User Execution: Malicious File",
    tactic: "Execution",
    url: "https://attack.mitre.org/techniques/T1204/002/",
    description: "Adversaries rely on a user opening a malicious email attachment."
  },
  "T1056.003": {
    id: "T1056.003",
    name: "Web Portal Capture",
    tactic: "Credential Access",
    url: "https://attack.mitre.org/techniques/T1056/003/",
    description: "Adversaries host spoofed login portals (e.g. PayPal, Microsoft 365) to capture user credentials."
  },
  "T1071.001": {
    id: "T1071.001",
    name: "Web Protocols",
    tactic: "Command and Control",
    url: "https://attack.mitre.org/techniques/T1071/001/",
    description: "Adversaries communicate using standard HTTP/HTTPS channels to blend in with legitimate network traffic."
  }
};

export const getTechniqueDetails = (tag) => {
  if (MITRE_TECHNIQUES[tag]) {
    return MITRE_TECHNIQUES[tag];
  }
  return {
    id: tag,
    name: `Technique ${tag}`,
    tactic: "Initial Access",
    url: `https://attack.mitre.org/techniques/${tag.replace('.', '/')}/`,
    description: "Recognized MITRE ATT&CK enterprise technique tag."
  };
};
