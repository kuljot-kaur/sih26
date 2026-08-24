# TraceHawk

TraceHawk is a forensic email analysis tool that uses advanced LLM intelligence to detect phishing, business email compromise (BEC), and header spoofing. 

## Features
- **Heuristic Header Analysis**: Validates SPF, DKIM, and DMARC.
- **Deep Threat Intelligence**: Uncovers domain typosquatting, spoofing, and malicious attachments.
- **Explainable AI**: Translates raw forensic data into a readable threat narrative.
- **Interactive Topography Map**: Traces email routing hops and identifies origin threat profiles.

## Tech Stack
- **Frontend**: React, Next.js, Tailwind CSS, Lucide Icons
- **Backend**: Python, FastAPI, Uvicorn, Google Gemini API

## Getting Started

### Prerequisites
- Node.js (v18+)
- Python (3.10+)
- Google Gemini API Key

### Backend Setup
1. Navigate to the `backend` directory:
   ```bash
   cd backend
   ```
2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   # On Windows:
   venv\Scripts\activate
   # On macOS/Linux:
   source venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Create a `.env` file in the `backend` directory and add your Gemini API key:
   ```
   GEMINI_API_KEY="your_actual_api_key_here"
   ```
5. Run the server:
   ```bash
   uvicorn main:app --reload --port 8000
   ```

### Frontend Setup
1. Navigate to the `frontend` directory:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run the development server:
   ```bash
   npm run dev -- -p 3000
   ```

Open [http://localhost:3000](http://localhost:3000) in your browser to start using TraceHawk.
