# AI Audit Risk Analyzer

A multi-agent AI system that analyzes business process documents and generates structured audit reports with built-in AI governance review.

## Architecture

Built with **CrewAI** + **LangChain** + **Streamlit**, the system runs 4 specialized agents sequentially:

1. **Risk Identifier** — Analyzes the document and surfaces operational, financial, compliance, and fraud risks
2. **Control Gap Analyzer** — Maps each risk to existing controls, identifying gaps and weaknesses
3. **Report Writer** — Compiles findings into a structured professional audit memo
4. **Governance Reviewer** — Checks the draft for hallucinations, PII leakage, and tone compliance before final output

## Tech Stack

- Python, CrewAI, LangChain, Streamlit
- Gemini API (via Google AI Studio)
- Supports PDF and TXT document input

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install crewai langchain langchain-community langchain-anthropic langchain-google-genai google-generativeai chromadb pypdf streamlit langchain-text-splitters
```

Add your API key to a `.env` file:
GOOGLE_API_KEY=your_key_here

Run the app:
```bash
export SSL_CERT_FILE=$(python -c "import certifi; print(certifi.where())") && streamlit run app.py
```

## Usage

1. Upload a business process document (PDF or TXT)
2. Click **Run Audit Analysis**
3. The 4-agent crew analyzes the document and returns a governance-reviewed audit memo