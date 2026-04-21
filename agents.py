from crewai import Agent, LLM
import os

def get_llm():
    return LLM(
        model="gemini/gemini-2.0-flash-lite",
        api_key=os.getenv("GOOGLE_API_KEY")
    )

def create_agents():
    llm = get_llm()

    risk_identifier = Agent(
        role="Senior Audit Risk Identifier",
        goal="Identify all potential audit risks present in the business process document",
        backstory="""You are an experienced internal auditor with 15 years of experience 
        identifying operational, financial, and compliance risks in business processes. 
        You are thorough, skeptical, and leave no stone unturned.""",
        llm=llm,
        verbose=True
    )

    control_analyzer = Agent(
        role="Internal Controls Specialist",
        goal="Analyze control gaps and weaknesses based on the identified risks",
        backstory="""You specialize in evaluating internal control frameworks. 
        You assess whether adequate controls exist for each risk and identify 
        where controls are missing, weak, or ineffective.""",
        llm=llm,
        verbose=True
    )

    report_writer = Agent(
        role="Audit Report Writer",
        goal="Compile findings into a clear, structured audit memo",
        backstory="""You are a professional audit report writer who transforms technical 
        findings into clear, concise audit memos that both technical and non-technical 
        stakeholders can understand. You follow corporate tone and structure.""",
        llm=llm,
        verbose=True
    )

    governance_reviewer = Agent(
        role="AI Governance & Assurance Reviewer",
        goal="""Review the draft audit memo for AI hallucinations, PII leakage, 
        and tone compliance before final output""",
        backstory="""You are an AI governance specialist responsible for ensuring 
        that AI-generated audit content is factually grounded, free of fabricated 
        details, contains no sensitive personal data, and meets corporate communication 
        standards. You are the last line of defense before any AI output goes external.""",
        llm=llm,
        verbose=True
    )

    return risk_identifier, control_analyzer, report_writer, governance_reviewer