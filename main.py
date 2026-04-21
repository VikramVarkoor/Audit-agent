from crewai import Crew, Task, Process
from agents import create_agents
from tools import load_document
from dotenv import load_dotenv

load_dotenv()

def run_audit_crew(file_path: str) -> str:
    # load and index the document
    print("Loading document...")
    doc_text = load_document(file_path)
    risk_context = doc_text
    control_context = doc_text
    # create agents
    risk_identifier, control_analyzer, report_writer, governance_reviewer = create_agents()

    # define tasks
    task1 = Task(
        description=f"""Analyze the following business process document and identify 
        all potential audit risks. Consider operational, financial, compliance, and 
        fraud risks. Be specific and reference details from the document.
        
        Document content:
        {risk_context}""",
        expected_output="A numbered list of identified audit risks with brief explanations",
        agent=risk_identifier
    )

    task2 = Task(
        description=f"""Based on the identified risks, analyze what internal controls 
        are present, missing, or inadequate. For each risk, state whether a control 
        exists, and if so whether it is effective.
        
        Document content:
        {control_context}""",
        expected_output="A control gap analysis mapping each risk to its control status",
        agent=control_analyzer
    )

    task3 = Task(
        description="""Using the risk findings and control gap analysis from the previous 
        agents, compile a professional audit memo. Structure it with: Executive Summary, 
        Key Risks Identified, Control Gaps, and Recommendations.""",
        expected_output="A complete structured audit memo in professional corporate tone",
        agent=report_writer
    )

    task4 = Task(
        description="""Review the draft audit memo and check for:
        1. Hallucinations -- any claims not grounded in the document
        2. PII leakage -- names, IDs, phone numbers, emails that shouldn't be there
        3. Tone -- ensure it meets professional corporate audit standards
        
        Output the final reviewed memo with a governance sign-off note at the bottom.""",
        expected_output="Final audit memo with governance review note appended",
        agent=governance_reviewer
    )

    # assemble the crew
    crew = Crew(
        agents=[risk_identifier, control_analyzer, report_writer, governance_reviewer],
        tasks=[task1, task2, task3, task4],
        process=Process.sequential,
        verbose=True
    )

    result = crew.kickoff()
    return str(result)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python main.py <path_to_document>")
    else:
        output = run_audit_crew(sys.argv[1])
        print("\n===== FINAL AUDIT REPORT =====\n")
        print(output)